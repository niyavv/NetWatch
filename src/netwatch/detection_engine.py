"""Rule-based, heuristic detection of suspicious traffic patterns.

Every detector works on metadata only (flows, packet headers, DNS query names)
and produces :class:`~netwatch.models.Finding` objects that keep two things
apart:

* ``observed_facts`` - measurable statements that are true of the capture
  ("10.0.0.5 opened flows to 250 distinct TCP ports on 10.0.0.20 in 12.4 s").
* ``inference`` - a hedged interpretation ("consistent with a port scan").

No detector claims an attack is confirmed. Heuristics produce leads for an
analyst, and each finding names common benign explanations.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Callable, Hashable, Sequence
from dataclasses import dataclass
from typing import Any, TypeVar

from netwatch.flow_analyzer import AnalysisContext
from netwatch.models import (
    TCP_ACK,
    Confidence,
    Finding,
    Flow,
    PacketRecord,
    Severity,
    flags_to_str,
)
from netwatch.rules import RULES_BY_KEY, NetWatchConfig

T = TypeVar("T")
H = TypeVar("H", bound=Hashable)


# --------------------------------------------------------------------------- helpers
@dataclass(frozen=True, slots=True)
class WindowPeak:
    """Result of a sliding-window search."""

    value: float
    start: float
    end: float
    count: int  # items inside the peak window


def peak_distinct(items: Sequence[tuple[float, H]], window: float) -> WindowPeak:
    """Max number of distinct values in any window of ``window`` seconds.

    ``items`` must be sorted by timestamp. Runs in O(n).
    """
    if not items:
        return WindowPeak(0, 0.0, 0.0, 0)
    counts: Counter[H] = Counter()
    left = 0
    best = WindowPeak(0, items[0][0], items[0][0], 0)
    for right, (ts, val) in enumerate(items):
        counts[val] += 1
        while ts - items[left][0] > window:
            old = items[left][1]
            counts[old] -= 1
            if counts[old] == 0:
                del counts[old]
            left += 1
        if len(counts) > best.value:
            best = WindowPeak(len(counts), items[left][0], ts, right - left + 1)
    return best


def peak_sum(items: Sequence[tuple[float, float]], window: float) -> WindowPeak:
    """Max sum of weights in any window of ``window`` seconds (items sorted by time)."""
    if not items:
        return WindowPeak(0, 0.0, 0.0, 0)
    total = 0.0
    left = 0
    best = WindowPeak(0, items[0][0], items[0][0], 0)
    for right, (ts, w) in enumerate(items):
        total += w
        while ts - items[left][0] > window:
            total -= items[left][1]
            left += 1
        if total > best.value:
            best = WindowPeak(total, items[left][0], ts, right - left + 1)
    return best


def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits per character."""
    if not text:
        return 0.0
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in Counter(text).values())


def registered_domain(qname: str) -> str:
    """Rough base domain: the last two labels (no public-suffix list)."""
    labels = [label for label in qname.lower().split(".") if label]
    return ".".join(labels[-2:]) if len(labels) >= 2 else qname.lower()


def _human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"  # pragma: no cover


def _escalate(value: float, threshold: float, base: Severity, escalated: Severity) -> Severity:
    return escalated if value >= threshold else base


def _ports_preview(ports: Sequence[int], limit: int = 20) -> list[int]:
    return sorted(ports)[:limit]


def _is_scan_candidate(flow: Flow) -> bool:
    """Flows whose initiator is reliable enough to count for scan detection."""
    if flow.key.protocol == "UDP":
        return True
    if flow.key.protocol != "TCP":
        return False
    if flow.tcp_state != "midstream":
        return True
    # No SYN seen: count only if the first packet had no ACK (NULL/FIN/Xmas probes),
    # because a genuine mid-stream packet almost always carries ACK.
    return flow.first_flags is not None and not (flow.first_flags & TCP_ACK)


Detector = Callable[[AnalysisContext, NetWatchConfig], list[Finding]]


# --------------------------------------------------------------------------- NW-001
def detect_port_scan(ctx: AnalysisContext, cfg: NetWatchConfig) -> list[Finding]:
    """NW-001: vertical port scans and horizontal host sweeps."""
    rc = cfg.port_scan
    info = RULES_BY_KEY["port_scan"]
    findings: list[Finding] = []
    candidates = [f for f in ctx.flows if _is_scan_candidate(f)]

    # Vertical: one source -> one host, many ports.
    by_pair: dict[tuple[str, str, str], list[Flow]] = defaultdict(list)
    for f in candidates:
        by_pair[(f.key.src_ip, f.key.dst_ip, f.key.protocol)].append(f)
    for (src, dst, proto), flows in sorted(by_pair.items()):
        flows.sort(key=lambda f: f.start_time)
        peak = peak_distinct([(f.start_time, f.key.dst_port) for f in flows], rc.window_seconds)
        if peak.value < rc.min_unique_ports:
            continue
        in_win = [f for f in flows if peak.start <= f.start_time <= peak.end]
        ports = sorted({f.key.dst_port for f in in_win})
        states = Counter(f.tcp_state for f in in_win)
        answered = [f for f in in_win if f.packets_rev > 0]
        responded_ok = {f.key.dst_port for f in in_win if f.syn_ack_count > 0}
        stealth = Counter(
            flags_to_str(f.first_flags) for f in in_win if f.tcp_state == "midstream" and f.first_flags is not None
        )
        span = max(peak.end - peak.start, 0.0)
        answer_ratio = len(answered) / len(in_win) if in_win else 0.0
        if proto == "TCP":
            unanswered = 1 - (len(responded_ok) / len(ports)) if ports else 0.0
            conf = Confidence.HIGH if unanswered >= 0.7 and peak.value >= rc.min_unique_ports * 2 else Confidence.MEDIUM
        else:
            conf = Confidence.MEDIUM if peak.value >= rc.min_unique_ports * 2 else Confidence.LOW
        facts = [
            f"{src} initiated {len(in_win)} {proto} flows to {len(ports)} distinct ports on {dst} "
            f"within {span:.1f} s (window limit {rc.window_seconds:g} s, threshold "
            f"{rc.min_unique_ports} ports).",
            f"{len(answered)} of {len(in_win)} flows ({answer_ratio:.0%}) received a reply (SYN-ACK or RST).",
        ]
        if proto == "TCP":
            facts.append(
                f"Ports that completed a SYN/SYN-ACK exchange: "
                f"{', '.join(map(str, sorted(responded_ok)[:15])) or 'none'}"
                + (" ..." if len(responded_ok) > 15 else "")
            )
        if stealth:
            facts.append(
                "Flows opened without SYN, by first-packet flags: "
                + ", ".join(f"{k or 'none'}={v}" for k, v in stealth.most_common())
            )
        findings.append(
            Finding(
                rule_id=info.rule_id,
                rule_name="Potential port scan (vertical)",
                severity=_escalate(peak.value, rc.high_unique_ports, rc.severity, rc.escalated_severity),
                confidence=conf,
                source=src,
                destination=dst,
                protocol=proto,
                ports=_ports_preview(ports),
                time_start=peak.start,
                time_end=peak.end,
                observed_facts=facts,
                evidence={
                    "unique_dst_ports": len(ports),
                    "flows_in_window": len(in_win),
                    "window_seconds": round(span, 3),
                    "flows_with_reply": len(answered),
                    "open_ports_observed": sorted(responded_ok)[:50],
                    "tcp_states": dict(states),
                    "port_range": [ports[0], ports[-1]] if ports else [],
                },
                inference=(
                    "The pattern is consistent with port scanning or service discovery against "
                    f"{dst}. This is heuristic: vulnerability scanners, asset inventory tools, "
                    "monitoring agents and some peer-to-peer or VoIP software produce the same "
                    "shape. It does not show that any exploitation took place."
                ),
                explanation=(
                    "A single client normally talks to a handful of service ports on a host. "
                    "Touching many distinct ports in a short window, especially with most "
                    "attempts unanswered or rejected, is the typical footprint of probing for "
                    "open services."
                ),
                recommended_action=(
                    f"Check whether {src} is an authorised scanner or management host. If not, "
                    f"review its other activity, confirm which of the reported open ports on {dst} "
                    "should be reachable from that source, and tighten firewall rules for the rest."
                ),
            )
        )

    # Horizontal: one source -> one port, many hosts.
    by_port: dict[tuple[str, int, str], list[Flow]] = defaultdict(list)
    for f in candidates:
        by_port[(f.key.src_ip, f.key.dst_port, f.key.protocol)].append(f)
    for (src, port, proto), flows in sorted(by_port.items()):
        flows.sort(key=lambda f: f.start_time)
        peak = peak_distinct([(f.start_time, f.key.dst_ip) for f in flows], rc.window_seconds)
        if peak.value < rc.min_unique_hosts:
            continue
        in_win = [f for f in flows if peak.start <= f.start_time <= peak.end]
        hosts = sorted({f.key.dst_ip for f in in_win})
        n_answered = sum(1 for f in in_win if f.packets_rev > 0)
        span = max(peak.end - peak.start, 0.0)
        findings.append(
            Finding(
                rule_id=info.rule_id,
                rule_name="Potential host sweep (horizontal)",
                severity=_escalate(peak.value, rc.high_unique_hosts, rc.severity, rc.escalated_severity),
                confidence=Confidence.MEDIUM if n_answered / len(in_win) < 0.5 else Confidence.LOW,
                source=src,
                destination=f"{len(hosts)} hosts",
                protocol=proto,
                ports=[port],
                time_start=peak.start,
                time_end=peak.end,
                observed_facts=[
                    f"{src} initiated {proto} flows to port {port} on {len(hosts)} distinct hosts "
                    f"within {span:.1f} s (threshold {rc.min_unique_hosts} hosts).",
                    f"{n_answered} of {len(in_win)} flows received any reply.",
                ],
                evidence={
                    "unique_dst_hosts": len(hosts),
                    "sample_hosts": hosts[:10],
                    "flows_in_window": len(in_win),
                    "flows_with_reply": n_answered,
                    "window_seconds": round(span, 3),
                },
                inference=(
                    f"Consistent with a sweep for hosts offering port {port}. Network discovery "
                    "tools, backup or patch-management servers and broadcast-like protocols can "
                    "show the same pattern."
                ),
                explanation=(
                    "Contacting the same service on many hosts in quick succession is how "
                    "automated discovery (benign or not) looks for reachable instances of a service."
                ),
                recommended_action=(
                    f"Confirm whether {src} is expected to reach port {port} across this range. "
                    "If unexpected, isolate or investigate the host and review segmentation."
                ),
            )
        )
    return findings


# --------------------------------------------------------------------------- NW-002
def detect_connection_burst(ctx: AnalysisContext, cfg: NetWatchConfig) -> list[Finding]:
    """NW-002: bursts of new flows or packets from one source."""
    rc = cfg.connection_burst
    info = RULES_BY_KEY["connection_burst"]
    findings: list[Finding] = []

    flows_by_src: dict[str, list[Flow]] = defaultdict(list)
    for f in ctx.flows:
        flows_by_src[f.key.src_ip].append(f)
    for src, flows in sorted(flows_by_src.items()):
        flows.sort(key=lambda f: f.start_time)
        peak = peak_sum([(f.start_time, 1.0) for f in flows], rc.window_seconds)
        if peak.value <= rc.max_new_flows:
            continue
        in_win = [f for f in flows if peak.start <= f.start_time <= peak.end]
        dsts = Counter(f.key.dst_ip for f in in_win)
        ports = Counter(f.key.dst_port for f in in_win)
        protos = Counter(f.key.protocol for f in in_win)
        span = max(peak.end - peak.start, 1e-6)
        n = int(peak.value)
        findings.append(
            Finding(
                rule_id=info.rule_id,
                rule_name="Connection burst",
                severity=_escalate(n, rc.max_new_flows * rc.escalation_factor, rc.severity, rc.escalated_severity),
                confidence=Confidence.MEDIUM,
                source=src,
                destination=dsts.most_common(1)[0][0] if len(dsts) == 1 else f"{len(dsts)} hosts",
                protocol="/".join(sorted(protos)),
                ports=[p for p, _ in ports.most_common(10)],
                time_start=peak.start,
                time_end=peak.end,
                observed_facts=[
                    f"{src} started {n} new flows within {span:.2f} s "
                    f"(threshold {rc.max_new_flows} per {rc.window_seconds:g} s).",
                    f"Distinct destinations: {len(dsts)}; distinct destination ports: {len(ports)}.",
                ],
                evidence={
                    "new_flows": n,
                    "window_seconds": round(span, 3),
                    "flows_per_second": round(n / span, 2),
                    "top_destinations": dict(dsts.most_common(5)),
                    "top_dst_ports": {str(k): v for k, v in ports.most_common(5)},
                    "protocols": dict(protos),
                },
                inference=(
                    "The connection rate is unusually high for a single host. It may reflect "
                    "scanning, a flood, malware beaconing or retry storms, but load balancers, "
                    "proxies, crawlers, DNS resolvers and busy clients can also open many short flows."
                ),
                explanation=(
                    "Most hosts open new connections at a modest, steady rate. A sudden burst "
                    "above the configured threshold is worth a look in context."
                ),
                recommended_action=(
                    f"Identify the process or service on {src} responsible for the burst and "
                    "check whether the destinations are expected. Consider rate limiting if the "
                    "traffic is unwanted."
                ),
            )
        )

    pkts_by_src: dict[str, list[PacketRecord]] = defaultdict(list)
    for r in ctx.records:
        pkts_by_src[r.src_ip].append(r)
    for src, recs in sorted(pkts_by_src.items()):
        recs.sort(key=lambda r: r.timestamp)
        peak = peak_sum([(r.timestamp, 1.0) for r in recs], rc.window_seconds)
        if peak.value <= rc.max_packets:
            continue
        span = max(peak.end - peak.start, 1e-6)
        n = int(peak.value)
        pkts_win = [r for r in recs if peak.start <= r.timestamp <= peak.end]
        dsts = Counter(r.dst_ip for r in pkts_win)
        protos = Counter(r.protocol for r in pkts_win)
        findings.append(
            Finding(
                rule_id=info.rule_id,
                rule_name="Packet rate burst",
                severity=_escalate(n, rc.max_packets * rc.escalation_factor, rc.severity, rc.escalated_severity),
                confidence=Confidence.LOW,
                source=src,
                destination=dsts.most_common(1)[0][0] if len(dsts) == 1 else f"{len(dsts)} hosts",
                protocol="/".join(sorted(protos)),
                ports=[],
                time_start=peak.start,
                time_end=peak.end,
                observed_facts=[
                    f"{src} sent {n} packets within {span:.2f} s "
                    f"(threshold {rc.max_packets} per {rc.window_seconds:g} s).",
                ],
                evidence={
                    "packets": n,
                    "window_seconds": round(span, 3),
                    "packets_per_second": round(n / span, 2),
                    "top_destinations": dict(dsts.most_common(5)),
                    "protocols": dict(protos),
                },
                inference=(
                    "High packet rate from one source. Bulk transfers and streaming are common "
                    "benign causes; floods are a less common one."
                ),
                explanation="Packet rate is far above the configured per-window ceiling.",
                recommended_action=(
                    "Correlate with flow volume (NW-006) and the destinations above; confirm the "
                    "application generating the traffic."
                ),
            )
        )
    return findings


# --------------------------------------------------------------------------- NW-003
def detect_syn_pattern(ctx: AnalysisContext, cfg: NetWatchConfig) -> list[Finding]:
    """NW-003: SYN-heavy traffic from a source or toward a destination."""
    rc = cfg.syn_pattern
    info = RULES_BY_KEY["syn_pattern"]
    findings: list[Finding] = []
    syns = [r for r in ctx.records if r.is_syn]
    synacks = [r for r in ctx.records if r.is_syn_ack]

    # Per source: SYNs sent vs SYN-ACKs received back.
    syn_src: dict[str, list[PacketRecord]] = defaultdict(list)
    for r in syns:
        syn_src[r.src_ip].append(r)
    synack_to: Counter[str] = Counter(r.dst_ip for r in synacks)
    for src, recs in sorted(syn_src.items()):
        n_syn = len(recs)
        if n_syn < rc.min_syn_count:
            continue
        n_ack = synack_to[src]
        ratio = n_ack / n_syn
        if ratio > rc.max_syn_ack_ratio:
            continue
        dsts = Counter(r.dst_ip for r in recs)
        ports = Counter(r.dst_port for r in recs if r.dst_port is not None)
        t0, t1 = recs[0].timestamp, recs[-1].timestamp
        findings.append(
            Finding(
                rule_id=info.rule_id,
                rule_name="SYN-heavy pattern from source",
                severity=_escalate(n_syn, rc.high_syn_count, rc.severity, rc.escalated_severity),
                confidence=Confidence.MEDIUM if ratio < 0.1 else Confidence.LOW,
                source=src,
                destination=dsts.most_common(1)[0][0] if len(dsts) == 1 else f"{len(dsts)} hosts",
                protocol="TCP",
                ports=[p for p, _ in ports.most_common(10)],
                time_start=t0,
                time_end=t1,
                observed_facts=[
                    f"{src} sent {n_syn} TCP SYN packets and received {n_ack} SYN-ACKs "
                    f"(ratio {ratio:.2f}; threshold <= {rc.max_syn_ack_ratio}).",
                    f"SYNs went to {len(dsts)} destination(s) and {len(ports)} destination port(s).",
                ],
                evidence={
                    "syn_sent": n_syn,
                    "syn_ack_received": n_ack,
                    "syn_ack_ratio": round(ratio, 4),
                    "unique_destinations": len(dsts),
                    "unique_dst_ports": len(ports),
                    "top_destinations": dict(dsts.most_common(5)),
                },
                inference=(
                    "Many connection attempts were not accepted (no SYN-ACK). This is consistent with scanning "
                    "or a SYN flood, but it is also what a client sees when a server is down, a "
                    "firewall silently drops traffic, or the capture point misses return traffic "
                    "(asymmetric routing). A SYN-heavy pattern alone is not evidence of an attack."
                ),
                explanation=(
                    "In healthy TCP traffic most SYNs are answered by a SYN-ACK. A low answer "
                    "ratio means connections are failing or being probed."
                ),
                recommended_action=(
                    "Verify that the capture includes both directions of traffic. Then check "
                    f"whether the destinations {src} targeted are reachable and expected; if the "
                    "attempts are unexpected, investigate the source host."
                ),
            )
        )

    # Per destination: SYNs received vs SYN-ACKs sent.
    syn_dst: dict[str, list[PacketRecord]] = defaultdict(list)
    for r in syns:
        syn_dst[r.dst_ip].append(r)
    synack_from: Counter[str] = Counter(r.src_ip for r in synacks)
    for dst, recs in sorted(syn_dst.items()):
        n_syn = len(recs)
        srcs = Counter(r.src_ip for r in recs)
        # Single-source cases are already reported per source above.
        if n_syn < rc.min_syn_count or len(srcs) < max(2, rc.min_sources_for_target):
            continue
        n_ack = synack_from[dst]
        ratio = n_ack / n_syn
        if ratio > rc.max_syn_ack_ratio:
            continue
        ports = Counter(r.dst_port for r in recs if r.dst_port is not None)
        findings.append(
            Finding(
                rule_id=info.rule_id,
                rule_name="SYN-heavy pattern toward destination",
                severity=_escalate(n_syn, rc.high_syn_count, rc.severity, rc.escalated_severity),
                confidence=Confidence.MEDIUM if len(srcs) >= 10 and ratio < 0.1 else Confidence.LOW,
                source=f"{len(srcs)} sources",
                destination=dst,
                protocol="TCP",
                ports=[p for p, _ in ports.most_common(10)],
                time_start=recs[0].timestamp,
                time_end=recs[-1].timestamp,
                observed_facts=[
                    f"{dst} received {n_syn} SYNs from {len(srcs)} sources and sent {n_ack} "
                    f"SYN-ACKs (ratio {ratio:.2f}).",
                ],
                evidence={
                    "syn_received": n_syn,
                    "syn_ack_sent": n_ack,
                    "syn_ack_ratio": round(ratio, 4),
                    "unique_sources": len(srcs),
                    "top_sources": dict(srcs.most_common(5)),
                },
                inference=(
                    "Consistent with a distributed SYN flood or with a service that is down or "
                    "overloaded. Spoofed sources, flash crowds and missing return traffic in the "
                    "capture are other explanations."
                ),
                explanation=(
                    "Many sources attempting to connect to one host with few successful "
                    "handshakes means the host is not accepting connections at the observed rate."
                ),
                recommended_action=(
                    f"Check the health and backlog of the service on {dst}, confirm the capture "
                    "sees its replies, and consider SYN cookies or upstream rate limiting if the "
                    "volume is abnormal."
                ),
            )
        )
    return findings


# --------------------------------------------------------------------------- NW-004
def detect_unusual_ports(ctx: AnalysisContext, cfg: NetWatchConfig) -> list[Finding]:
    """NW-004: flows to watch-listed ports."""
    rc = cfg.unusual_ports
    info = RULES_BY_KEY["unusual_ports"]
    allowed_src = set(rc.allowed_sources)
    allowed_dst = set(rc.allowed_destinations)
    elevated = set(rc.elevated_ports)
    groups: dict[tuple[str, str, str, int], list[Flow]] = defaultdict(list)
    for f in ctx.flows:
        if f.key.protocol not in ("TCP", "UDP") or f.key.dst_port not in rc.ports:
            continue
        if f.key.src_ip in allowed_src or f.key.dst_ip in allowed_dst:
            continue
        got_reply = f.syn_ack_count > 0 or (f.key.protocol == "UDP" and f.packets_rev > 0)
        if not got_reply and not rc.include_unanswered:
            continue
        groups[(f.key.src_ip, f.key.dst_ip, f.key.protocol, f.key.dst_port)].append(f)

    findings: list[Finding] = []
    for (src, dst, proto, port), flows in sorted(groups.items()):
        label = rc.ports[port]
        established = [f for f in flows if f.syn_ack_count > 0 or (proto == "UDP" and f.packets_rev > 0)]
        pkts = sum(f.total_packets for f in flows)
        byts = sum(f.total_bytes for f in flows)
        is_elevated = port in elevated and bool(established)
        findings.append(
            Finding(
                rule_id=info.rule_id,
                rule_name=f"Traffic to watched port {port} ({label})",
                severity=rc.escalated_severity if is_elevated else rc.severity,
                confidence=Confidence.HIGH if established else Confidence.MEDIUM,
                source=src,
                destination=dst,
                protocol=proto,
                ports=[port],
                time_start=min(f.start_time for f in flows),
                time_end=max(f.end_time for f in flows),
                observed_facts=[
                    f"{len(flows)} {proto} flow(s) from {src} to {dst}:{port} ({label}); "
                    f"{len(established)} of them got a reply (handshake completed or "
                    "response seen).",
                    f"Total {pkts} packets, {_human_bytes(byts)}.",
                ],
                evidence={
                    "port_label": label,
                    "flows": len(flows),
                    "flows_with_reply": len(established),
                    "packets": pkts,
                    "bytes": byts,
                    "tcp_states": dict(Counter(f.tcp_state for f in flows)),
                },
                inference=(
                    f"Port {port} is on the watch list because it is commonly targeted or "
                    "carries sensitive or cleartext services. Use is often legitimate "
                    "(administration, databases, file sharing); this finding flags it for review."
                ),
                explanation=(
                    "Watch-listed ports deserve attention when they are reached from unexpected "
                    "networks or hosts, or when a cleartext protocol is used where an encrypted "
                    "alternative exists."
                ),
                recommended_action=(
                    f"Confirm that {src} should reach {label} on {dst}. If yes, add the pair to "
                    "allowed_sources/allowed_destinations to suppress this finding; if not, "
                    "restrict the port with firewall rules and review the destination service."
                ),
            )
        )
    return findings


# --------------------------------------------------------------------------- NW-005
def detect_dns_anomaly(ctx: AnalysisContext, cfg: NetWatchConfig) -> list[Finding]:
    """NW-005: DNS rate, name-shape, subdomain, TXT and NXDOMAIN anomalies."""
    rc = cfg.dns_anomaly
    info = RULES_BY_KEY["dns_anomaly"]
    findings: list[Finding] = []
    queries: dict[str, list[PacketRecord]] = defaultdict(list)
    responses: dict[str, list[PacketRecord]] = defaultdict(list)
    for r in ctx.records:
        if r.dns_is_response is None:
            continue
        if r.dns_is_response:
            responses[r.dst_ip].append(r)
        elif r.dns_query is not None:
            queries[r.src_ip].append(r)

    def examples(names: Sequence[str]) -> list[str]:
        if not rc.include_query_examples:
            return []
        uniq = list(dict.fromkeys(names))
        return [n if len(n) <= 80 else n[:77] + "..." for n in uniq[: rc.max_examples]]

    def finding(
        src: str,
        dst: str,
        name: str,
        sev: Severity,
        conf: Confidence,
        t0: float,
        t1: float,
        facts: list[str],
        evidence: dict[str, Any],
        inference: str,
        explanation: str,
        action: str,
    ) -> Finding:
        return Finding(
            rule_id=info.rule_id,
            rule_name=name,
            severity=sev,
            confidence=conf,
            source=src,
            destination=dst,
            protocol="DNS",
            ports=[53],
            time_start=t0,
            time_end=t1,
            observed_facts=facts,
            evidence=evidence,
            inference=inference,
            explanation=explanation,
            recommended_action=action,
        )

    for src, recs in sorted(queries.items()):
        recs.sort(key=lambda r: r.timestamp)
        resolvers = Counter(r.dst_ip for r in recs)
        dst = resolvers.most_common(1)[0][0] if len(resolvers) == 1 else f"{len(resolvers)} resolvers"
        t0, t1 = recs[0].timestamp, recs[-1].timestamp
        names: list[str] = [r.dns_query for r in recs if r.dns_query]

        # Rate
        peak = peak_sum([(r.timestamp, 1.0) for r in recs], rc.window_seconds)
        if peak.value > rc.max_queries_per_window:
            n = int(peak.value)
            findings.append(
                finding(
                    src,
                    dst,
                    "DNS anomaly: high query rate",
                    _escalate(n, rc.max_queries_per_window * 5, rc.severity, rc.escalated_severity),
                    Confidence.MEDIUM,
                    peak.start,
                    peak.end,
                    [
                        f"{src} sent {n} DNS queries within {max(peak.end - peak.start, 0):.1f} s "
                        f"(threshold {rc.max_queries_per_window} per {rc.window_seconds:g} s)."
                    ],
                    {"queries_in_window": n, "total_queries": len(recs), "unique_names": len(set(names))},
                    "High query volume can come from DNS tunnelling, malware with domain "
                    "generation, or misbehaving software; caching resolvers, mail servers and "
                    "browsers prefetching also query heavily.",
                    "End hosts usually issue DNS queries at a low rate thanks to caching.",
                    f"Identify the process on {src} generating the queries and review the names being resolved.",
                )
            )

        # Name shape: long names / long labels / high-entropy labels
        long_names: list[str] = []
        entropic: list[tuple[str, float]] = []
        for qname in set(names):
            labels = qname.split(".")
            if len(qname) >= rc.max_qname_length or any(len(lb) >= rc.max_label_length for lb in labels):
                long_names.append(qname)
            first = labels[0] if labels else ""
            if len(first) >= rc.entropy_min_label_length:
                ent = shannon_entropy(first.lower())
                if ent >= rc.entropy_threshold:
                    entropic.append((qname, ent))
        suspicious = sorted(set(long_names) | {name for name, _ in entropic})
        if len(suspicious) >= rc.min_suspicious_names:
            many = len(suspicious) >= rc.min_suspicious_names * 5
            findings.append(
                finding(
                    src,
                    dst,
                    "DNS anomaly: long or high-entropy query names",
                    rc.escalated_severity if many else rc.severity,
                    Confidence.MEDIUM if many else Confidence.LOW,
                    t0,
                    t1,
                    [
                        f"{src} queried {len(suspicious)} distinct names that are unusually long "
                        f"(>= {rc.max_qname_length} chars or a label >= {rc.max_label_length}) or whose "
                        f"first label has entropy >= {rc.entropy_threshold} bits/char.",
                        f"{len(long_names)} long names, {len(entropic)} high-entropy names.",
                    ],
                    {
                        "suspicious_names": len(suspicious),
                        "long_names": len(long_names),
                        "high_entropy_names": len(entropic),
                        "max_entropy": round(max((e for _, e in entropic), default=0.0), 3),
                        "examples": examples(suspicious),
                    },
                    "Encoded data in subdomains (DNS tunnelling) and algorithmically generated "
                    "domains produce names like these. CDNs, anti-virus cloud lookups and some "
                    "telemetry services legitimately use long random-looking labels too.",
                    "Human-chosen domain names are short and low in randomness; machine-generated "
                    "or data-carrying names are long and look random.",
                    "Look up the base domains, check their reputation and registration age, and "
                    "consider blocking them at the resolver if they are not recognised.",
                )
            )

        # Many unique subdomains of one base domain
        by_base: dict[str, set[str]] = defaultdict(set)
        for qname in names:
            by_base[registered_domain(qname)].add(qname.lower())
        for base, subs in sorted(by_base.items()):
            if len(subs) < rc.max_unique_subdomains:
                continue
            findings.append(
                finding(
                    src,
                    dst,
                    f"DNS anomaly: many unique subdomains of {base}",
                    _escalate(len(subs), rc.max_unique_subdomains * 5, rc.severity, rc.escalated_severity),
                    Confidence.MEDIUM,
                    t0,
                    t1,
                    [f"{src} queried {len(subs)} distinct names under {base} (threshold {rc.max_unique_subdomains})."],
                    {"base_domain": base, "unique_subdomains": len(subs), "examples": examples(sorted(subs))},
                    "Many one-off subdomains of a single domain is a classic DNS tunnelling "
                    "signature, but CDNs, tracking and anti-spam (DNSBL) lookups also do this.",
                    "Normal browsing revisits a small set of names; tunnelling encodes new data "
                    "into a new subdomain for each query.",
                    f"Investigate {base}: who owns it, whether it is expected in this network, "
                    "and which process on the source resolved it.",
                )
            )

        # TXT queries
        txt = [r for r in recs if r.dns_qtype == 16]
        if len(txt) >= rc.max_txt_queries:
            findings.append(
                finding(
                    src,
                    dst,
                    "DNS anomaly: high TXT query count",
                    rc.severity,
                    Confidence.LOW,
                    txt[0].timestamp,
                    txt[-1].timestamp,
                    [f"{src} sent {len(txt)} TXT queries (threshold {rc.max_txt_queries})."],
                    {"txt_queries": len(txt), "examples": examples([r.dns_query for r in txt if r.dns_query])},
                    "TXT records can carry arbitrary data and are used by some tunnelling tools; "
                    "they are also used legitimately for SPF/DKIM/DMARC and domain verification.",
                    "TXT queries from ordinary workstations are uncommon at high volume.",
                    "Check which domains are being queried for TXT records and why.",
                )
            )

    # NXDOMAIN ratio (responses addressed to the client)
    for client, resp in sorted(responses.items()):
        if len(resp) < rc.nxdomain_min_responses:
            continue
        nx = [r for r in resp if r.dns_rcode == 3]
        ratio = len(nx) / len(resp)
        if ratio < rc.nxdomain_ratio:
            continue
        resp.sort(key=lambda r: r.timestamp)
        findings.append(
            finding(
                client,
                "DNS resolver(s)",
                "DNS anomaly: high NXDOMAIN ratio",
                rc.escalated_severity if ratio >= 0.8 and len(resp) >= rc.nxdomain_min_responses * 5 else rc.severity,
                Confidence.MEDIUM if ratio >= 0.8 else Confidence.LOW,
                resp[0].timestamp,
                resp[-1].timestamp,
                [f"{len(nx)} of {len(resp)} DNS responses to {client} were NXDOMAIN ({ratio:.0%})."],
                {
                    "responses": len(resp),
                    "nxdomain": len(nx),
                    "ratio": round(ratio, 4),
                    "examples": examples([r.dns_query for r in nx if r.dns_query]),
                },
                "Many failed lookups are consistent with domain-generation-algorithm (DGA) "
                "malware searching for a live command server, but typos, stale configuration "
                "and search-domain expansion also cause NXDOMAIN responses.",
                "Most lookups by a healthy host succeed.",
                f"Review the failed names for {client}; random-looking names warrant an endpoint "
                "check, configuration-like names point to a misconfiguration.",
            )
        )
    return findings


# --------------------------------------------------------------------------- NW-006
def detect_traffic_volume(ctx: AnalysisContext, cfg: NetWatchConfig) -> list[Finding]:
    """NW-006: byte volume per source (total and windowed) and per flow."""
    rc = cfg.traffic_volume
    info = RULES_BY_KEY["traffic_volume"]
    findings: list[Finding] = []
    by_src: dict[str, list[PacketRecord]] = defaultdict(list)
    for r in ctx.records:
        by_src[r.src_ip].append(r)

    common_inference = (
        "High volume is a fact, not a verdict: backups, software updates, video and file "
        "sync are common causes. Data exfiltration and floods are possible but need "
        "corroborating evidence."
    )
    for src, recs in sorted(by_src.items()):
        recs.sort(key=lambda r: r.timestamp)
        total = sum(r.length for r in recs)
        dsts = Counter()  # type: Counter[str]
        for r in recs:
            dsts[r.dst_ip] += r.length
        top_dst = dsts.most_common(1)[0][0]
        if total > rc.max_bytes_per_source:
            findings.append(
                Finding(
                    rule_id=info.rule_id,
                    rule_name="Traffic volume: source total",
                    severity=_escalate(
                        total, rc.max_bytes_per_source * rc.escalation_factor, rc.severity, rc.escalated_severity
                    ),
                    confidence=Confidence.HIGH,
                    source=src,
                    destination=top_dst if len(dsts) == 1 else f"{len(dsts)} hosts",
                    protocol="/".join(sorted({r.protocol for r in recs})),
                    ports=[],
                    time_start=recs[0].timestamp,
                    time_end=recs[-1].timestamp,
                    observed_facts=[
                        f"{src} sent {_human_bytes(total)} in the capture "
                        f"(threshold {_human_bytes(rc.max_bytes_per_source)})."
                    ],
                    evidence={"bytes_sent": total, "top_destinations_bytes": dict(dsts.most_common(5))},
                    inference=common_inference,
                    explanation="The source's total outbound volume exceeds the configured limit.",
                    recommended_action=(
                        f"Confirm the purpose of the transfer from {src}, especially if the main "
                        "destination is external or unknown."
                    ),
                )
            )
        peak = peak_sum([(r.timestamp, float(r.length)) for r in recs], rc.window_seconds)
        if peak.value > rc.max_bytes_per_window:
            in_win = [r for r in recs if peak.start <= r.timestamp <= peak.end]
            wd = Counter()  # type: Counter[str]
            for r in in_win:
                wd[r.dst_ip] += r.length
            span = max(peak.end - peak.start, 1e-6)
            findings.append(
                Finding(
                    rule_id=info.rule_id,
                    rule_name="Traffic volume: windowed spike",
                    severity=_escalate(
                        peak.value, rc.max_bytes_per_window * rc.escalation_factor, rc.severity, rc.escalated_severity
                    ),
                    confidence=Confidence.HIGH,
                    source=src,
                    destination=wd.most_common(1)[0][0] if len(wd) == 1 else f"{len(wd)} hosts",
                    protocol="/".join(sorted({r.protocol for r in in_win})),
                    ports=sorted({r.dst_port for r in in_win if r.dst_port is not None})[:10],
                    time_start=peak.start,
                    time_end=peak.end,
                    observed_facts=[
                        f"{src} sent {_human_bytes(peak.value)} within {span:.1f} s "
                        f"(threshold {_human_bytes(rc.max_bytes_per_window)} per "
                        f"{rc.window_seconds:g} s), about {_human_bytes(peak.value / span)}/s."
                    ],
                    evidence={
                        "bytes_in_window": int(peak.value),
                        "window_seconds": round(span, 3),
                        "bytes_per_second": round(peak.value / span, 1),
                        "top_destinations_bytes": dict(wd.most_common(5)),
                    },
                    inference=common_inference,
                    explanation="Outbound volume within one window exceeds the configured limit.",
                    recommended_action=(
                        f"Identify the application on {src} responsible for the spike and verify "
                        "the destination is expected."
                    ),
                )
            )

    for f in ctx.flows:
        if f.total_bytes <= rc.max_flow_bytes:
            continue
        findings.append(
            Finding(
                rule_id=info.rule_id,
                rule_name="Traffic volume: large flow",
                severity=_escalate(
                    f.total_bytes, rc.max_flow_bytes * rc.escalation_factor, rc.severity, rc.escalated_severity
                ),
                confidence=Confidence.HIGH,
                source=f"{f.key.src_ip}:{f.key.src_port}",
                destination=f"{f.key.dst_ip}:{f.key.dst_port}",
                protocol=f.key.protocol,
                ports=[f.key.dst_port],
                time_start=f.start_time,
                time_end=f.end_time,
                observed_facts=[
                    f"Flow {f.key} carried {_human_bytes(f.total_bytes)} "
                    f"({_human_bytes(f.bytes_fwd)} from initiator, {_human_bytes(f.bytes_rev)} "
                    f"from responder) over {f.duration:.1f} s."
                ],
                evidence=f.to_dict(),
                inference=common_inference
                + (
                    " Most bytes flowed from the initiator outward (upload-shaped)."
                    if f.bytes_fwd > 4 * max(f.bytes_rev, 1)
                    else ""
                ),
                explanation="A single flow exceeded the configured byte limit.",
                recommended_action="Verify the flow's purpose and destination ownership.",
            )
        )
    return findings


DETECTORS: dict[str, Detector] = {
    "port_scan": detect_port_scan,
    "connection_burst": detect_connection_burst,
    "syn_pattern": detect_syn_pattern,
    "unusual_ports": detect_unusual_ports,
    "dns_anomaly": detect_dns_anomaly,
    "traffic_volume": detect_traffic_volume,
}


def run_detections(ctx: AnalysisContext, cfg: NetWatchConfig, only: Sequence[str] | None = None) -> list[Finding]:
    """Run every enabled detector and return findings sorted by severity then time.

    Args:
        ctx: Output of :func:`netwatch.flow_analyzer.analyze_records`.
        cfg: Thresholds and severities.
        only: Optional subset of rule keys or IDs to run.
    """
    selected: set[str] | None = None
    if only:
        selected = set()
        for item in only:
            for key, det_info in RULES_BY_KEY.items():
                if item in (key, det_info.rule_id):
                    selected.add(key)
    findings: list[Finding] = []
    for key, detector in DETECTORS.items():
        if selected is not None and key not in selected:
            continue
        if not cfg.rule_section(key).enabled:
            continue
        findings.extend(detector(ctx, cfg))
    min_sev = cfg.general.min_severity
    findings = [f for f in findings if f.severity >= min_sev]
    findings.sort(key=lambda f: (-int(f.severity), f.time_start, f.rule_id, f.source))
    return findings
