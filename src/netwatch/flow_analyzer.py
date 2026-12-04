"""Aggregation of packet metadata into flows, host statistics and summaries.

Flow identification
-------------------
A flow is a *bidirectional* conversation identified by the 5-tuple
``(protocol, ip_a, port_a, ip_b, port_b)``. Packets in both directions map to
the same flow. ICMP and other port-less protocols use port ``0``.

The **initiator** (reported as the flow's source) is the sender of the first
packet seen, except when that first packet is a TCP SYN-ACK: then the receiver
is the initiator, because a SYN-ACK is always sent by the responder.

A flow ends and a new one with the same 5-tuple starts when:

* no packet has been seen for ``idle_timeout`` seconds (default 120 s), or
* a TCP flow was already closed (RST seen, or FIN from both sides) and a new
  initial SYN arrives (port reuse).

Incomplete TCP sessions
-----------------------
Every TCP flow gets a ``tcp_state`` once aggregation finishes:

=============  ===============================================================
``complete``    3-way handshake seen and FIN seen from both sides.
``established`` Handshake seen but no close; the capture ended or the flow
                went idle while open.
``reset``       Handshake seen, then a RST.
``rejected``    SYN answered with RST and no SYN-ACK (closed port).
``incomplete``  SYN(s) sent but no SYN-ACK or RST seen (filtered, dropped or
                the capture missed the reply).
``midstream``   No SYN seen; the capture started after the connection opened.
=============  ===============================================================

Incomplete and rejected sessions are kept, never discarded: they are exactly
what the SYN-pattern and port-scan detectors need.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from netwatch.models import (
    TCP_ACK,
    TCP_FIN,
    TCP_RST,
    Flow,
    FlowKey,
    HostStats,
    PacketRecord,
)

DEFAULT_IDLE_TIMEOUT = 120.0
DEFAULT_TIMELINE_BUCKET = 1.0

_EndpointPair = tuple[str, str, int, int, str]  # (ip_lo, ip_hi, port_lo, port_hi, proto)


def _unordered_key(rec: PacketRecord) -> _EndpointPair:
    a = (rec.src_ip, rec.src_port or 0)
    b = (rec.dst_ip, rec.dst_port or 0)
    lo, hi = (a, b) if a <= b else (b, a)
    return (lo[0], hi[0], lo[1], hi[1], rec.protocol)


def _new_flow(rec: PacketRecord) -> Flow:
    sport, dport = rec.src_port or 0, rec.dst_port or 0
    if rec.is_syn_ack:  # responder spoke first; flip so the initiator is the source
        key = FlowKey(rec.protocol, rec.dst_ip, dport, rec.src_ip, sport)
    else:
        key = FlowKey(rec.protocol, rec.src_ip, sport, rec.dst_ip, dport)
    return Flow(key=key, start_time=rec.timestamp, end_time=rec.timestamp, first_flags=rec.tcp_flags)


def _is_closed(flow: Flow) -> bool:
    return flow.rst_count > 0 or flow.fin_count >= 2


def _add_packet(flow: Flow, rec: PacketRecord) -> None:
    forward = rec.src_ip == flow.key.src_ip and (rec.src_port or 0) == flow.key.src_port
    if forward:
        flow.packets_fwd += 1
        flow.bytes_fwd += rec.length
    else:
        flow.packets_rev += 1
        flow.bytes_rev += rec.length
    flow.start_time = min(flow.start_time, rec.timestamp)
    flow.end_time = max(flow.end_time, rec.timestamp)
    flags = rec.tcp_flags
    if flags is None:
        return
    if rec.is_syn:
        flow.syn_count += 1
    elif rec.is_syn_ack:
        flow.syn_ack_count += 1
    if flags & TCP_FIN:
        flow.fin_count += 1
    if flags & TCP_RST:
        flow.rst_count += 1
    if flags == TCP_ACK:
        flow.ack_only_count += 1


def classify_tcp_state(flow: Flow) -> str:
    """Return the TCP session state label described in the module docstring."""
    if flow.key.protocol != "TCP":
        return "n/a"
    if flow.syn_count == 0 and flow.syn_ack_count == 0:
        return "midstream"
    if flow.syn_ack_count == 0:
        return "rejected" if flow.rst_count else "incomplete"
    if flow.rst_count:
        return "reset"
    if flow.fin_count >= 2:
        return "complete"
    return "established"


def build_flows(records: Iterable[PacketRecord], idle_timeout: float = DEFAULT_IDLE_TIMEOUT) -> list[Flow]:
    """Aggregate packet records into bidirectional flows (sorted by start time)."""
    ordered = sorted(records, key=lambda r: (r.timestamp, r.index))
    active: dict[_EndpointPair, Flow] = {}
    finished: list[Flow] = []
    for rec in ordered:
        ukey = _unordered_key(rec)
        flow = active.get(ukey)
        if flow is not None:
            idle = rec.timestamp - flow.end_time > idle_timeout
            reused = rec.is_syn and _is_closed(flow)
            if idle or reused:
                finished.append(flow)
                flow = None
        if flow is None:
            flow = _new_flow(rec)
            active[ukey] = flow
        _add_packet(flow, rec)
    finished.extend(active.values())
    for f in finished:
        f.tcp_state = classify_tcp_state(f)
    finished.sort(key=lambda f: (f.start_time, str(f.key)))
    return finished


def build_host_stats(records: Iterable[PacketRecord], flows: Iterable[Flow]) -> dict[str, HostStats]:
    """Per-source behaviour summary keyed by IP address."""
    hosts: dict[str, HostStats] = {}

    def host(ip: str, ts: float) -> HostStats:
        h = hosts.get(ip)
        if h is None:
            h = HostStats(ip=ip, first_seen=ts, last_seen=ts)
            hosts[ip] = h
        return h

    for rec in records:
        h = host(rec.src_ip, rec.timestamp)
        h.packets_sent += 1
        h.bytes_sent += rec.length
        h.first_seen = min(h.first_seen, rec.timestamp)
        h.last_seen = max(h.last_seen, rec.timestamp)
        h.unique_dst_ips.add(rec.dst_ip)
        if rec.dst_port is not None and rec.protocol in ("TCP", "UDP"):
            h.unique_dst_ports.add(rec.dst_port)
        if rec.is_syn:
            h.syn_sent += 1
        if rec.is_syn_ack:
            host(rec.dst_ip, rec.timestamp).syn_ack_received += 1
        if rec.dns_query is not None and rec.dns_is_response is False:
            h.dns_queries += 1
    for flow in flows:
        if flow.key.src_ip in hosts:
            hosts[flow.key.src_ip].flows_initiated += 1
    return hosts


@dataclass(slots=True)
class TrafficSummary:
    """Capture-wide aggregates used by reports and charts."""

    total_packets: int = 0
    total_bytes: int = 0
    total_flows: int = 0
    protocol_packets: dict[str, int] = field(default_factory=dict)
    protocol_bytes: dict[str, int] = field(default_factory=dict)
    top_sources: list[tuple[str, int]] = field(default_factory=list)
    top_destinations: list[tuple[str, int]] = field(default_factory=list)
    top_dst_ports: list[tuple[int, int]] = field(default_factory=list)
    top_pairs: list[tuple[str, str, int]] = field(default_factory=list)
    tcp_states: dict[str, int] = field(default_factory=dict)
    timeline_bucket: float = DEFAULT_TIMELINE_BUCKET
    timeline_start: float = 0.0
    timeline_bytes: list[int] = field(default_factory=list)
    timeline_packets: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable representation."""
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "total_flows": self.total_flows,
            "protocol_packets": self.protocol_packets,
            "protocol_bytes": self.protocol_bytes,
            "top_sources": [{"ip": ip, "packets": n} for ip, n in self.top_sources],
            "top_destinations": [{"ip": ip, "packets": n} for ip, n in self.top_destinations],
            "top_dst_ports": [{"port": p, "packets": n} for p, n in self.top_dst_ports],
            "top_pairs": [{"src": s, "dst": d, "flows": n} for s, d, n in self.top_pairs],
            "tcp_states": self.tcp_states,
            "timeline": {
                "bucket_seconds": self.timeline_bucket,
                "start": self.timeline_start,
                "bytes": self.timeline_bytes,
                "packets": self.timeline_packets,
            },
        }


def build_summary(
    records: list[PacketRecord],
    flows: list[Flow],
    top_n: int = 10,
    max_timeline_buckets: int = 600,
) -> TrafficSummary:
    """Compute capture-wide traffic aggregates.

    The timeline bucket starts at 1 s and grows so there are at most
    ``max_timeline_buckets`` buckets, keeping charts readable for long captures.
    """
    s = TrafficSummary(total_packets=len(records), total_flows=len(flows))
    proto_p: Counter[str] = Counter()
    proto_b: Counter[str] = Counter()
    srcs: Counter[str] = Counter()
    dsts: Counter[str] = Counter()
    ports: Counter[int] = Counter()
    for r in records:
        s.total_bytes += r.length
        proto_p[r.protocol] += 1
        proto_b[r.protocol] += r.length
        srcs[r.src_ip] += 1
        dsts[r.dst_ip] += 1
    # Destination (service) ports are taken from flows, so reply packets to a client's
    # ephemeral port count toward the service port they answer, not the ephemeral port.
    for f in flows:
        if f.key.protocol in ("TCP", "UDP"):
            ports[f.key.dst_port] += f.total_packets
    pairs: Counter[tuple[str, str]] = Counter((f.key.src_ip, f.key.dst_ip) for f in flows)
    s.protocol_packets = dict(proto_p.most_common())
    s.protocol_bytes = dict(proto_b.most_common())
    s.top_sources = srcs.most_common(top_n)
    s.top_destinations = dsts.most_common(top_n)
    s.top_dst_ports = ports.most_common(top_n)
    s.top_pairs = [(a, b, n) for (a, b), n in pairs.most_common(top_n)]
    s.tcp_states = dict(Counter(f.tcp_state for f in flows if f.key.protocol == "TCP").most_common())

    if records:
        start = min(r.timestamp for r in records)
        end = max(r.timestamp for r in records)
        span = end - start
        bucket = DEFAULT_TIMELINE_BUCKET
        while span / bucket >= max_timeline_buckets:
            bucket *= 2
        n = int(span // bucket) + 1
        tb = [0] * n
        tp = [0] * n
        for r in records:
            i = min(n - 1, int((r.timestamp - start) // bucket))
            tb[i] += r.length
            tp[i] += 1
        s.timeline_bucket, s.timeline_start = bucket, start
        s.timeline_bytes, s.timeline_packets = tb, tp
    return s


@dataclass(slots=True)
class AnalysisContext:
    """Everything the detection engine and reporters need."""

    records: list[PacketRecord]
    flows: list[Flow]
    hosts: dict[str, HostStats]
    summary: TrafficSummary


def analyze_records(
    records: list[PacketRecord], idle_timeout: float = DEFAULT_IDLE_TIMEOUT, top_n: int = 10
) -> AnalysisContext:
    """Build flows, host statistics and the traffic summary in one call."""
    flows = build_flows(records, idle_timeout=idle_timeout)
    hosts = build_host_stats(records, flows)
    summary = build_summary(records, flows, top_n=top_n)
    return AnalysisContext(records=records, flows=flows, hosts=hosts, summary=summary)


def group_by(records: Iterable[PacketRecord], *attrs: str) -> dict[tuple[Any, ...], list[PacketRecord]]:
    """Group records by the given attribute names, preserving time order."""
    out: dict[tuple[Any, ...], list[PacketRecord]] = defaultdict(list)
    for r in records:
        out[tuple(getattr(r, a) for a in attrs)].append(r)
    return dict(out)
