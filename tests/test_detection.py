"""Detection rules: true positives, threshold edges and false-positive guards."""

from __future__ import annotations

import re
from collections.abc import Callable

import pytest

from netwatch.detection_engine import (
    detect_connection_burst,
    detect_dns_anomaly,
    detect_port_scan,
    detect_syn_pattern,
    detect_traffic_volume,
    detect_unusual_ports,
    peak_distinct,
    peak_sum,
    registered_domain,
    run_detections,
    shannon_entropy,
)
from netwatch.flow_analyzer import AnalysisContext
from netwatch.models import Confidence, PacketRecord, Severity
from netwatch.rules import NetWatchConfig
from netwatch.samples import TrafficBuilder
from tests.conftest import T0

Ctx = Callable[[list[PacketRecord]], AnalysisContext]
Rec = Callable[..., PacketRecord]
SYN, SA, RA, ACK, PA = 0x02, 0x12, 0x14, 0x10, 0x18
SCANNER, TARGET = "10.0.0.66", "10.0.0.20"


def scan(
    rec: Rec, nports: int, interval: float = 0.01, open_ports: tuple[int, ...] = (), reply: bool = True
) -> list[PacketRecord]:
    out = []
    for i, port in enumerate(range(1, nports + 1)):
        t = T0 + i * interval
        out.append(rec(SCANNER, TARGET, sport=50000 + i, dport=port, flags=SYN, ts=t, index=len(out)))
        if reply:
            flags = SA if port in open_ports else RA
            out.append(rec(TARGET, SCANNER, sport=port, dport=50000 + i, flags=flags, ts=t + 0.001))
    return out


# ---------------------------------------------------------------- helpers
def test_sliding_window_helpers() -> None:
    items = [(0.0, "a"), (1.0, "b"), (2.0, "a"), (10.0, "c"), (10.5, "d"), (11.0, "e")]
    p = peak_distinct(items, window=2.0)
    assert p.value == 3 and p.start == 10.0
    s = peak_sum([(0.0, 1.0), (0.5, 1.0), (5.0, 1.0)], window=1.0)
    assert s.value == 2 and s.count == 2
    assert peak_sum([], 1.0).value == 0


def test_entropy_and_domain() -> None:
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == pytest.approx(2.0)
    assert registered_domain("x.y.example.com") == "example.com"
    assert registered_domain("localhost") == "localhost"


# ---------------------------------------------------------------- NW-001
def test_port_scan_detected(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    findings = detect_port_scan(ctx_from(scan(rec, 50, open_ports=(22,))), cfg)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "NW-001" and f.source == SCANNER and f.destination == TARGET
    assert f.evidence["unique_dst_ports"] == 50
    assert f.evidence["open_ports_observed"] == [22]
    assert f.severity == Severity.MEDIUM
    assert f.confidence == Confidence.HIGH


def test_port_scan_escalates(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    f = detect_port_scan(ctx_from(scan(rec, 150)), cfg)[0]
    assert f.severity == Severity.HIGH


def test_port_scan_below_threshold(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    assert detect_port_scan(ctx_from(scan(rec, 19)), cfg) == []


def test_slow_scan_outside_window(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    # 40 ports, one every 5 s: at most 13 distinct ports fit in any 60 s window.
    assert detect_port_scan(ctx_from(scan(rec, 40, interval=5.0)), cfg) == []
    cfg.port_scan.window_seconds = 300
    assert len(detect_port_scan(ctx_from(scan(rec, 40, interval=5.0)), cfg)) == 1


def test_server_replies_to_many_ephemeral_ports_is_not_a_scan(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    """False-positive guard: a busy web server answering one client's 100 connections."""
    pkts: list[PacketRecord] = []
    for i in range(100):
        t, cp = T0 + i * 0.05, 40000 + i
        pkts += [
            rec("10.0.0.5", "10.0.0.80", sport=cp, dport=443, flags=SYN, ts=t),
            rec("10.0.0.80", "10.0.0.5", sport=443, dport=cp, flags=SA, ts=t + 0.001),
            rec("10.0.0.5", "10.0.0.80", sport=cp, dport=443, flags=ACK, ts=t + 0.002),
        ]
    assert detect_port_scan(ctx_from(pkts), cfg) == []
    assert detect_syn_pattern(ctx_from(pkts), cfg) == []


def test_null_scan_counted(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    pkts = [rec(SCANNER, TARGET, sport=50000 + p, dport=p, flags=0, ts=T0 + p * 0.01) for p in range(1, 31)]
    f = detect_port_scan(ctx_from(pkts), cfg)
    assert len(f) == 1
    assert any("without SYN" in fact for fact in f[0].observed_facts)


def test_midstream_ack_traffic_not_counted(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    pkts = [rec(SCANNER, TARGET, sport=50000 + p, dport=p, flags=PA, ts=T0 + p * 0.01) for p in range(1, 31)]
    assert detect_port_scan(ctx_from(pkts), cfg) == []


def test_host_sweep(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    pkts = [rec(SCANNER, f"10.0.1.{i}", sport=50000 + i, dport=445, flags=SYN, ts=T0 + i * 0.01) for i in range(1, 41)]
    f = [x for x in detect_port_scan(ctx_from(pkts), cfg) if "sweep" in x.rule_name]
    assert len(f) == 1 and f[0].ports == [445] and f[0].evidence["unique_dst_hosts"] == 40


# ---------------------------------------------------------------- NW-002
def test_connection_burst(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    pkts = [rec("10.0.0.9", "10.0.0.80", "UDP", 30000 + i, 9999, ts=T0 + i * 0.01) for i in range(150)]
    f = detect_connection_burst(ctx_from(pkts), cfg)
    assert len(f) == 1 and f[0].rule_name == "Connection burst" and f[0].evidence["new_flows"] == 150


def test_no_burst_when_spread_out(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    pkts = [rec("10.0.0.9", "10.0.0.80", "UDP", 30000 + i, 9999, ts=T0 + i * 0.5) for i in range(150)]
    assert detect_connection_burst(ctx_from(pkts), cfg) == []


def test_packet_burst(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    cfg.connection_burst.max_packets = 100
    pkts = [rec("10.0.0.9", "10.0.0.80", "UDP", 30000, 9999, ts=T0 + i * 0.001) for i in range(200)]
    f = detect_connection_burst(ctx_from(pkts), cfg)
    assert [x.rule_name for x in f] == ["Packet rate burst"]


# ---------------------------------------------------------------- NW-003
def test_syn_pattern_from_source(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    pkts = scan(rec, 80, reply=False)
    f = detect_syn_pattern(ctx_from(pkts), cfg)
    assert len(f) == 1
    assert f[0].evidence["syn_sent"] == 80 and f[0].evidence["syn_ack_received"] == 0
    assert "not evidence of an attack" in f[0].inference


def test_syn_pattern_with_answers_is_quiet(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    pkts = scan(rec, 80, open_ports=tuple(range(1, 81)))
    assert detect_syn_pattern(ctx_from(pkts), cfg) == []


def test_syn_pattern_below_min_count(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    assert detect_syn_pattern(ctx_from(scan(rec, 49, reply=False)), cfg) == []


def test_syn_toward_destination(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    pkts = [rec(f"10.9.0.{i % 20}", TARGET, sport=1000 + i, dport=80, flags=SYN, ts=T0 + i * 0.01) for i in range(200)]
    f = detect_syn_pattern(ctx_from(pkts), cfg)
    assert [x.rule_name for x in f] == ["SYN-heavy pattern toward destination"]
    assert f[0].evidence["unique_sources"] == 20


# ---------------------------------------------------------------- NW-004
def _session(b: TrafficBuilder, port: int) -> None:
    b.tcp_session("10.0.0.5", 41000, "10.0.0.40", port, T0)


def _ctx_from_builder(b: TrafficBuilder, ctx_from: Ctx) -> AnalysisContext:
    from netwatch.capture_reader import RawFrame
    from netwatch.packet_parser import parse_packet

    recs = []
    for i, p in enumerate(sorted(b.packets, key=lambda x: float(x.time))):
        r = parse_packet(RawFrame(i, p.__class__(bytes(p)), float(p.time))).record
        if r is not None:
            recs.append(r)
    return ctx_from(recs)


def test_unusual_port_answered(builder: TrafficBuilder, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    _session(builder, 23)
    f = detect_unusual_ports(_ctx_from_builder(builder, ctx_from), cfg)
    assert len(f) == 1 and f[0].ports == [23]
    assert f[0].severity == Severity.MEDIUM  # 23 is in elevated_ports and the session completed


def test_unusual_port_normal_severity(builder: TrafficBuilder, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    _session(builder, 3306)
    f = detect_unusual_ports(_ctx_from_builder(builder, ctx_from), cfg)
    assert len(f) == 1 and f[0].severity == Severity.LOW and "MySQL" in f[0].rule_name


def test_unusual_port_common_port_ignored(builder: TrafficBuilder, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    _session(builder, 443)
    assert detect_unusual_ports(_ctx_from_builder(builder, ctx_from), cfg) == []


def test_unusual_port_unanswered_and_allowlist(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    ctx = ctx_from([rec("10.0.0.5", "10.0.0.40", dport=3389, flags=SYN)])
    assert detect_unusual_ports(ctx, cfg) == []
    cfg.unusual_ports.include_unanswered = True
    assert len(detect_unusual_ports(ctx, cfg)) == 1
    cfg.unusual_ports.allowed_sources = ["10.0.0.5"]
    assert detect_unusual_ports(ctx, cfg) == []


# ---------------------------------------------------------------- NW-005
def dns_q(rec: Rec, name: str, t: float, src: str = "10.0.0.7", qtype: int = 1) -> PacketRecord:
    return rec(src, "10.0.0.1", "UDP", 50000, 53, ts=t, dns_query=name, dns_qtype=qtype, dns_is_response=False)


def dns_r(rec: Rec, name: str, t: float, rcode: int, dst: str = "10.0.0.7") -> PacketRecord:
    return rec("10.0.0.1", dst, "UDP", 53, 50000, ts=t, dns_query=name, dns_is_response=True, dns_rcode=rcode)


def test_dns_high_rate(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    pkts = [dns_q(rec, "www.example.com", T0 + i * 0.1) for i in range(250)]
    names = [f.rule_name for f in detect_dns_anomaly(ctx_from(pkts), cfg)]
    assert names == ["DNS anomaly: high query rate"]


def test_dns_tunnel_like(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    b = TrafficBuilder(seed=3)
    pkts = [dns_q(rec, f"{b.random_label(40)}.t.exfil.test", T0 + i, qtype=16) for i in range(120)]
    names = {f.rule_name for f in detect_dns_anomaly(ctx_from(pkts), cfg)}
    assert "DNS anomaly: long or high-entropy query names" in names
    assert "DNS anomaly: many unique subdomains of exfil.test" in names
    assert "DNS anomaly: high TXT query count" in names


def test_dns_examples_can_be_suppressed(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    b = TrafficBuilder(seed=3)
    pkts = [dns_q(rec, f"{b.random_label(40)}.exfil.test", T0 + i) for i in range(20)]
    cfg.dns_anomaly.include_query_examples = False
    for f in detect_dns_anomaly(ctx_from(pkts), cfg):
        assert f.evidence.get("examples", []) == []


def test_dns_nxdomain(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    pkts = []
    for i in range(30):
        pkts.append(dns_q(rec, f"x{i}.example", T0 + i))
        pkts.append(dns_r(rec, f"x{i}.example", T0 + i + 0.01, rcode=3 if i < 25 else 0))
    f = [x for x in detect_dns_anomaly(ctx_from(pkts), cfg) if "NXDOMAIN" in x.rule_name]
    assert len(f) == 1 and f[0].evidence["nxdomain"] == 25


def test_dns_benign_names_quiet(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    names = [
        "www.example.com",
        "mail.example.com",
        "login.microsoftonline.example",
        "api.github.example",
        "fonts.googleapis.example",
    ]
    pkts = []
    for i in range(100):
        n = names[i % len(names)]
        pkts += [dns_q(rec, n, T0 + i * 2), dns_r(rec, n, T0 + i * 2 + 0.01, rcode=0)]
    assert detect_dns_anomaly(ctx_from(pkts), cfg) == []


# ---------------------------------------------------------------- NW-006
def test_traffic_volume(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    pkts = [
        rec("10.0.0.90", "10.0.0.7", sport=50000, dport=443, flags=PA, length=1500, ts=T0 + i * 0.01)
        for i in range(2000)
    ]  # 3 MB in 20 s
    ctx = ctx_from(pkts)
    assert detect_traffic_volume(ctx, cfg) == []
    cfg.traffic_volume.max_bytes_per_window = 1_000_000
    cfg.traffic_volume.max_flow_bytes = 2_000_000
    cfg.traffic_volume.max_bytes_per_source = 2_500_000
    names = sorted(f.rule_name for f in detect_traffic_volume(ctx, cfg))
    assert names == ["Traffic volume: large flow", "Traffic volume: source total", "Traffic volume: windowed spike"]


# ---------------------------------------------------------------- engine
def test_engine_disable_and_min_severity(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    ctx = ctx_from(scan(rec, 150, reply=False))
    all_ids = {f.rule_id for f in run_detections(ctx, cfg)}
    assert {"NW-001", "NW-002", "NW-003"} <= all_ids
    cfg.port_scan.enabled = False
    assert "NW-001" not in {f.rule_id for f in run_detections(ctx, cfg)}
    cfg.general.min_severity = Severity.MEDIUM
    assert all(f.severity >= Severity.MEDIUM for f in run_detections(ctx, cfg))
    assert {f.rule_id for f in run_detections(ctx, NetWatchConfig(), only=["NW-003"])} == {"NW-003"}


def test_findings_sorted_and_complete(rec: Rec, ctx_from: Ctx, cfg: NetWatchConfig) -> None:
    findings = run_detections(ctx_from(scan(rec, 150, reply=False)), cfg)
    sev = [int(f.severity) for f in findings]
    assert sev == sorted(sev, reverse=True)
    for f in findings:
        d = f.to_dict()
        for key in (
            "rule_id",
            "severity",
            "source",
            "destination",
            "protocol",
            "ports",
            "time_start",
            "time_end",
            "evidence",
            "explanation",
            "recommended_action",
            "confidence",
            "observed_facts",
            "inference",
        ):
            assert d[key] not in (None, "") or key == "ports"
        assert f.time_end >= f.time_start


def test_no_finding_claims_a_confirmed_attack(demo_pcap: object) -> None:
    from netwatch.pipeline import analyze_file

    report = analyze_file(str(demo_pcap))
    banned = re.compile(r"\b(confirmed|proves?|definitely|attack detected|compromised)\b", re.I)
    for f in report.findings:
        text = " ".join([f.rule_name, f.inference, f.explanation, *f.observed_facts])
        assert not banned.search(text), text
