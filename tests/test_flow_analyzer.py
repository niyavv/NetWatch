"""Flow aggregation, TCP state classification, host stats and summaries."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from netwatch.flow_analyzer import build_flows, build_host_stats, build_summary, classify_tcp_state
from netwatch.models import PacketRecord
from tests.conftest import T0

C, S = "10.0.0.1", "10.0.0.2"
SYN, SA, ACK, PA, FA, RST, RA = 0x02, 0x12, 0x10, 0x18, 0x11, 0x04, 0x14


def handshake(rec: Callable[..., PacketRecord], t: float = T0, cport: int = 40000) -> list[PacketRecord]:
    return [
        rec(C, S, sport=cport, dport=80, flags=SYN, ts=t),
        rec(S, C, sport=80, dport=cport, flags=SA, ts=t + 0.01),
        rec(C, S, sport=cport, dport=80, flags=ACK, ts=t + 0.02),
    ]


def test_bidirectional_tcp_flow(rec: Callable[..., PacketRecord]) -> None:
    pkts = handshake(rec) + [
        rec(C, S, sport=40000, dport=80, flags=PA, ts=T0 + 0.03, length=500),
        rec(S, C, sport=80, dport=40000, flags=PA, ts=T0 + 0.05, length=1500),
        rec(C, S, sport=40000, dport=80, flags=FA, ts=T0 + 0.06),
        rec(S, C, sport=80, dport=40000, flags=FA, ts=T0 + 0.07),
        rec(C, S, sport=40000, dport=80, flags=ACK, ts=T0 + 0.08),
    ]
    flows = build_flows(pkts)
    assert len(flows) == 1
    f = flows[0]
    assert (f.key.src_ip, f.key.dst_ip, f.key.dst_port) == (C, S, 80)
    assert (f.packets_fwd, f.packets_rev, f.total_packets) == (5, 3, 8)
    assert f.total_bytes == 6 * 60 + 500 + 1500
    assert f.duration == pytest.approx(0.08)
    assert f.avg_packet_size == pytest.approx(f.total_bytes / 8)
    assert f.tcp_state == "complete"


def test_syn_ack_first_sets_correct_initiator(rec: Callable[..., PacketRecord]) -> None:
    pkts = handshake(rec)[1:]  # capture missed the SYN
    f = build_flows(pkts)[0]
    assert f.key.src_ip == C and f.key.dst_port == 80


def test_udp_flow(rec: Callable[..., PacketRecord]) -> None:
    pkts = [rec(C, S, "UDP", 5000, 53, ts=T0), rec(S, C, "UDP", 53, 5000, ts=T0 + 0.01)]
    flows = build_flows(pkts)
    assert len(flows) == 1 and flows[0].tcp_state == "n/a" and flows[0].packets_rev == 1


def test_idle_timeout_splits_flows(rec: Callable[..., PacketRecord]) -> None:
    pkts = [rec(C, S, "UDP", 5000, 53, ts=T0), rec(C, S, "UDP", 5000, 53, ts=T0 + 500)]
    assert len(build_flows(pkts, idle_timeout=120)) == 2
    assert len(build_flows(pkts, idle_timeout=1000)) == 1


def test_port_reuse_after_close_starts_new_flow(rec: Callable[..., PacketRecord]) -> None:
    first = handshake(rec) + [rec(C, S, sport=40000, dport=80, flags=RST, ts=T0 + 0.05)]
    second = handshake(rec, t=T0 + 1)
    assert len(build_flows(first + second)) == 2


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        ([], "established"),
        ([(C, S, 40000, 80, RST)], "reset"),
    ],
)
def test_states_after_handshake(
    rec: Callable[..., PacketRecord], extra: list[tuple[str, str, int, int, int]], expected: str
) -> None:
    pkts = handshake(rec) + [rec(a, b, sport=sp, dport=dp, flags=fl, ts=T0 + 1) for a, b, sp, dp, fl in extra]
    assert build_flows(pkts)[0].tcp_state == expected


def test_incomplete_rejected_midstream(rec: Callable[..., PacketRecord]) -> None:
    incomplete = build_flows([rec(C, S, flags=SYN), rec(C, S, flags=SYN, ts=T0 + 1)])[0]
    assert incomplete.tcp_state == "incomplete" and incomplete.syn_count == 2
    rejected = build_flows([rec(C, S, flags=SYN), rec(S, C, sport=80, dport=40000, flags=RA, ts=T0 + 0.01)])[0]
    assert rejected.tcp_state == "rejected"
    mid = build_flows([rec(C, S, flags=PA), rec(S, C, sport=80, dport=40000, flags=ACK, ts=T0 + 0.01)])[0]
    assert mid.tcp_state == "midstream"


def test_classify_non_tcp(rec: Callable[..., PacketRecord]) -> None:
    f = build_flows([rec(C, S, "ICMP", ts=T0)])[0]
    assert classify_tcp_state(f) == "n/a" and f.key.src_port == 0


def test_host_stats(rec: Callable[..., PacketRecord]) -> None:
    pkts = handshake(rec) + [
        rec(C, "10.0.0.3", sport=40001, dport=22, flags=SYN, ts=T0 + 1),
        rec(C, "10.0.0.1", "UDP", 5000, 53, ts=T0 + 2, dns_query="a.test", dns_is_response=False),
    ]
    flows = build_flows(pkts)
    hosts = build_host_stats(pkts, flows)
    h = hosts[C]
    assert h.packets_sent == 4 and h.syn_sent == 2 and h.syn_ack_received == 1
    assert len(h.unique_dst_ips) == 3 and h.unique_dst_ports == {80, 22, 53}
    assert h.dns_queries == 1 and h.flows_initiated == 3
    assert h.active_duration == pytest.approx(2.0)


def test_summary_and_timeline(rec: Callable[..., PacketRecord]) -> None:
    pkts = [rec(C, S, ts=T0 + i * 0.5, length=100, index=i) for i in range(10)]
    pkts += [rec(S, C, "UDP", 53, 6000, ts=T0 + 2, length=200)]
    flows = build_flows(pkts)
    s = build_summary(pkts, flows)
    assert s.total_packets == 11 and s.total_bytes == 1200
    assert s.protocol_packets == {"TCP": 10, "UDP": 1}
    assert s.top_sources[0] == (C, 10)
    assert s.top_dst_ports[0] == (80, 10)
    assert sum(s.timeline_bytes) == 1200 and s.timeline_bucket == 1.0
    assert len(s.timeline_bytes) == 5


def test_timeline_bucket_grows_for_long_captures(rec: Callable[..., PacketRecord]) -> None:
    pkts = [rec(C, S, ts=T0), rec(C, S, ts=T0 + 10_000)]
    s = build_summary(pkts, build_flows(pkts), max_timeline_buckets=100)
    assert len(s.timeline_bytes) <= 100 and s.timeline_bucket > 1


def test_empty_input() -> None:
    assert build_flows([]) == []
    s = build_summary([], [])
    assert s.total_packets == 0 and s.timeline_bytes == []
