"""Shared deterministic fixtures. No test touches the network or real user traffic."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from netwatch.capture_reader import RawFrame
from netwatch.flow_analyzer import AnalysisContext, analyze_records
from netwatch.models import PacketRecord
from netwatch.rules import NetWatchConfig
from netwatch.samples import BASE_TIME, TrafficBuilder, build_benign_capture, build_demo_capture

T0 = BASE_TIME


def make_record(
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    proto: str = "TCP",
    sport: int | None = 40000,
    dport: int | None = 80,
    flags: int | None = 0x02,
    ts: float = T0,
    length: int = 60,
    index: int = 0,
    **kw: Any,
) -> PacketRecord:
    """Build a PacketRecord directly (no Scapy involved)."""
    if proto != "TCP":
        flags = kw.pop("tcp_flags", None) if "tcp_flags" in kw else None
    if proto == "ICMP":
        sport = dport = None
    return PacketRecord(
        index=index,
        timestamp=ts,
        src_ip=src,
        dst_ip=dst,
        protocol=proto,
        length=length,
        src_port=sport,
        dst_port=dport,
        tcp_flags=flags,
        **kw,
    )


@pytest.fixture
def rec() -> Callable[..., PacketRecord]:
    return make_record


@pytest.fixture
def ctx_from() -> Callable[[list[PacketRecord]], AnalysisContext]:
    def _ctx(records: list[PacketRecord]) -> AnalysisContext:
        return analyze_records(records)

    return _ctx


@pytest.fixture
def cfg() -> NetWatchConfig:
    return NetWatchConfig()


@pytest.fixture
def builder() -> TrafficBuilder:
    return TrafficBuilder(seed=42)


def frame(pkt: Any, index: int = 0, ts: float = T0) -> RawFrame:
    """Wrap a Scapy packet as a RawFrame."""
    pkt.time = ts
    return RawFrame(index=index, packet=pkt, timestamp=ts)


@pytest.fixture(scope="session")
def demo_pcap(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_demo_capture(tmp_path_factory.mktemp("demo") / "demo.pcap")


@pytest.fixture(scope="session")
def demo_pcapng(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_demo_capture(tmp_path_factory.mktemp("demo_ng") / "demo.pcapng", fmt="pcapng")


@pytest.fixture(scope="session")
def benign_pcap(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_benign_capture(tmp_path_factory.mktemp("benign") / "benign.pcap")
