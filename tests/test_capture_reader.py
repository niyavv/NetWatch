"""Capture file validation and safe streaming."""

from __future__ import annotations

from pathlib import Path

import pytest

from netwatch.capture_reader import CaptureError, detect_format, inspect_capture, iter_frames
from netwatch.packet_parser import parse_capture
from netwatch.samples import TrafficBuilder


def _small(tmp_path: Path, fmt: str = "pcap", n: int = 5) -> Path:
    b = TrafficBuilder(seed=1)
    for i in range(n):
        b.tcp("10.0.0.1", 40000 + i, "10.0.0.2", 80, "S", 1000.0 + i)
    return b.write(tmp_path / f"small.{fmt}", fmt=fmt)


def test_detect_pcap_and_pcapng(tmp_path: Path) -> None:
    assert detect_format(_small(tmp_path, "pcap")) == "pcap"
    assert detect_format(_small(tmp_path, "pcapng")) == "pcapng"


def test_rejects_non_capture(tmp_path: Path) -> None:
    p = tmp_path / "notes.pcap"
    p.write_text("definitely not a capture file")
    with pytest.raises(CaptureError, match="Unrecognised"):
        detect_format(p)


def test_rejects_missing_empty_and_directory(tmp_path: Path) -> None:
    with pytest.raises(CaptureError, match="not found"):
        detect_format(tmp_path / "missing.pcap")
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(b"")
    with pytest.raises(CaptureError, match="too small"):
        detect_format(empty)
    with pytest.raises(CaptureError, match="Not a regular file"):
        detect_format(tmp_path)


def test_file_size_limit(tmp_path: Path) -> None:
    p = _small(tmp_path)
    with pytest.raises(CaptureError, match="above the configured limit"):
        inspect_capture(p, max_file_bytes=10)


def test_streams_all_frames_with_timestamps(tmp_path: Path) -> None:
    frames = list(iter_frames(_small(tmp_path, n=7)))
    assert [f.index for f in frames] == list(range(7))
    assert frames[0].timestamp == pytest.approx(1000.0)
    assert frames[-1].timestamp == pytest.approx(1006.0)


def test_max_packets_limit_sets_truncated(tmp_path: Path) -> None:
    records, stats = parse_capture(str(_small(tmp_path, n=10)), max_packets=4)
    assert len(records) == 4
    assert stats.truncated is True


def test_truncated_trailing_record_is_tolerated(tmp_path: Path) -> None:
    p = _small(tmp_path, n=5)
    data = p.read_bytes()
    cut = tmp_path / "cut.pcap"
    cut.write_bytes(data[:-20])  # chop the last record in half
    records, stats = parse_capture(str(cut))
    assert 1 <= len(records) <= 4
    assert stats.parsed_packets == len(records)


def test_garbage_after_valid_header(tmp_path: Path) -> None:
    p = _small(tmp_path, n=2)
    data = p.read_bytes()
    bad = tmp_path / "garbage.pcap"
    # Valid global header + one record whose length field claims ~4 GB.
    bad.write_bytes(data[:24] + b"\x00" * 8 + b"\xff\xff\xff\x7f" * 2 + b"\x00" * 16)
    records, _ = parse_capture(str(bad))
    assert records == []
