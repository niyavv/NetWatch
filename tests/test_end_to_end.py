"""Full pipeline on synthetic captures."""

from __future__ import annotations

import hashlib
from pathlib import Path

from netwatch.pipeline import analyze_file
from netwatch.rules import load_config
from netwatch.samples import build_demo_capture

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _sig(path: Path) -> list[tuple[str, str, str, str]]:
    return [(f.rule_id, f.rule_name, f.source, f.severity.name) for f in analyze_file(path).findings]


def test_demo_capture_expected_findings(demo_pcap: Path) -> None:
    report = analyze_file(demo_pcap)
    st = report.stats
    assert st.malformed_packets == 2 and st.skipped_non_ip == 3
    assert st.parsed_packets == st.total_frames - 5
    names = {(f.rule_id, f.rule_name, f.source) for f in report.findings}
    expected = {
        ("NW-001", "Potential port scan (vertical)", "192.168.1.66"),
        ("NW-001", "Potential host sweep (horizontal)", "192.168.1.66"),
        ("NW-002", "Connection burst", "192.168.1.66"),
        ("NW-003", "SYN-heavy pattern from source", "192.168.1.66"),
        ("NW-003", "SYN-heavy pattern toward destination", "40 sources"),
        ("NW-005", "DNS anomaly: many unique subdomains of exfil-demo.test", "192.168.1.77"),
        ("NW-005", "DNS anomaly: high TXT query count", "192.168.1.77"),
        ("NW-005", "DNS anomaly: high NXDOMAIN ratio", "192.168.1.78"),
    }
    assert expected <= names
    ports = {(f.source, f.ports[0]) for f in report.findings if f.rule_id == "NW-004"}
    assert ports == {("192.168.1.11", 23), ("192.168.1.50", 4444)}
    # Benign clients never appear as the source of a finding.
    assert not {f.source for f in report.findings} & {"192.168.1.10", "192.168.1.12"}
    # Volume rule is quiet at default thresholds...
    assert "NW-006" not in {f.rule_id for f in report.findings}


def test_lab_config_enables_volume_finding(demo_pcap: Path) -> None:
    report = analyze_file(demo_pcap, load_config(EXAMPLES / "lab-rules.toml"))
    vol = [f for f in report.findings if f.rule_id == "NW-006"]
    assert vol and all(f.source.startswith("192.168.1.90") for f in vol)


def test_pcapng_matches_pcap(demo_pcap: Path, demo_pcapng: Path) -> None:
    assert _sig(demo_pcap) == _sig(demo_pcapng)


def test_benign_baseline_has_no_findings(benign_pcap: Path) -> None:
    """False-positive baseline: ordinary web/DNS/ICMP traffic must not trigger any rule."""
    report = analyze_file(benign_pcap)
    assert report.stats.parsed_packets > 1000
    assert report.findings == []


def test_generation_is_deterministic(tmp_path: Path) -> None:
    a = build_demo_capture(tmp_path / "a.pcap")
    b = build_demo_capture(tmp_path / "b.pcap")
    assert hashlib.sha256(a.read_bytes()).digest() == hashlib.sha256(b.read_bytes()).digest()


def test_shipped_sample_is_analysable() -> None:
    sample = EXAMPLES / "sample.pcap"
    report = analyze_file(sample)
    assert report.findings and report.stats.file_format == "pcap"
