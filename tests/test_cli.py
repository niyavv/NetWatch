"""CLI behaviour and exit codes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from netwatch import __version__
from netwatch.cli import EXIT_CAPTURE, EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main


def test_help_and_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == 0
    assert "offline" in capsys.readouterr().out.lower()
    assert main(["analyze", "--help"]) == 0
    assert "--fail-on" in capsys.readouterr().out
    assert main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out
    assert main([]) == EXIT_USAGE


def test_analyze_terminal(demo_pcap: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["analyze", str(demo_pcap), "--no-color"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "NW-001" in out and "OBSERVED TRAFFIC" in out


def test_analyze_json_to_stdout(demo_pcap: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["analyze", str(demo_pcap), "--format", "json"]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert data["findings_summary"]["total"] > 0


def test_analyze_html_default_dir(
    demo_pcap: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["analyze", str(demo_pcap), "--format", "html", "--no-charts"]) == EXIT_OK
    assert (tmp_path / "netwatch-results" / "demo.report.html").is_file()
    assert "demo.report.html" in capsys.readouterr().out


def test_analyze_output_dir(demo_pcap: Path, tmp_path: Path) -> None:
    out = tmp_path / "results"
    assert main(["analyze", str(demo_pcap), "--output", str(out)]) == EXIT_OK
    names = {p.name for p in out.iterdir()}
    assert {"demo.report.json", "demo.report.html", "demo.report.txt", "charts"} <= names
    assert len(list((out / "charts").glob("*.png"))) == 5


def test_fail_on(demo_pcap: Path, benign_pcap: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["analyze", str(demo_pcap), "--fail-on", "HIGH", "--format", "json"]) == EXIT_FINDINGS
    assert main(["analyze", str(benign_pcap), "--fail-on", "LOW", "--format", "json"]) == EXIT_OK
    capsys.readouterr()


def test_min_severity(demo_pcap: Path, capsys: pytest.CaptureFixture[str]) -> None:
    main(["analyze", str(demo_pcap), "--format", "json", "--min-severity", "HIGH"])
    data = json.loads(capsys.readouterr().out)
    assert {f["severity"] for f in data["findings"]} <= {"HIGH", "CRITICAL"}


def test_capture_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["analyze", str(tmp_path / "missing.pcap")]) == EXIT_CAPTURE
    junk = tmp_path / "junk.pcap"
    junk.write_bytes(b"MZ\x90\x00 not a capture")
    assert main(["analyze", str(junk)]) == EXIT_CAPTURE
    assert "capture error" in capsys.readouterr().err


def test_usage_errors(demo_pcap: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["analyze", str(demo_pcap), "--format", "pdf"]) == EXIT_USAGE
    assert main(["analyze", str(demo_pcap), "--fail-on", "WHATEVER"]) == EXIT_USAGE
    bad = tmp_path / "bad.toml"
    bad.write_text("[rules.nope]\n")
    assert main(["analyze", str(demo_pcap), "--config", str(bad)]) == EXIT_USAGE
    assert "config error" in capsys.readouterr().err


def test_rules_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == EXIT_OK
    out = capsys.readouterr().out
    for rid in ("NW-001", "NW-002", "NW-003", "NW-004", "NW-005", "NW-006"):
        assert rid in out
    assert main(["rules", "--json"]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert len(data["rules"]) == 6


def test_generate_sample(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = tmp_path / "s.pcapng"
    assert main(["generate-sample", str(p)]) == EXIT_OK
    assert p.read_bytes()[:4] == b"\x0a\x0d\x0d\x0a"
    assert main(["generate-sample", str(tmp_path / "b.pcap"), "--benign"]) == EXIT_OK
    assert "wrote synthetic" in capsys.readouterr().out
