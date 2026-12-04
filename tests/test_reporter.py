"""Terminal, JSON and HTML reports and charts."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from netwatch.models import CaptureStats, PacketRecord
from netwatch.pipeline import DISCLAIMER, AnalysisReport, analyze_file, analyze_records_to_report
from netwatch.reporter import fmt_bytes, render_html, render_json, render_terminal, write_reports
from netwatch.visualizer import CHARTS, render_png_bytes
from tests.conftest import T0

PNG = b"\x89PNG\r\n\x1a\n"


def _report_with_hostile_name(rec: Callable[..., PacketRecord]) -> AnalysisReport:
    evil = "<script>alert(1)</script>" + "a" * 30
    pkts = [
        rec(
            "10.0.0.7",
            "10.0.0.1",
            "UDP",
            5000,
            53,
            ts=T0 + i,
            dns_query=f"{evil}{i}.x.test",
            dns_qtype=16,
            dns_is_response=False,
        )
        for i in range(60)
    ]
    return analyze_records_to_report(pkts, CaptureStats(file_path="<b>evil</b>.pcap", parsed_packets=60))


def test_json_structure(demo_pcap: Path) -> None:
    data = json.loads(render_json(analyze_file(demo_pcap)))
    assert data["tool"] == "NetWatch" and data["disclaimer"] == DISCLAIMER
    assert set(data["observed"]) == {"capture", "summary", "top_flows_by_bytes", "top_hosts_by_packets"}
    assert data["findings_summary"]["total"] == len(data["findings"]) > 0
    f = data["findings"][0]
    assert isinstance(f["observed_facts"], list) and isinstance(f["inference"], str)
    assert f["severity"] in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert "payload" not in json.dumps(data["observed"]).lower()


def test_terminal_output(demo_pcap: Path) -> None:
    out = render_terminal(analyze_file(demo_pcap), color=False, verbose=True)
    assert DISCLAIMER in out and "OBSERVED TRAFFIC" in out and "FINDINGS" in out
    assert "Inference :" in out and "Evidence  :" in out and "\033[" not in out
    assert "\033[" in render_terminal(analyze_file(demo_pcap), color=True)


def test_html_escapes_capture_values(rec: Callable[..., PacketRecord]) -> None:
    html = render_html(_report_with_hostile_name(rec), charts_b64={})
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "<b>evil</b>" not in html
    assert "Content-Security-Policy" in html


def test_html_self_contained(demo_pcap: Path) -> None:
    html = render_html(analyze_file(demo_pcap))
    assert html.startswith("<!DOCTYPE html>")
    assert html.count("data:image/png;base64,") == len(CHARTS)
    assert "http://" not in html and "https://" not in html


def test_empty_report_renders(tmp_path: Path) -> None:
    report = analyze_records_to_report([], CaptureStats(file_path="empty.pcap"))
    assert "No rule thresholds" in render_terminal(report, color=False)
    assert "No rule thresholds" in render_html(report)
    assert all(v.startswith(PNG) for v in render_png_bytes(report).values())


def test_write_reports(demo_pcap: Path, tmp_path: Path) -> None:
    written = write_reports(analyze_file(demo_pcap), tmp_path / "out", ["json", "html", "text"])
    assert written["json"].name == "demo.report.json"
    json.loads(written["json"].read_text())
    assert "NetWatch" in written["html"].read_text()
    assert "Observed:" in written["text"].read_text()
    charts = [p for k, p in written.items() if k.startswith("chart:")]
    assert len(charts) == len(CHARTS)
    assert all(p.read_bytes().startswith(PNG) for p in charts)


def test_fmt_bytes() -> None:
    assert fmt_bytes(512) == "512 B" and fmt_bytes(2048) == "2.0 KiB"
