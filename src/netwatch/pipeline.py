"""End-to-end analysis pipeline: capture file -> :class:`AnalysisReport`."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from netwatch import __version__
from netwatch.detection_engine import run_detections
from netwatch.flow_analyzer import AnalysisContext, TrafficSummary, analyze_records
from netwatch.models import CaptureStats, Finding, Flow, HostStats, PacketRecord, Severity
from netwatch.packet_parser import parse_capture
from netwatch.rules import NetWatchConfig

DISCLAIMER = (
    "NetWatch findings are heuristic. They describe observed traffic patterns that may "
    "warrant investigation; they do not prove that an attack occurred."
)


@dataclass(slots=True)
class AnalysisReport:
    """Everything produced by one analysis run."""

    stats: CaptureStats
    summary: TrafficSummary
    flows: list[Flow]
    hosts: dict[str, HostStats]
    findings: list[Finding]
    config: NetWatchConfig
    generated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat(timespec="seconds"))

    @property
    def severity_counts(self) -> dict[str, int]:
        """Number of findings per severity, all levels present, highest first."""
        counts = Counter(f.severity for f in self.findings)
        return {s.name: counts.get(s, 0) for s in sorted(Severity, reverse=True)}

    @property
    def max_severity(self) -> Severity | None:
        """Highest severity among findings, or ``None`` when there are none."""
        return max((f.severity for f in self.findings), default=None)

    def to_dict(self, max_flows: int = 50) -> dict[str, Any]:
        """JSON-serialisable view.

        ``observed`` holds facts measured from the capture; ``findings`` holds rule
        output, each with its own ``observed_facts`` and a separate ``inference``.
        """
        top_flows = sorted(self.flows, key=lambda f: f.total_bytes, reverse=True)[:max_flows]
        top_hosts = sorted(self.hosts.values(), key=lambda h: h.packets_sent, reverse=True)
        return {
            "tool": "NetWatch",
            "version": __version__,
            "generated_at": self.generated_at,
            "disclaimer": DISCLAIMER,
            "observed": {
                "capture": self.stats.to_dict(),
                "summary": self.summary.to_dict(),
                "top_flows_by_bytes": [f.to_dict() for f in top_flows],
                "top_hosts_by_packets": [h.to_dict() for h in top_hosts[: self.config.general.top_n]],
            },
            "findings_summary": {
                "total": len(self.findings),
                "by_severity": self.severity_counts,
                "by_rule": dict(Counter(f.rule_id for f in self.findings).most_common()),
            },
            "findings": [f.to_dict() for f in self.findings],
            "config": self.config.to_dict(),
        }


def analyze_records_to_report(
    records: list[PacketRecord], stats: CaptureStats, config: NetWatchConfig | None = None
) -> AnalysisReport:
    """Run flow analysis and detections on already-parsed records."""
    cfg = config or NetWatchConfig()
    ctx: AnalysisContext = analyze_records(records, idle_timeout=cfg.general.idle_timeout, top_n=cfg.general.top_n)
    findings = run_detections(ctx, cfg)
    return AnalysisReport(
        stats=stats,
        summary=ctx.summary,
        flows=ctx.flows,
        hosts=ctx.hosts,
        findings=findings,
        config=cfg,
    )


def analyze_file(path: str | Path, config: NetWatchConfig | None = None) -> AnalysisReport:
    """Parse a PCAP/PCAPNG file and run the full analysis.

    Raises:
        netwatch.capture_reader.CaptureError: if the file is not a valid capture.
    """
    cfg = config or NetWatchConfig()
    records, stats = parse_capture(
        str(path), max_packets=cfg.general.max_packets, max_file_bytes=cfg.general.max_file_bytes
    )
    return analyze_records_to_report(records, stats, cfg)
