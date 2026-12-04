"""Matplotlib charts for traffic summaries and findings.

Charts are rendered with the non-interactive ``Agg`` backend, so no display is
needed. Every chart is a single series with labelled axes, so identity never
depends on colour alone. Severity bars use a reserved status palette and are
always labelled on the axis and with their count.
"""

from __future__ import annotations

import base64
import io
from collections.abc import Callable
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
from matplotlib.axes import Axes
from matplotlib.figure import Figure
from matplotlib.ticker import FuncFormatter, MaxNLocator

from netwatch.models import Severity
from netwatch.pipeline import AnalysisReport

# Palette (light surface): one series hue, recessive ink and grid.
SURFACE = "#ffffff"
INK = "#191919"
INK_2 = "#666666"
GRID = "#e7e7e7"
SERIES = "#257de0"
SEVERITY_COLORS = {
    Severity.INFO: "#9c9c9c",
    Severity.LOW: "#84b9f3",
    Severity.MEDIUM: "#fbb315",
    Severity.HIGH: "#f18a59",
    Severity.CRITICAL: "#dc3c3d",
}

CHART_TITLES = {
    "protocol_distribution": "Protocol distribution",
    "top_sources": "Top source IPs",
    "top_dst_ports": "Top destination ports",
    "traffic_volume": "Traffic volume over time",
    "findings_by_severity": "Findings by severity",
}


def _style(ax: Axes, title: str, subtitle: str | None = None) -> None:
    ax.set_facecolor(SURFACE)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK_2, labelsize=9, length=0)
    ax.set_title(title, loc="left", fontsize=12, color=INK, fontweight="bold", pad=18)
    if subtitle:
        ax.text(0, 1.02, subtitle, transform=ax.transAxes, fontsize=9, color=INK_2, va="bottom")


def _new_fig(width: float = 7.0, height: float = 3.6) -> tuple[Figure, Axes]:
    fig, ax = plt.subplots(figsize=(width, height), dpi=110)
    fig.patch.set_facecolor(SURFACE)
    return fig, ax


def _empty(ax: Axes, msg: str = "No data") -> None:
    ax.text(0.5, 0.5, msg, ha="center", va="center", color=INK_2, transform=ax.transAxes)
    ax.set_xticks([])
    ax.set_yticks([])


def _human(n: float) -> str:
    for unit in ("", "K", "M", "G"):
        if abs(n) < 1000:
            return f"{n:.0f}{unit}" if unit == "" else f"{n:.1f}{unit}"
        n /= 1000
    return f"{n:.1f}T"


def _hbar(ax: Axes, labels: list[str], values: list[int], xlabel: str) -> None:
    if not values:
        _empty(ax)
        return
    labels, values = labels[::-1], values[::-1]  # largest on top
    bars = ax.barh(labels, values, color=SERIES, height=0.6, edgecolor=SURFACE, linewidth=2)
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.set_xlabel(xlabel, color=INK_2, fontsize=9)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: _human(v)))
    vmax = max(values)
    for bar, v in zip(bars, values, strict=True):
        ax.text(
            bar.get_width() + vmax * 0.01,
            bar.get_y() + bar.get_height() / 2,
            _human(v),
            va="center",
            fontsize=8,
            color=INK,
        )
    ax.set_xlim(0, vmax * 1.12)


def chart_protocols(report: AnalysisReport) -> Figure:
    """Packets per protocol (horizontal bar)."""
    fig, ax = _new_fig()
    pp = report.summary.protocol_packets
    _style(ax, CHART_TITLES["protocol_distribution"], "Packets per protocol")
    _hbar(ax, list(pp), list(pp.values()), "Packets")
    fig.tight_layout()
    return fig


def chart_top_sources(report: AnalysisReport) -> Figure:
    """Top source IPs by packets sent."""
    fig, ax = _new_fig()
    top = report.summary.top_sources
    _style(ax, CHART_TITLES["top_sources"], "Packets sent")
    _hbar(ax, [ip for ip, _ in top], [n for _, n in top], "Packets")
    fig.tight_layout()
    return fig


def chart_top_ports(report: AnalysisReport) -> Figure:
    """Top TCP/UDP destination ports by packet count."""
    fig, ax = _new_fig()
    top = report.summary.top_dst_ports
    _style(ax, CHART_TITLES["top_dst_ports"], "Packets in flows to each TCP/UDP service port")
    _hbar(ax, [str(p) for p, _ in top], [n for _, n in top], "Packets")
    fig.tight_layout()
    return fig


def chart_volume(report: AnalysisReport) -> Figure:
    """Bytes per time bucket (line)."""
    fig, ax = _new_fig(height=3.2)
    s = report.summary
    _style(ax, CHART_TITLES["traffic_volume"], f"Bytes per {s.timeline_bucket:g} s bucket")
    if not s.timeline_bytes:
        _empty(ax)
    else:
        xs = [i * s.timeline_bucket for i in range(len(s.timeline_bytes))]
        ax.plot(xs, s.timeline_bytes, color=SERIES, linewidth=2)
        ax.fill_between(xs, s.timeline_bytes, color=SERIES, alpha=0.08, linewidth=0)
        ax.yaxis.grid(True, color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        ax.set_xlabel("Seconds since first packet", color=INK_2, fontsize=9)
        ax.set_ylabel("Bytes", color=INK_2, fontsize=9)
        ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: _human(v)))
        ax.set_ylim(bottom=0)
        ax.set_xlim(0, max(xs[-1], s.timeline_bucket))
    fig.tight_layout()
    return fig


def chart_severity(report: AnalysisReport) -> Figure:
    """Number of findings per severity level."""
    fig, ax = _new_fig(height=3.2)
    _style(ax, CHART_TITLES["findings_by_severity"], "Heuristic findings, not confirmed incidents")
    levels = list(Severity)
    counts = report.severity_counts
    values = [counts[s.name] for s in levels]
    bars = ax.bar(
        [s.name for s in levels],
        values,
        color=[SEVERITY_COLORS[s] for s in levels],
        width=0.6,
        edgecolor=SURFACE,
        linewidth=2,
    )
    ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    top = max(values) if any(values) else 1
    ax.set_ylim(0, top * 1.2)
    for bar, v in zip(bars, values, strict=True):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + top * 0.02,
            str(v),
            ha="center",
            va="bottom",
            fontsize=9,
            color=INK,
        )
    fig.tight_layout()
    return fig


CHARTS: dict[str, Callable[[AnalysisReport], Figure]] = {
    "protocol_distribution": chart_protocols,
    "top_sources": chart_top_sources,
    "top_dst_ports": chart_top_ports,
    "traffic_volume": chart_volume,
    "findings_by_severity": chart_severity,
}


def _to_png(fig: Figure) -> bytes:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", facecolor=SURFACE)
    plt.close(fig)
    return buf.getvalue()


def render_png_bytes(report: AnalysisReport) -> dict[str, bytes]:
    """Render every chart to PNG bytes, keyed by chart name."""
    return {name: _to_png(fn(report)) for name, fn in CHARTS.items()}


def render_base64(report: AnalysisReport) -> dict[str, str]:
    """Render every chart as a base64 PNG string (for embedding in HTML)."""
    return {k: base64.b64encode(v).decode("ascii") for k, v in render_png_bytes(report).items()}


def save_charts(report: AnalysisReport, out_dir: str | Path) -> dict[str, Path]:
    """Write every chart as ``<name>.png`` under ``out_dir`` and return the paths."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    for name, data in render_png_bytes(report).items():
        p = out / f"{name}.png"
        p.write_bytes(data)
        paths[name] = p
    return paths
