"""Terminal, JSON and HTML report rendering.

Every report has the same two-part structure:

1. **Observed traffic** - counts and aggregates measured from the capture.
2. **Findings** - heuristic rule output. Each finding lists its observed facts
   and, separately, the inference drawn from them.

All values from the capture (IP addresses, DNS names) are HTML-escaped in the
HTML report, and the HTML is fully self-contained: no external scripts, fonts or
images are loaded.
"""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from netwatch import __version__
from netwatch.models import Finding, Severity
from netwatch.pipeline import DISCLAIMER, AnalysisReport

_ANSI = {
    Severity.INFO: "\033[37m",
    Severity.LOW: "\033[36m",
    Severity.MEDIUM: "\033[33m",
    Severity.HIGH: "\033[91m",
    Severity.CRITICAL: "\033[1;31m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"


def fmt_ts(ts: float) -> str:
    """Format an epoch timestamp as UTC ISO-8601 with milliseconds."""
    try:
        return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "Z"
    except (OverflowError, OSError, ValueError):
        return f"{ts:.3f}"


def fmt_bytes(n: float) -> str:
    """Human-readable byte count (binary units)."""
    for unit in ("B", "KiB", "MiB", "GiB"):
        if abs(n) < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GiB"  # pragma: no cover


# --------------------------------------------------------------------------- JSON
def render_json(report: AnalysisReport, indent: int = 2) -> str:
    """Serialise the report to JSON."""
    return json.dumps(report.to_dict(), indent=indent, default=str)


# --------------------------------------------------------------------------- terminal
def render_terminal(report: AnalysisReport, color: bool = True, verbose: bool = False) -> str:
    """Plain-text report for a terminal."""

    def c(text: str, code: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    st, sm = report.stats, report.summary
    lines: list[str] = []
    rule = "=" * 72
    lines += [rule, c(f"NetWatch {__version__} - offline traffic analysis report", _BOLD), rule]
    lines.append(c(DISCLAIMER, _DIM))
    lines.append("")
    lines.append(c("OBSERVED TRAFFIC", _BOLD))
    lines.append(f"  File            : {st.file_path} ({st.file_format}, {fmt_bytes(st.file_size)})")
    if st.first_timestamp is not None and st.last_timestamp is not None:
        lines.append(
            f"  Time span       : {fmt_ts(st.first_timestamp)} -> {fmt_ts(st.last_timestamp)} ({st.duration:.2f} s)"
        )
    lines.append(
        f"  Frames          : {st.total_frames} read, {st.parsed_packets} IP packets analysed, "
        f"{st.skipped_non_ip} non-IP skipped, {st.malformed_packets} malformed"
    )
    if st.truncated:
        lines.append(
            c("  WARNING: packet limit reached; analysis covers a prefix of the file.", _ANSI[Severity.MEDIUM])
        )
    lines.append(f"  Volume          : {fmt_bytes(sm.total_bytes)} in {sm.total_flows} flows")
    proto = ", ".join(f"{k} {v}" for k, v in sm.protocol_packets.items()) or "-"
    lines.append(f"  Protocols (pkts): {proto}")
    if sm.tcp_states:
        lines.append("  TCP flow states : " + ", ".join(f"{k} {v}" for k, v in sm.tcp_states.items()))
    lines.append("  Top sources     : " + (", ".join(f"{ip} ({n})" for ip, n in sm.top_sources[:5]) or "-"))
    lines.append("  Top dst ports   : " + (", ".join(f"{p} ({n})" for p, n in sm.top_dst_ports[:8]) or "-"))
    lines.append("")

    counts = report.severity_counts
    lines.append(c(f"FINDINGS ({len(report.findings)})", _BOLD))
    lines.append("  " + "  ".join(c(f"{k}: {v}", _ANSI[Severity[k]]) for k, v in counts.items()))
    if not report.findings:
        lines.append("  No rule thresholds were exceeded.")
    for i, f in enumerate(report.findings, 1):
        lines.append("")
        lines.append(_finding_header(i, f, c))
        lines.append(
            f"     {f.source} -> {f.destination}  [{f.protocol}"
            + (f" ports {_ports_str(f.ports)}" if f.ports else "")
            + "]"
        )
        lines.append(f"     {fmt_ts(f.time_start)} -> {fmt_ts(f.time_end)}")
        lines.append("     Observed:")
        for fact in f.observed_facts:
            lines.append(f"       - {fact}")
        lines.append(f"     Inference : {f.inference}")
        if verbose:
            lines.append(f"     Why       : {f.explanation}")
            lines.append(f"     Evidence  : {json.dumps(f.evidence, default=str)}")
        lines.append(f"     Action    : {f.recommended_action}")
    lines.append(rule)
    return "\n".join(lines)


def _ports_str(ports: list[int]) -> str:
    s = ",".join(map(str, ports[:10]))
    return s + ("..." if len(ports) > 10 else "")


def _finding_header(i: int, f: Finding, c: Any) -> str:
    sev = c(f"[{f.severity.name}]", _ANSI[f.severity])
    return f"  {i:>2}. {sev} {f.rule_id} {f.rule_name}  (confidence: {f.confidence.name})"


# --------------------------------------------------------------------------- HTML
_CSS = """
:root{--surface:#fff;--page:#f9f9f9;--ink:#191919;--ink2:#666;--grid:#e7e7e7;--accent:#257de0;
--info:#9c9c9c;--low:#84b9f3;--medium:#fbb315;--high:#f18a59;--critical:#dc3c3d}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);
font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1100px;margin:0 auto;padding:32px 24px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:36px 0 12px;border-bottom:1px solid var(--grid);padding-bottom:6px}
.sub{color:var(--ink2);margin:0}.note{background:#fff8e6;border:1px solid #f5dfa3;border-radius:8px;padding:10px 14px;margin:16px 0}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.tile{background:var(--surface);border:1px solid var(--grid);border-radius:10px;padding:12px 14px}
.tile .v{font-size:22px;font-weight:600}.tile .k{color:var(--ink2);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(460px,1fr));gap:14px}
.charts figure{margin:0;background:var(--surface);border:1px solid var(--grid);border-radius:10px;padding:8px}
.charts img{width:100%;height:auto;display:block}
table{border-collapse:collapse;width:100%;background:var(--surface);border:1px solid var(--grid);border-radius:10px;overflow:hidden;font-size:13px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--grid);vertical-align:top}
th{color:var(--ink2);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em;background:#fcfcfc}
td.num{text-align:right;font-variant-numeric:tabular-nums}
.badge{display:inline-block;border-radius:999px;padding:1px 9px;font-size:11px;font-weight:700;letter-spacing:.04em;color:#fff}
.badge.INFO{background:var(--info)}.badge.LOW{background:var(--low);color:#0b0b0b}.badge.MEDIUM{background:var(--medium);color:#0b0b0b}
.badge.HIGH{background:var(--high);color:#0b0b0b}.badge.CRITICAL{background:var(--critical)}
.finding{background:var(--surface);border:1px solid var(--grid);border-left:5px solid var(--info);border-radius:10px;padding:14px 18px;margin:12px 0}
.finding.LOW{border-left-color:var(--low)}.finding.MEDIUM{border-left-color:var(--medium)}
.finding.HIGH{border-left-color:var(--high)}.finding.CRITICAL{border-left-color:var(--critical)}
.finding h3{margin:0 0 6px;font-size:15px}.meta{color:var(--ink2);font-size:12.5px}
.finding dl{display:grid;grid-template-columns:130px 1fr;gap:4px 12px;margin:10px 0 0}
.finding dt{color:var(--ink2);font-weight:600}.finding dd{margin:0}
.finding ul{margin:0;padding-left:18px}code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
pre{background:#f6f6f6;border-radius:6px;padding:8px;overflow:auto;margin:0;white-space:pre-wrap;word-break:break-all}
details summary{cursor:pointer;color:var(--ink2)}footer{color:var(--ink2);font-size:12px;margin-top:40px}
"""


def _e(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _tile(label: str, value: Any) -> str:
    return f'<div class="tile"><div class="k">{_e(label)}</div><div class="v">{_e(value)}</div></div>'


def _finding_html(i: int, f: Finding) -> str:
    facts = "".join(f"<li>{_e(x)}</li>" for x in f.observed_facts)
    ports = _e(_ports_str(f.ports)) if f.ports else "&ndash;"
    evidence = _e(json.dumps(f.evidence, indent=2, default=str))
    sev = f.severity.name
    return f"""
<article class="finding {sev}">
  <h3><span class="badge {sev}">{sev}</span> {i}. {_e(f.rule_id)} &middot; {_e(f.rule_name)}</h3>
  <div class="meta">Confidence: <b>{_e(f.confidence.name)}</b> &middot; {_e(f.source)} &rarr; {_e(f.destination)}
   &middot; {_e(f.protocol)} ports {ports} &middot; {_e(fmt_ts(f.time_start))} &rarr; {_e(fmt_ts(f.time_end))}</div>
  <dl>
    <dt>Observed facts</dt><dd><ul>{facts}</ul></dd>
    <dt>Inference</dt><dd>{_e(f.inference)}</dd>
    <dt>Explanation</dt><dd>{_e(f.explanation)}</dd>
    <dt>Recommended action</dt><dd>{_e(f.recommended_action)}</dd>
    <dt>Evidence</dt><dd><details><summary>Show evidence JSON</summary><pre>{evidence}</pre></details></dd>
  </dl>
</article>"""


def render_html(report: AnalysisReport, charts_b64: dict[str, str] | None = None) -> str:
    """Render a self-contained HTML report.

    Args:
        report: Analysis output.
        charts_b64: Optional base64 PNG charts from :func:`netwatch.visualizer.render_base64`.
            Pass ``None`` to render the charts here, or ``{}`` to omit them.
    """
    if charts_b64 is None:
        from netwatch.visualizer import render_base64

        charts_b64 = render_base64(report)
    from netwatch.visualizer import CHART_TITLES

    st, sm = report.stats, report.summary
    counts = report.severity_counts
    tiles = "".join(
        [
            _tile("IP packets", f"{sm.total_packets:,}"),
            _tile("Bytes", fmt_bytes(sm.total_bytes)),
            _tile("Flows", f"{sm.total_flows:,}"),
            _tile("Duration", f"{st.duration:.1f} s"),
            _tile("Malformed", st.malformed_packets),
            _tile("Findings", len(report.findings)),
        ]
    )
    charts = "".join(
        f'<figure><img alt="{_e(CHART_TITLES.get(k, k))}" src="data:image/png;base64,{v}"></figure>'
        for k, v in charts_b64.items()
    )
    sev_row = "".join(f'<td class="num"><span class="badge {k}">{k}</span> {v}</td>' for k, v in counts.items())
    proto_rows = "".join(
        f"<tr><td>{_e(p)}</td><td class='num'>{n:,}</td><td class='num'>{_e(fmt_bytes(sm.protocol_bytes.get(p, 0)))}</td></tr>"
        for p, n in sm.protocol_packets.items()
    )
    src_rows = "".join(f"<tr><td>{_e(ip)}</td><td class='num'>{n:,}</td></tr>" for ip, n in sm.top_sources)
    port_rows = "".join(f"<tr><td>{_e(p)}</td><td class='num'>{n:,}</td></tr>" for p, n in sm.top_dst_ports)
    pair_rows = "".join(
        f"<tr><td>{_e(a)}</td><td>{_e(b)}</td><td class='num'>{n:,}</td></tr>" for a, b, n in sm.top_pairs
    )
    top_flows = sorted(report.flows, key=lambda f: f.total_bytes, reverse=True)[:15]
    flow_rows = "".join(
        f"<tr><td>{_e(f.key.protocol)}</td><td>{_e(f.key.src_ip)}:{f.key.src_port}</td>"
        f"<td>{_e(f.key.dst_ip)}:{f.key.dst_port}</td><td class='num'>{f.total_packets:,}</td>"
        f"<td class='num'>{_e(fmt_bytes(f.total_bytes))}</td><td class='num'>{f.duration:.2f}</td>"
        f"<td>{_e(f.tcp_state)}</td></tr>"
        for f in top_flows
    )
    findings_html = "".join(_finding_html(i, f) for i, f in enumerate(report.findings, 1)) or (
        "<p>No rule thresholds were exceeded.</p>"
    )
    span = (
        f"{fmt_ts(st.first_timestamp)} &rarr; {fmt_ts(st.last_timestamp)}"
        if st.first_timestamp is not None and st.last_timestamp is not None
        else "&ndash;"
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'">
<title>NetWatch report - {_e(Path(st.file_path).name)}</title><style>{_CSS}</style></head>
<body><main>
<h1>NetWatch traffic analysis</h1>
<p class="sub">{_e(st.file_path)} &middot; {_e(st.file_format)} &middot; {span} &middot; generated {_e(report.generated_at)}</p>
<div class="note"><b>Heuristic analysis.</b> {_e(DISCLAIMER)}</div>

<h2>1. Observed traffic</h2>
<div class="tiles">{tiles}</div>
<p class="meta">{st.total_frames:,} frames read &middot; {st.parsed_packets:,} IP packets analysed &middot;
{st.skipped_non_ip:,} non-IP frames skipped &middot; {st.malformed_packets:,} malformed packets excluded
{"&middot; <b>packet limit reached, file only partially analysed</b>" if st.truncated else ""}</p>
<div class="charts">{charts}</div>

<h2>Protocols</h2>
<table><tr><th>Protocol</th><th>Packets</th><th>Bytes</th></tr>{proto_rows}</table>
<h2>Top sources and destination ports</h2>
<div class="charts">
<table><tr><th>Source IP</th><th>Packets</th></tr>{src_rows}</table>
<table><tr><th>Destination port</th><th>Packets</th></tr>{port_rows}</table>
</div>
<h2>Most frequent source &rarr; destination pairs</h2>
<table><tr><th>Source</th><th>Destination</th><th>Flows</th></tr>{pair_rows}</table>
<h2>Largest flows</h2>
<table><tr><th>Proto</th><th>Initiator</th><th>Responder</th><th>Packets</th><th>Bytes</th><th>Duration (s)</th><th>TCP state</th></tr>{flow_rows}</table>

<h2>2. Findings (inferred, heuristic)</h2>
<table><tr>{sev_row}</tr></table>
{findings_html}

<footer>NetWatch {_e(__version__)} &middot; offline metadata-only analysis; no packet payloads are stored in this report.</footer>
</main></body></html>
"""


def write_reports(
    report: AnalysisReport,
    out_dir: str | Path,
    formats: list[str],
    charts: bool = True,
    stem: str | None = None,
) -> dict[str, Path]:
    """Write the requested report formats (``json``, ``html``, ``text``) plus charts.

    Returns a mapping of artefact name to path.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    base = stem or Path(report.stats.file_path).stem or "netwatch"
    written: dict[str, Path] = {}
    charts_b64: dict[str, str] = {}
    if charts or "html" in formats:
        import base64

        from netwatch.visualizer import render_png_bytes

        pngs = render_png_bytes(report)
        if charts:
            chart_dir = out / "charts"
            chart_dir.mkdir(exist_ok=True)
            for name, data in pngs.items():
                p = chart_dir / f"{name}.png"
                p.write_bytes(data)
                written[f"chart:{name}"] = p
        charts_b64 = {k: base64.b64encode(v).decode("ascii") for k, v in pngs.items()}
    if "json" in formats:
        p = out / f"{base}.report.json"
        p.write_text(render_json(report), encoding="utf-8")
        written["json"] = p
    if "html" in formats:
        p = out / f"{base}.report.html"
        p.write_text(render_html(report, charts_b64), encoding="utf-8")
        written["html"] = p
    if "text" in formats:
        p = out / f"{base}.report.txt"
        p.write_text(render_terminal(report, color=False, verbose=True), encoding="utf-8")
        written["text"] = p
    return written
