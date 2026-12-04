"""Command-line interface.

Exit codes
----------
====  =============================================================
0     Analysis completed; no finding at or above ``--fail-on``.
1     Analysis completed; at least one finding at or above ``--fail-on``.
2     Usage or configuration error.
3     The capture file could not be read (missing, not PCAP/PCAPNG, corrupt).
4     A report could not be written.
130   Interrupted (Ctrl-C).
====  =============================================================
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from netwatch import __version__
from netwatch.capture_reader import CaptureError
from netwatch.models import Severity
from netwatch.rules import RULE_CATALOG, ConfigError, NetWatchConfig, load_config

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_CAPTURE = 3
EXIT_OUTPUT = 4
EXIT_INTERRUPTED = 130

FORMATS = ("terminal", "json", "html", "text")
DEFAULT_HTML_DIR = "netwatch-results"


def _severity_arg(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _formats_arg(value: str) -> list[str]:
    items = [v.strip().lower() for v in value.split(",") if v.strip()]
    bad = [v for v in items if v not in FORMATS]
    if bad or not items:
        raise argparse.ArgumentTypeError(
            f"invalid format {', '.join(bad) or value!r}; choose from {', '.join(FORMATS)}"
        )
    return items


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser."""
    parser = argparse.ArgumentParser(
        prog="netwatch",
        description=(
            "NetWatch: offline PCAP/PCAPNG traffic analysis and heuristic anomaly detection. "
            "Reads capture files only; never captures, sends or injects packets."
        ),
        epilog="Exit codes: 0 ok, 1 findings >= --fail-on, 2 usage/config error, 3 unreadable capture, 4 output error.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    a = sub.add_parser(
        "analyze",
        help="Analyse a PCAP/PCAPNG file",
        description="Analyse an offline capture file and report heuristic findings.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  netwatch analyze capture.pcap\n"
            "  netwatch analyze capture.pcap --format json > report.json\n"
            "  netwatch analyze capture.pcap --format html\n"
            "  netwatch analyze capture.pcap --output results/\n"
            "  netwatch analyze capture.pcap --config rules.toml --fail-on HIGH"
        ),
    )
    a.add_argument("capture", type=Path, help="Path to a .pcap or .pcapng file")
    a.add_argument(
        "-f",
        "--format",
        type=_formats_arg,
        default=None,
        help="Output format(s), comma-separated: terminal, json, html, text. "
        "Default: terminal (or json,html,text with --output).",
    )
    a.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Directory to write reports and charts into (created if missing).",
    )
    a.add_argument("-c", "--config", type=Path, default=None, help="Rule config (.toml/.yaml/.yml)")
    a.add_argument(
        "--min-severity",
        type=_severity_arg,
        default=None,
        help="Only report findings at or above this severity (INFO..CRITICAL).",
    )
    a.add_argument(
        "--fail-on",
        type=_severity_arg,
        default=None,
        help="Exit with code 1 if any finding is at or above this severity.",
    )
    a.add_argument("--no-charts", action="store_true", help="Do not render PNG charts.")
    a.add_argument("--no-color", action="store_true", help="Disable ANSI colours in terminal output.")
    a.add_argument("-v", "--verbose", action="store_true", help="Show evidence and explanations.")

    r = sub.add_parser("rules", help="List detection rules and their active thresholds")
    r.add_argument("-c", "--config", type=Path, default=None, help="Rule config to apply")
    r.add_argument("--json", action="store_true", help="Print as JSON")

    g = sub.add_parser(
        "generate-sample",
        help="Write a deterministic synthetic capture (for demos and tests)",
        description="Build synthetic packets in memory and write them to a capture file. "
        "Nothing is sent on the network.",
    )
    g.add_argument("output", type=Path, help="Destination file, e.g. examples/sample.pcap")
    g.add_argument(
        "--format",
        choices=("pcap", "pcapng"),
        default=None,
        help="Capture format (default: from file extension, else pcap)",
    )
    g.add_argument("--benign", action="store_true", help="Only benign-looking traffic")
    g.add_argument("--seed", type=int, default=1337, help="Random seed (default 1337)")
    return parser


def _load_cfg(path: Path | None) -> NetWatchConfig:
    return load_config(path)


def cmd_analyze(args: argparse.Namespace) -> int:
    """Run ``netwatch analyze``."""
    from netwatch.pipeline import analyze_file
    from netwatch.reporter import render_json, render_terminal, write_reports

    cfg = _load_cfg(args.config)
    if args.min_severity is not None:
        cfg.general.min_severity = args.min_severity
    report = analyze_file(args.capture, cfg)

    formats: list[str] = args.format or (["json", "html", "text"] if args.output else ["terminal"])
    out_dir: Path | None = args.output
    file_formats = [f for f in formats if f != "terminal"]
    if out_dir is None and "html" in file_formats:
        out_dir = Path(DEFAULT_HTML_DIR)
    stdout_json = out_dir is None and "json" in file_formats

    if "terminal" in formats:
        color = not args.no_color and sys.stdout.isatty()
        print(render_terminal(report, color=color, verbose=args.verbose))
    if stdout_json:
        print(render_json(report))
        file_formats = [f for f in file_formats if f != "json"]
    if out_dir is not None and (file_formats or not args.no_charts):
        try:
            written = write_reports(report, out_dir, file_formats, charts=not args.no_charts)
        except OSError as exc:
            print(f"netwatch: error: could not write reports to {out_dir}: {exc}", file=sys.stderr)
            return EXIT_OUTPUT
        stream = sys.stderr if stdout_json or "terminal" in formats else sys.stdout
        for name, path in written.items():
            print(f"wrote {name:<32} {path}", file=stream)

    if args.fail_on is not None and any(f.severity >= args.fail_on for f in report.findings):
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_rules(args: argparse.Namespace) -> int:
    """Run ``netwatch rules``."""
    cfg = _load_cfg(args.config)
    data = cfg.to_dict()
    if args.json:
        payload = [
            {
                "rule_id": r.rule_id,
                "key": r.key,
                "name": r.name,
                "description": r.description,
                "settings": data["rules"][r.key],
            }
            for r in RULE_CATALOG
        ]
        print(json.dumps({"general": data["general"], "rules": payload}, indent=2))
        return EXIT_OK
    print(f"NetWatch {__version__} detection rules" + (f" (config: {args.config})" if args.config else " (defaults)"))
    print("")
    for r in RULE_CATALOG:
        s = data["rules"][r.key]
        state = "enabled" if s.get("enabled", True) else "DISABLED"
        print(f"{r.rule_id}  {r.name}  [{state}, severity {s['severity']} -> {s['escalated_severity']}]")
        print(f"        config key: [rules.{r.key}]")
        print(f"        {r.description}")
        for k, v in s.items():
            if k in ("enabled", "severity", "escalated_severity"):
                continue
            if isinstance(v, dict):
                v = ", ".join(f"{pk}" for pk in v) + f"  ({len(v)} entries)"
            print(f"          {k:<26} {v}")
        print("")
    return EXIT_OK


def cmd_generate(args: argparse.Namespace) -> int:
    """Run ``netwatch generate-sample``."""
    from netwatch.samples import build_benign_capture, build_demo_capture

    fmt = args.format or ("pcapng" if args.output.suffix.lower() == ".pcapng" else "pcap")
    builder = build_benign_capture if args.benign else build_demo_capture
    try:
        path = builder(args.output, fmt=fmt, seed=args.seed)
    except OSError as exc:
        print(f"netwatch: error: could not write {args.output}: {exc}", file=sys.stderr)
        return EXIT_OUTPUT
    print(f"wrote synthetic {fmt} capture: {path} ({path.stat().st_size:,} bytes)")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Returns the process exit code."""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse exits 2 on usage errors, 0 on --help
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    if args.command is None:
        parser.print_help()
        return EXIT_USAGE
    handlers = {"analyze": cmd_analyze, "rules": cmd_rules, "generate-sample": cmd_generate}
    try:
        return handlers[args.command](args)
    except ConfigError as exc:
        print(f"netwatch: config error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except CaptureError as exc:
        print(f"netwatch: capture error: {exc}", file=sys.stderr)
        return EXIT_CAPTURE
    except KeyboardInterrupt:
        print("netwatch: interrupted", file=sys.stderr)
        return EXIT_INTERRUPTED


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
