#!/usr/bin/env python3
"""
PyEvtxSentinel - Forensic Windows Event Log Security Analyzer.

Usage:
    python main.py --logs samples/sample_logs.json --rules rules/rules.yaml
    python main.py --logs export.evtx --rules rules/rules.yaml --allowlist rules/allowlist.yaml --format html --output report.html
    python main.py --live-channel Security --max-events 500 --min-severity MEDIUM
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from analyzer import RuleLoadError, SecurityEventAnalyzer
from loaders import LogLoadError, load_events, load_live_windows_events
from reporters import to_console, to_html, to_json, to_markdown

FORMATTERS = {
    "console": to_console,
    "json": to_json,
    "markdown": to_markdown,
    "html": to_html,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="PyEvtxSentinel - Forensic Event Log Security Parser"
    )
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "--logs", help="Path to a JSON/JSONL export or native .evtx file"
    )
    source_group.add_argument(
        "--live-channel",
        help="Read directly from a live Windows Event Log channel (e.g., Security, System)",
    )
    parser.add_argument(
        "--max-events",
        type=int,
        default=500,
        help="Maximum recent events to pull when using --live-channel (default: 500)",
    )
    parser.add_argument(
        "--rules", default="rules/rules.yaml", help="Path to YAML rule file"
    )
    parser.add_argument(
        "--allowlist",
        help="Optional path to YAML allowlist file (e.g., rules/allowlist.yaml)",
    )
    parser.add_argument(
        "--format",
        choices=["console", "json", "markdown", "html"],
        default="console",
        help="Output format (default: console)",
    )
    parser.add_argument(
        "--output", help="Write report to this file instead of stdout"
    )
    parser.add_argument(
        "--min-severity",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="LOW",
        help="Only report findings at or above this severity",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )

    severity_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    min_rank = severity_rank[args.min_severity]

    try:
        if args.live_channel:
            events = load_live_windows_events(args.live_channel, args.max_events)
        else:
            events = load_events(args.logs)
        analyzer = SecurityEventAnalyzer(args.rules, allowlist_path=args.allowlist)
    except (LogLoadError, RuleLoadError) as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 1

    findings = analyzer.analyze_all(events)
    findings = [f for f in findings if severity_rank[f.severity] >= min_rank]

    report = FORMATTERS[args.format](findings, len(events))

    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        print(f"[+] Report written to {args.output} ({len(findings)} finding(s))")
    else:
        print(report)

    return 0 if not findings else 2  # non-zero exit if findings exist (CI-friendly)


if __name__ == "__main__":
    sys.exit(main())
