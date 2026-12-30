"""
PyEvtxSentinel - Report generators (console / Markdown / HTML / JSON).
"""

from __future__ import annotations

import base64
import html
import json
from datetime import datetime, timezone
import sys
from pathlib import Path

from analyzer import Finding, sort_findings_chronologically

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_COLOR = {
    "CRITICAL": "#7f1d1d",
    "HIGH": "#b91c1c",
    "MEDIUM": "#b45309",
    "LOW": "#1d4ed8",
}

ASSETS_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent)) / "assets"


def _escape_md(value: object) -> str:
    """Escape pipe characters and collapse newlines so Markdown tables stay intact."""
    text = str(value) if value is not None else "-"
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _inline_logo_img_tag() -> str:
    logo_path = ASSETS_DIR / "logo_header.png"
    if not logo_path.exists():
        return ""
    b64 = base64.b64encode(logo_path.read_bytes()).decode("ascii")
    return (
        f"<img src='data:image/png;base64,{b64}' alt='PyEvtxSentinel' "
        "style='width:40px;height:40px;border-radius:8px;vertical-align:middle;margin-right:12px;'>"
    )


def to_console(findings: list[Finding], total_events: int) -> str:
    ordered = sort_findings_chronologically(findings)
    lines = [f"[*] Analyzed {total_events} event(s)."]
    for f in ordered:
        lines.append(f"[{f.severity}] EID {f.event_id} - {f.rule_name}: {f.description}")
    lines.append(f"\n[+] Analysis complete. Total security findings: {len(ordered)}")
    return "\n".join(lines)


def to_json(findings: list[Finding], total_events: int | None = None) -> str:
    ordered = sort_findings_chronologically(findings)
    return json.dumps([f.to_dict() for f in ordered], indent=2, default=str)


def to_markdown(findings: list[Finding], total_events: int) -> str:
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    ordered = sort_findings_chronologically(findings)
    lines = [
        "# PyEvtxSentinel Findings Timeline",
        f"*Generated {generated} - {total_events} event(s) analyzed, "
        f"{len(ordered)} finding(s)*",
        "",
        "| Timestamp | Severity | Event ID | Rule | Description | ATT&CK |",
        "|---|---|---|---|---|---|",
    ]
    for f in ordered:
        attack = ", ".join(f.mitre_attack) if f.mitre_attack else "-"
        lines.append(
            f"| {_escape_md(f.timestamp or '-')} | {_escape_md(f.severity)} | "
            f"{_escape_md(f.event_id)} | {_escape_md(f.rule_name)} | "
            f"{_escape_md(f.description)} | {_escape_md(attack)} |"
        )
    return "\n".join(lines)


def to_html(findings: list[Finding], total_events: int) -> str:
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    ordered = sort_findings_chronologically(findings)
    logo_html = _inline_logo_img_tag()
    rows = []
    for f in ordered:
        color = SEVERITY_COLOR.get(f.severity, "#374151")
        attack = ", ".join(f.mitre_attack) if f.mitre_attack else "-"
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(f.timestamp or '-'), quote=True)}</td>"
            f"<td><span style='background:{color};color:#fff;padding:2px 8px;"
            f"border-radius:4px;font-size:12px'>{html.escape(str(f.severity), quote=True)}</span></td>"
            f"<td>{html.escape(str(f.event_id), quote=True)}</td>"
            f"<td>{html.escape(str(f.rule_name), quote=True)}</td>"
            f"<td>{html.escape(str(f.description), quote=True)}</td>"
            f"<td>{html.escape(str(attack), quote=True)}</td>"
            "</tr>"
        )
    rows_html = "\n".join(rows) if rows else "<tr><td colspan='6'>No findings.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PyEvtxSentinel Report</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, sans-serif; margin: 2rem; color: #111827; }}
  .brand {{ display: flex; align-items: center; margin-bottom: 0.4rem; }}
  h1 {{ margin: 0; font-size: 1.6rem; }}
  .meta {{ color: #6b7280; margin-bottom: 1.5rem; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e5e7eb; font-size: 14px; }}
  th {{ background: #f9fafb; }}
</style>
</head>
<body>
  <div class="brand">{logo_html}<h1>PyEvtxSentinel Findings Timeline</h1></div>
  <div class="meta">Generated {generated} &middot; {total_events} event(s) analyzed &middot; {len(ordered)} finding(s)</div>
  <table>
    <thead><tr><th>Timestamp</th><th>Severity</th><th>Event ID</th><th>Rule</th><th>Description</th><th>ATT&amp;CK</th></tr></thead>
    <tbody>
{rows_html}
    </tbody>
  </table>
</body>
</html>
"""
