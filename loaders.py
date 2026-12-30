"""
PyEvtxSentinel - Log loaders.

Supports:
  * JSON exports (object, list of dicts, or newline-delimited JSONL) - always available.
  * Native .evtx binary files - requires the optional `python-evtx` package.
  * Live Windows Event Logs (Windows-only) via built-in `wevtutil` - no extra packages needed.
"""

from __future__ import annotations

import json
import logging
import platform
import subprocess
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

logger = logging.getLogger("pyevtxsentinel")

EVTX_NAMESPACE = "{http://schemas.microsoft.com/win/2004/08/events/event}"


class LogLoadError(Exception):
    """Raised when a log file cannot be read or parsed."""


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def load_json_events(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return []

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        # Fall back to NDJSON / JSONL (common for Windows Event Forwarding / SIEM exports)
        lines = [line.strip() for line in raw.splitlines() if line.strip()]
        if len(lines) > 1:
            try:
                parsed_lines = [json.loads(line) for line in lines]
                if all(isinstance(item, dict) for item in parsed_lines):
                    return parsed_lines
            except json.JSONDecodeError:
                pass
        raise LogLoadError(f"Malformed JSON in {path}: {exc}") from exc

    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise LogLoadError("JSON log file must contain an object or a list of objects")
    return data


def _extract_userdata(element: ET.Element, target: dict[str, Any]) -> None:
    """Recursively flatten <UserData> leaf tags into the event's EventData dict
    (needed for Windows events like 1102 where fields live under <UserData>)."""
    for child in element:
        children = list(child)
        if children:
            _extract_userdata(child, target)
        else:
            name = _strip_ns(child.tag)
            if name and child.text is not None:
                target[name] = child.text


def _xml_to_event(xml_str: str) -> dict[str, Any]:
    """Flatten a single <Event> XML record into a normalized event dict."""
    root = ET.fromstring(xml_str)
    system = root.find(f"{EVTX_NAMESPACE}System")
    event: dict[str, Any] = {}

    if system is not None:
        eid_el = system.find(f"{EVTX_NAMESPACE}EventID")
        if eid_el is not None and eid_el.text and eid_el.text.strip().isdigit():
            event["EventID"] = int(eid_el.text.strip())
        time_el = system.find(f"{EVTX_NAMESPACE}TimeCreated")
        if time_el is not None:
            event["TimeCreated"] = time_el.get("SystemTime")
        comp_el = system.find(f"{EVTX_NAMESPACE}Computer")
        if comp_el is not None and comp_el.text:
            event["Computer"] = comp_el.text
        chan_el = system.find(f"{EVTX_NAMESPACE}Channel")
        if chan_el is not None and chan_el.text:
            event["Channel"] = chan_el.text
        prov_el = system.find(f"{EVTX_NAMESPACE}Provider")
        if prov_el is not None and prov_el.get("Name"):
            event["Provider"] = prov_el.get("Name")

    data_fields: dict[str, Any] = {}
    event_data_el = root.find(f"{EVTX_NAMESPACE}EventData")
    if event_data_el is not None:
        for idx, d in enumerate(event_data_el.findall(f"{EVTX_NAMESPACE}Data")):
            name = d.get("Name") or f"Data_{idx}"
            data_fields[name] = d.text

    user_data_el = root.find(f"{EVTX_NAMESPACE}UserData")
    if user_data_el is not None:
        _extract_userdata(user_data_el, data_fields)

    event["EventData"] = data_fields
    return event


def load_evtx_events(path: Path) -> list[dict[str, Any]]:
    try:
        import Evtx.Evtx as evtx  # type: ignore
    except ImportError as exc:
        raise LogLoadError(
            "Reading native .evtx files requires the optional 'python-evtx' "
            "package. Install it with: pip install python-evtx"
        ) from exc

    events: list[dict[str, Any]] = []
    with evtx.Evtx(str(path)) as log:
        for record in log.records():
            try:
                events.append(_xml_to_event(record.xml()))
            except ET.ParseError as exc:
                logger.warning("Skipping unparsable record: %s", exc)
    return events


def load_live_windows_events(channel: str = "Security", max_events: int = 500) -> list[dict[str, Any]]:
    """Read recent events directly from a live Windows Event Log channel via wevtutil.
    Note: Reading the 'Security' channel requires running as Administrator."""
    if platform.system() != "Windows":
        raise LogLoadError(
            "Live Windows Event Log reading is only available on Windows. "
            "On other OSes, load an exported .evtx or .json file instead."
        )

    cmd = ["wevtutil", "qe", channel, f"/c:{max_events}", "/rd:true", "/f:xml"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise LogLoadError(f"Failed to invoke wevtutil: {exc}") from exc

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        raise LogLoadError(
            f"wevtutil failed for channel '{channel}' (try running as Administrator): {err}"
        )

    wrapped_xml = f"<Events>{proc.stdout}</Events>"
    try:
        root = ET.fromstring(wrapped_xml)
    except ET.ParseError as exc:
        raise LogLoadError(f"Failed to parse wevtutil XML output: {exc}") from exc

    events: list[dict[str, Any]] = []
    for child in root:
        try:
            events.append(_xml_to_event(ET.tostring(child, encoding="unicode")))
        except ET.ParseError as exc:
            logger.warning("Skipping unparsable live event: %s", exc)
    return events


def load_events(path: str | Path) -> list[dict[str, Any]]:
    """Dispatch to the right loader based on file extension."""
    path = Path(path)
    if not path.exists():
        raise LogLoadError(f"Log file not found: {path}")

    if path.suffix.lower() == ".evtx":
        return load_evtx_events(path)
    return load_json_events(path)
