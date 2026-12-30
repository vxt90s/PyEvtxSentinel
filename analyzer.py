"""
PyEvtxSentinel - Core analysis engine.

Evaluates Windows Security/System Event Log entries against a configurable
YAML ruleset with:
  * Channel-aware matching (`channel: Security` / `System`) to prevent cross-channel false positives
  * Dotted-path nested field matching (case-insensitive, type-tolerant, wildcards/lists)
  * Per-rule noise exclusions (`exclude_fields`) to suppress Windows background chatter
  * Global local allowlist (`allowlist.yaml`) for known-good users, IPs, services, and hosts
  * Time-window threshold correlation (e.g., brute-force / password-spray bursts)
  * Multi-Event-ID rules (e.g., [4728, 4732, 4756] for privileged group changes)
"""

from __future__ import annotations

import fnmatch
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger("pyevtxsentinel")


class RuleLoadError(Exception):
    """Raised when a rule or allowlist file is missing, malformed, or invalid."""


@dataclass
class Finding:
    rule_name: str
    severity: str
    description: str
    event_id: int
    timestamp: str | None
    mitre_attack: list[str] = field(default_factory=list)
    event_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_name": self.rule_name,
            "severity": self.severity,
            "description": self.description,
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "mitre_attack": self.mitre_attack,
            "event_data": self.event_data,
        }


REQUIRED_RULE_KEYS = {"name", "event_id", "severity", "description"}
VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def sort_findings_chronologically(findings: list[Finding]) -> list[Finding]:
    """Return findings sorted chronologically with undated entries placed last."""
    return sorted(findings, key=lambda f: (f.timestamp is None, f.timestamp or ""))


def _normalize_event_id(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isdigit():
            return int(stripped)
    return None


def _normalize_event_id_list(value: Any) -> list[int] | None:
    if isinstance(value, list):
        ids = [_normalize_event_id(v) for v in value]
        if not ids or any(v is None for v in ids):
            return None
        return [v for v in ids if v is not None]
    single = _normalize_event_id(value)
    return [single] if single is not None else None


def _value_matches(actual: Any, expected: Any) -> bool:
    """Case-insensitive, type-tolerant match supporting lists and '*'/'?' globs."""
    if actual is None:
        return False
    if isinstance(expected, list):
        return any(_value_matches(actual, item) for item in expected)

    actual_str = str(actual).strip().lower()
    expected_str = str(expected).strip().lower()
    if "*" in expected_str or "?" in expected_str:
        return fnmatch.fnmatchcase(actual_str, expected_str)
    return actual_str == expected_str


def _parse_iso_timestamp(ts: str | None) -> datetime | None:
    if not ts or not isinstance(ts, str):
        return None
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    if "." in cleaned:
        head, rest = cleaned.split(".", 1)
        frac = ""
        tz_part = ""
        for idx, ch in enumerate(rest):
            if ch in "+-":
                frac = rest[:idx]
                tz_part = rest[idx:]
                break
        else:
            frac = rest
        cleaned = f"{head}.{frac[:6]}{tz_part}"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


class SecurityEventAnalyzer:
    """Loads a YAML ruleset (and optional allowlist) and evaluates events against it."""

    def __init__(
        self,
        rule_path: str | Path,
        allowlist_path: str | Path | None = None,
    ):
        self.rule_path = Path(rule_path)
        self.rules: list[dict[str, Any]] = self._load_rules(self.rule_path)
        self.allowlist: dict[str, list[str]] = (
            self._load_allowlist(Path(allowlist_path)) if allowlist_path else {}
        )
        self.suppressed_count: int = 0
        logger.info("Loaded %d rule(s) from %s", len(self.rules), self.rule_path)

    def _load_allowlist(self, path: Path) -> dict[str, list[str]]:
        if not path.exists():
            raise RuleLoadError(f"Allowlist file not found: {path}")
        with path.open("r", encoding="utf-8") as f:
            try:
                data = yaml.safe_load(f) or {}
            except yaml.YAMLError as exc:
                raise RuleLoadError(f"Malformed YAML in {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise RuleLoadError("Allowlist file root must be a YAML mapping")

        normalized: dict[str, list[str]] = {}
        for key in ("users", "ips", "services", "computers"):
            raw = data.get(key) or []
            if not isinstance(raw, list):
                raise RuleLoadError(f"Allowlist '{key}' must be a list")
            normalized[key] = [str(item) for item in raw if item is not None]
        return normalized

    def _load_rules(self, path: Path) -> list[dict[str, Any]]:
        if not path.exists():
            raise RuleLoadError(f"Rule file not found: {path}")

        with path.open("r", encoding="utf-8") as f:
            try:
                data = yaml.safe_load(f) or {}
            except yaml.YAMLError as exc:
                raise RuleLoadError(f"Malformed YAML in {path}: {exc}") from exc

        if not isinstance(data, dict):
            raise RuleLoadError("Rule file root must be a YAML mapping")

        rules = data.get("rules", [])
        if not isinstance(rules, list):
            raise RuleLoadError("'rules' key must be a list")

        validated: list[dict[str, Any]] = []
        for i, rule in enumerate(rules):
            if not isinstance(rule, dict):
                raise RuleLoadError(f"Rule #{i} must be a mapping, got {type(rule).__name__}")

            missing = REQUIRED_RULE_KEYS - rule.keys()
            if missing:
                raise RuleLoadError(f"Rule #{i} missing required keys: {missing}")

            severity = rule.get("severity")
            if not isinstance(severity, str) or severity.upper() not in VALID_SEVERITIES:
                raise RuleLoadError(
                    f"Rule '{rule['name']}' has invalid severity "
                    f"'{severity}' (expected one of {VALID_SEVERITIES})"
                )

            event_ids = _normalize_event_id_list(rule.get("event_id"))
            if not event_ids:
                raise RuleLoadError(
                    f"Rule '{rule['name']}' has invalid event_id '{rule.get('event_id')}'"
                )

            for field_block in ("match_fields", "exclude_fields"):
                block = rule.get(field_block)
                if block is not None and not isinstance(block, dict):
                    raise RuleLoadError(
                        f"Rule '{rule['name']}' field '{field_block}' must be a mapping"
                    )

            threshold = rule.get("threshold")
            if threshold is not None:
                if not isinstance(threshold, dict):
                    raise RuleLoadError(f"Rule '{rule['name']}' threshold must be a mapping")
                count = threshold.get("count")
                window = threshold.get("window_seconds", 300)
                if not isinstance(count, int) or isinstance(count, bool) or count < 2:
                    raise RuleLoadError(
                        f"Rule '{rule['name']}' threshold.count must be an integer >= 2"
                    )
                if not isinstance(window, (int, float)) or isinstance(window, bool) or window <= 0:
                    raise RuleLoadError(
                        f"Rule '{rule['name']}' threshold.window_seconds must be > 0"
                    )

            normalized_rule = dict(rule)
            normalized_rule["event_ids"] = event_ids
            normalized_rule["event_id"] = event_ids[0]
            normalized_rule["severity"] = severity.upper()
            validated.append(normalized_rule)

        return validated

    @staticmethod
    def _get_field(event: dict[str, Any], dotted_key: str) -> Any:
        """Resolve a dotted path like 'EventData.TargetUserName' against a nested event dict."""
        current: Any = event
        for part in dotted_key.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None
        return current

    def _is_allowlisted(self, event: dict[str, Any]) -> bool:
        if not self.allowlist:
            return False

        user_fields = ("EventData.TargetUserName", "EventData.SubjectUserName")
        if self.allowlist.get("users"):
            for uf in user_fields:
                if _value_matches(self._get_field(event, uf), self.allowlist["users"]):
                    return True

        if self.allowlist.get("ips"):
            if _value_matches(self._get_field(event, "EventData.IpAddress"), self.allowlist["ips"]):
                return True

        if self.allowlist.get("services"):
            if _value_matches(self._get_field(event, "EventData.ServiceName"), self.allowlist["services"]):
                return True

        if self.allowlist.get("computers"):
            if _value_matches(self._get_field(event, "Computer"), self.allowlist["computers"]):
                return True

        return False

    def _rule_matches_event(self, rule: dict[str, Any], event: dict[str, Any], event_id: int) -> bool:
        if event_id not in rule["event_ids"]:
            return False

        # Channel guard: prevents cross-channel false positives (e.g., Application EID 4625 != Security EID 4625).
        # If the event has no Channel field (such as simplified offline JSON exports), allow the match.
        rule_channel = rule.get("channel")
        event_channel = event.get("Channel")
        if rule_channel and event_channel:
            if not _value_matches(event_channel, rule_channel):
                return False

        match_fields = rule.get("match_fields") or {}
        if not all(
            _value_matches(self._get_field(event, key), val)
            for key, val in match_fields.items()
        ):
            return False

        exclude_fields = rule.get("exclude_fields") or {}
        if any(
            _value_matches(self._get_field(event, key), val)
            for key, val in exclude_fields.items()
        ):
            return False

        return True

    def analyze_event(self, event: dict[str, Any]) -> list[Finding]:
        """Evaluate all non-threshold (single-event) rules against one event."""
        findings: list[Finding] = []
        event_id = _normalize_event_id(event.get("EventID"))
        if event_id is None:
            return findings

        if self._is_allowlisted(event):
            self.suppressed_count += 1
            return findings

        for rule in self.rules:
            if rule.get("threshold"):
                continue
            if not self._rule_matches_event(rule, event, event_id):
                continue

            findings.append(
                Finding(
                    rule_name=rule["name"],
                    severity=rule["severity"],
                    description=rule["description"],
                    event_id=event_id,
                    timestamp=event.get("TimeCreated") or event.get("Timestamp"),
                    mitre_attack=list(rule.get("mitre_attack") or []),
                    event_data=event,
                )
            )
        return findings

    def _evaluate_threshold_rules(self, events: list[dict[str, Any]]) -> list[Finding]:
        """Evaluate stateful time-window threshold rules (e.g., brute-force bursts)."""
        findings: list[Finding] = []
        threshold_rules = [r for r in self.rules if r.get("threshold")]
        if not threshold_rules:
            return findings

        for rule in threshold_rules:
            cfg = rule["threshold"]
            required_count: int = cfg["count"]
            window_seconds: float = float(cfg.get("window_seconds", 300))
            group_by: str | None = cfg.get("group_by")

            buckets: dict[str, list[tuple[datetime | None, int, dict[str, Any]]]] = defaultdict(list)
            for event in events:
                if not isinstance(event, dict):
                    continue
                eid = _normalize_event_id(event.get("EventID"))
                if eid is None or self._is_allowlisted(event):
                    continue
                if not self._rule_matches_event(rule, event, eid):
                    continue
                key_val = str(self._get_field(event, group_by) or "unknown") if group_by else "__all__"
                dt = _parse_iso_timestamp(event.get("TimeCreated") or event.get("Timestamp"))
                buckets[key_val].append((dt, eid, event))

            for group_key, items in buckets.items():
                dated = [x for x in items if x[0] is not None]
                dated.sort(key=lambda x: x[0])  # type: ignore[arg-type]

                if dated:
                    left = 0
                    triggered = False
                    for right in range(len(dated)):
                        while (dated[right][0] - dated[left][0]).total_seconds() > window_seconds:  # type: ignore[operator]
                            left += 1
                        window_slice = dated[left : right + 1]
                        if len(window_slice) >= required_count:
                            last_dt, last_eid, last_ev = window_slice[-1]
                            findings.append(
                                Finding(
                                    rule_name=rule["name"],
                                    severity=rule["severity"],
                                    description=(
                                        f"{rule['description']} "
                                        f"({len(window_slice)} matching events within "
                                        f"{int(window_seconds)}s for {group_by or 'host'}='{group_key}')"
                                    ),
                                    event_id=last_eid,
                                    timestamp=last_ev.get("TimeCreated") or last_ev.get("Timestamp"),
                                    mitre_attack=list(rule.get("mitre_attack") or []),
                                    event_data={
                                        "group_key": group_key,
                                        "matched_count": len(window_slice),
                                        "window_seconds": window_seconds,
                                        "last_event": last_ev,
                                    },
                                )
                            )
                            triggered = True
                            break
                    if triggered:
                        continue

                if len(items) >= required_count and not dated:
                    _, last_eid, last_ev = items[-1]
                    findings.append(
                        Finding(
                            rule_name=rule["name"],
                            severity=rule["severity"],
                            description=(
                                f"{rule['description']} "
                                f"({len(items)} matching events for {group_by or 'host'}='{group_key}')"
                            ),
                            event_id=last_eid,
                            timestamp=None,
                            mitre_attack=list(rule.get("mitre_attack") or []),
                            event_data={"group_key": group_key, "matched_count": len(items)},
                        )
                    )
        return findings

    def analyze_all(self, events: list[dict[str, Any]]) -> list[Finding]:
        self.suppressed_count = 0
        all_findings: list[Finding] = []
        valid_events = [e for e in events if isinstance(e, dict)]
        for event in valid_events:
            all_findings.extend(self.analyze_event(event))
        all_findings.extend(self._evaluate_threshold_rules(valid_events))
        return sort_findings_chronologically(all_findings)
