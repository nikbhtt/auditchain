"""Validation and normalisation of incoming audit events."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

REQUIRED = ("event_id", "ts", "actor", "action")
OUTCOMES = {"success", "failure", "denied", "error"}
MAX_FIELD = 256


@dataclass
class Rejected:
    line: int
    reason: str


def _parse_ts(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("ts must be an ISO-8601 string")
    text = value.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ValueError("ts must include a timezone")
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def normalise(raw: Any) -> dict[str, Any]:
    """Return a clean event dict or raise ValueError with a short reason."""
    if not isinstance(raw, dict):
        raise ValueError("event is not a JSON object")
    missing = [f for f in REQUIRED if not raw.get(f)]
    if missing:
        raise ValueError("missing " + ", ".join(missing))
    event = {
        "event_id": str(raw["event_id"]),
        "ts": _parse_ts(raw["ts"]),
        "actor": str(raw["actor"]),
        "action": str(raw["action"]).lower(),
        "resource": str(raw.get("resource") or ""),
        "outcome": str(raw.get("outcome") or "success").lower(),
        "payload": raw.get("payload") if raw.get("payload") is not None else {},
    }
    if event["outcome"] not in OUTCOMES:
        raise ValueError(f"unknown outcome {event['outcome']!r}")
    for field in ("event_id", "actor", "action", "resource"):
        if len(event[field]) > MAX_FIELD:
            raise ValueError(f"{field} longer than {MAX_FIELD} characters")
    if not isinstance(event["payload"], dict):
        raise ValueError("payload must be a JSON object")
    return event
