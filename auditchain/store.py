"""DuckDB-backed append-only store with hash chaining, retention and reporting."""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

import duckdb

from .chain import GENESIS, link_hash, payload_hash
from .schema import Rejected, normalise

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    seq BIGINT PRIMARY KEY,
    event_id VARCHAR NOT NULL UNIQUE,
    ts VARCHAR NOT NULL,
    actor VARCHAR NOT NULL,
    action VARCHAR NOT NULL,
    resource VARCHAR NOT NULL,
    outcome VARCHAR NOT NULL,
    source VARCHAR NOT NULL,
    payload JSON,
    payload_hash VARCHAR NOT NULL,
    redacted BOOLEAN NOT NULL DEFAULT FALSE,
    prev_hash VARCHAR NOT NULL,
    hash VARCHAR NOT NULL
);
CREATE TABLE IF NOT EXISTS anchors (
    seq BIGINT NOT NULL,
    hash VARCHAR NOT NULL,
    created_at VARCHAR NOT NULL,
    reason VARCHAR NOT NULL
);
"""

COLUMNS = (
    "seq", "event_id", "ts", "actor", "action", "resource", "outcome", "source",
    "payload", "payload_hash", "redacted", "prev_hash", "hash",
)


@dataclass
class IngestResult:
    added: int = 0
    duplicates: int = 0
    rejected: list[Rejected] = field(default_factory=list)
    head_seq: int = 0
    head_hash: str = GENESIS


@dataclass
class RetentionResult:
    redacted: int = 0
    deleted: int = 0
    anchor_seq: int | None = None


def _utc(now: datetime | None) -> datetime:
    return (now or datetime.now(timezone.utc)).astimezone(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class AuditStore:
    def __init__(self, path: str | Path = ":memory:", key: bytes | None = None):
        self.path = str(path)
        self.key = key
        self.con = duckdb.connect(self.path)
        self.con.execute(SCHEMA)

    # -- reading -----------------------------------------------------------
    def head(self) -> tuple[int, str]:
        row = self.con.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        if row:
            return int(row[0]), row[1]
        anchor = self.latest_anchor()
        return anchor if anchor else (0, GENESIS)

    def latest_anchor(self) -> tuple[int, str] | None:
        row = self.con.execute("SELECT seq, hash FROM anchors ORDER BY seq DESC LIMIT 1").fetchone()
        return (int(row[0]), row[1]) if row else None

    def rows(self) -> list[dict[str, Any]]:
        cur = self.con.execute(f"SELECT {', '.join(COLUMNS)} FROM events ORDER BY seq")
        out = []
        for values in cur.fetchall():
            row = dict(zip(COLUMNS, values))
            row["payload"] = json.loads(row["payload"]) if row["payload"] is not None else None
            out.append(row)
        return out

    def count(self) -> int:
        return int(self.con.execute("SELECT count(*) FROM events").fetchone()[0])

    # -- writing -----------------------------------------------------------
    def ingest_records(self, records: Iterable[Any], source: str = "api") -> IngestResult:
        result = IngestResult()
        seq, prev = self.head()
        known = {r[0] for r in self.con.execute("SELECT event_id FROM events").fetchall()}
        batch = []
        for line_no, raw in enumerate(records, start=1):
            if isinstance(raw, Rejected):
                result.rejected.append(raw)
                continue
            try:
                event = normalise(raw)
            except ValueError as exc:
                result.rejected.append(Rejected(line_no, str(exc)))
                continue
            if event["event_id"] in known:
                result.duplicates += 1
                continue
            seq += 1
            row = {**event, "seq": seq, "source": source, "redacted": False}
            row["payload_hash"] = payload_hash(event["payload"])
            row["prev_hash"] = prev
            row["hash"] = link_hash(prev, row, self.key)
            prev = row["hash"]
            known.add(event["event_id"])
            batch.append(row)
        if batch:
            self.con.executemany(
                f"INSERT INTO events ({', '.join(COLUMNS)}) VALUES ({', '.join('?' * len(COLUMNS))})",
                [[json.dumps(r[c], sort_keys=True) if c == "payload" else r[c] for c in COLUMNS] for r in batch],
            )
        result.added = len(batch)
        result.head_seq, result.head_hash = seq, prev
        return result

    def ingest_jsonl(self, path: str | Path) -> IngestResult:
        path = Path(path)

        def records():
            with path.open(encoding="utf-8") as fh:
                for n, line in enumerate(fh, start=1):
                    if not line.strip():
                        continue
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        yield Rejected(n, "invalid JSON")

        return self.ingest_records(records(), source=path.name)

    # -- retention ---------------------------------------------------------
    def apply_retention(self, policy: dict[str, Any], now: datetime | None = None) -> RetentionResult:
        """Redact payloads and delete an old prefix, keeping the chain verifiable.

        policy = {
          "redact_payload_after_days": {"login": 30, "*": 365},
          "delete_after_days": 730,
          "legal_hold": {"actors": ["..."], "resources": ["..."]}
        }
        """
        now = _utc(now)
        result = RetentionResult()
        hold = policy.get("legal_hold", {})
        hold_actors = set(hold.get("actors", []))
        hold_resources = set(hold.get("resources", []))

        def on_hold(row: dict[str, Any]) -> bool:
            return row["actor"] in hold_actors or row["resource"] in hold_resources

        rules = policy.get("redact_payload_after_days", {})
        rows = self.rows()
        to_redact = []
        for row in rows:
            if row["redacted"] or on_hold(row):
                continue
            days = next((d for pat, d in rules.items() if pat != "*" and fnmatch.fnmatch(row["action"], pat)), rules.get("*"))
            if days is not None and row["ts"] < _iso(now - timedelta(days=days)):
                to_redact.append(row["seq"])
        for seq in to_redact:
            self.con.execute("UPDATE events SET payload = NULL, redacted = TRUE WHERE seq = ?", [seq])
        result.redacted = len(to_redact)

        delete_days = policy.get("delete_after_days")
        if delete_days is not None:
            cutoff = _iso(now - timedelta(days=delete_days))
            last = None
            for row in rows:  # only a contiguous prefix can go, or the chain would have a hole
                if row["ts"] >= cutoff or on_hold(row):
                    break
                last = row
            if last is not None:
                self.con.execute(
                    "INSERT INTO anchors VALUES (?, ?, ?, ?)",
                    [last["seq"], last["hash"], _iso(now), f"retention: deleted rows up to seq {last['seq']}"],
                )
                self.con.execute("DELETE FROM events WHERE seq <= ?", [last["seq"]])
                result.deleted = sum(1 for r in rows if r["seq"] <= last["seq"])
                result.anchor_seq = last["seq"]
        return result

    # -- reporting ---------------------------------------------------------
    def summary(self, top: int = 5) -> dict[str, Any]:
        q = self.con.execute
        by_action = q("SELECT action, outcome, count(*) FROM events GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2").fetchall()
        failures = q(
            "SELECT actor, count(*) AS n FROM events WHERE outcome IN ('failure', 'denied') "
            "GROUP BY actor ORDER BY n DESC, actor LIMIT ?",
            [top],
        ).fetchall()
        per_day = q("SELECT substr(ts, 1, 10) AS day, count(*) FROM events GROUP BY day ORDER BY day").fetchall()
        return {
            "events": self.count(),
            "redacted": int(q("SELECT count(*) FROM events WHERE redacted").fetchone()[0]),
            "by_action": [{"action": a, "outcome": o, "count": int(n)} for a, o, n in by_action],
            "top_failing_actors": [{"actor": a, "count": int(n)} for a, n in failures],
            "per_day": [{"day": d, "count": int(n)} for d, n in per_day],
        }

    def close(self) -> None:
        self.con.close()
