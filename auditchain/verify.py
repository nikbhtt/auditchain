"""Walk the chain and report the first place it breaks."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .chain import GENESIS, link_hash, payload_hash


@dataclass
class Issue:
    seq: int
    kind: str
    detail: str


@dataclass
class VerifyReport:
    checked: int = 0
    start_seq: int = 1
    head_seq: int = 0
    head_hash: str = GENESIS
    issues: list[Issue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.issues

    def summary(self) -> str:
        if self.ok:
            return f"OK: {self.checked} events verified (seq {self.start_seq}..{self.head_seq}), head {self.head_hash[:16]}"
        first = self.issues[0]
        return f"TAMPERED: {len(self.issues)} issue(s); first at seq {first.seq}: {first.kind} ({first.detail})"


def verify(store, expect_head: str | None = None) -> VerifyReport:
    anchor = store.latest_anchor()
    expected_seq, prev = (anchor[0] + 1, anchor[1]) if anchor else (1, GENESIS)
    report = VerifyReport(start_seq=expected_seq)
    rows: list[dict[str, Any]] = store.rows()
    for row in rows:
        seq = row["seq"]
        if seq != expected_seq:
            kind = "missing rows" if seq > expected_seq else "unexpected seq"
            report.issues.append(Issue(seq, kind, f"expected seq {expected_seq}"))
        if row["redacted"]:
            if row["payload"] is not None:
                report.issues.append(Issue(seq, "redaction flag set but payload present", "row was edited"))
        elif payload_hash(row["payload"]) != row["payload_hash"]:
            report.issues.append(Issue(seq, "payload modified", "payload no longer matches payload_hash"))
        if row["prev_hash"] != prev:
            report.issues.append(Issue(seq, "broken link", "prev_hash does not match the previous row"))
        if link_hash(prev, row, store.key) != row["hash"]:
            report.issues.append(Issue(seq, "row modified", "recomputed hash differs"))
        prev = row["hash"]
        expected_seq = seq + 1
        report.checked += 1
        report.head_seq = seq
    report.head_hash = prev
    if expect_head and expect_head != prev:
        report.issues.append(Issue(report.head_seq, "head mismatch", "head hash differs from the published witness"))
    return report
