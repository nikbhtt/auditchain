"""Command line: ingest, verify, head, retain, report."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime

from .store import AuditStore
from .verify import verify


def _store(args) -> AuditStore:
    key = os.environ.get("AUDITCHAIN_KEY")
    return AuditStore(args.db, key=key.encode() if key else None)


def cmd_ingest(args) -> int:
    store = _store(args)
    code = 0
    for path in args.files:
        res = store.ingest_jsonl(path)
        print(f"{path}: added {res.added}, duplicates {res.duplicates}, rejected {len(res.rejected)}")
        for rej in res.rejected:
            print(f"  line {rej.line}: {rej.reason}", file=sys.stderr)
        if res.rejected and args.strict:
            code = 1
    seq, head = store.head()
    print(f"head seq {seq} hash {head}")
    return code


def cmd_verify(args) -> int:
    report = verify(_store(args), expect_head=args.expect_head)
    if args.json:
        print(json.dumps({
            "ok": report.ok, "checked": report.checked, "head_seq": report.head_seq,
            "head_hash": report.head_hash,
            "issues": [vars(i) for i in report.issues],
        }, indent=2))
    else:
        print(report.summary())
        for issue in report.issues[: args.show]:
            print(f"  seq {issue.seq}: {issue.kind} - {issue.detail}")
    return 0 if report.ok else 2


def cmd_head(args) -> int:
    seq, head = _store(args).head()
    print(json.dumps({"seq": seq, "hash": head}))
    return 0


def cmd_retain(args) -> int:
    with open(args.policy, encoding="utf-8") as fh:
        policy = json.load(fh)
    now = datetime.fromisoformat(args.now.replace("Z", "+00:00")) if args.now else None
    res = _store(args).apply_retention(policy, now=now)
    print(f"redacted {res.redacted} payloads, deleted {res.deleted} rows"
          + (f", anchor at seq {res.anchor_seq}" if res.anchor_seq else ""))
    return 0


def cmd_report(args) -> int:
    summary = _store(args).summary(top=args.top)
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0
    print(f"events: {summary['events']} (payload redacted: {summary['redacted']})")
    print("by action/outcome:")
    for r in summary["by_action"]:
        print(f"  {r['action']:<20} {r['outcome']:<8} {r['count']}")
    print("top failing actors:")
    for r in summary["top_failing_actors"]:
        print(f"  {r['actor']:<20} {r['count']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="auditchain", description=__doc__)
    p.add_argument("--db", default="audit.duckdb", help="DuckDB file (default audit.duckdb)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("ingest", help="append JSONL audit events")
    s.add_argument("files", nargs="+")
    s.add_argument("--strict", action="store_true", help="exit 1 if any line is rejected")
    s.set_defaults(func=cmd_ingest)

    s = sub.add_parser("verify", help="check the hash chain")
    s.add_argument("--expect-head", help="head hash published earlier (detects tail truncation)")
    s.add_argument("--json", action="store_true")
    s.add_argument("--show", type=int, default=10)
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("head", help="print the current head to store somewhere else")
    s.set_defaults(func=cmd_head)

    s = sub.add_parser("retain", help="apply a retention policy")
    s.add_argument("--policy", required=True)
    s.add_argument("--now", help="override the current time (ISO-8601), for tests and backfills")
    s.set_defaults(func=cmd_retain)

    s = sub.add_parser("report", help="summary of actions, outcomes and failing actors")
    s.add_argument("--top", type=int, default=5)
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_report)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
