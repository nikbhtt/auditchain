# auditchain

Load application audit logs into DuckDB as a tamper-evident hash chain, apply retention rules without breaking the chain, and find out exactly where someone edited the history.

Demo and open-source project. Python and DuckDB, no other runtime dependencies.

## The problem

Audit logs answer "who did what, and when" during an incident, a dispute or a compliance review. They are only useful if nobody could have quietly changed them. In most apps they sit in a normal database table that any admin can `UPDATE` or `DELETE`.

Retention makes this harder. Privacy rules say personal data (IP addresses, emails) shouldn't be kept forever, and storage costs say old rows should go. Naive deletion leaves holes that look exactly like tampering, so teams either keep everything or stop being able to prove anything.

## What it does

```
app_audit.jsonl ──► validate + dedupe ──► hash chain ──► DuckDB  events / anchors
                                                     │
                     verify ◄────────────────────────┤  (first broken seq, kind of change)
                     retain ◄────────────────────────┤  (redact payloads, delete old prefix + anchor)
                     report ◄────────────────────────┘  (actions, outcomes, failing actors)
```

* **Ingest.** Validates each JSONL line (required fields, timezone-aware timestamps, known outcomes, size limits), converts times to UTC, skips duplicate `event_id`s and reports rejected lines with their line numbers.
* **Chain.** Every row stores `prev_hash` and `hash = SHA-256(prev_hash | canonical core fields + payload_hash)`. Set `AUDITCHAIN_KEY` to use HMAC-SHA256 instead, so someone with database access but no key can't rebuild the chain after editing it.
* **Verify.** Walks the chain and reports the first break and its kind: row modified, payload modified, broken link, missing rows, forged redaction, or a head that doesn't match the one you published.
* **Retain.** Per-action rules redact payloads after N days. The chain covers the payload's hash, not the payload, so redaction keeps verification working. Whole rows can only be deleted as a contiguous oldest-first prefix. Before deleting, it writes an anchor row with the last deleted hash, and verification restarts from that anchor. A legal hold on an actor or resource stops both redaction and deletion at that row.
* **Report.** Counts by action and outcome, top actors with failures or denials, and events per day.

## Quick start

```bash
pip install -e ".[dev]"
auditchain --db audit.duckdb ingest examples/app_audit.jsonl
auditchain --db audit.duckdb head            # store this hash somewhere else
auditchain --db audit.duckdb verify
auditchain --db audit.duckdb retain --policy examples/retention_policy.json --now 2026-12-14T00:00:00Z
auditchain --db audit.duckdb report
```

Output on the bundled synthetic sample:

```
examples/app_audit.jsonl: added 60, duplicates 1, rejected 2
  line 36: missing ts, action
  line 49: invalid JSON
redacted 15 payloads, deleted 9 rows, anchor at seq 9
OK: 51 events verified (seq 10..60), head 00df008db820b4a9
```

Then edit any row directly in DuckDB and run `verify` again: it exits with code 2 and names the row.

Exit codes: `verify` returns 0 when the chain is intact and 2 when it isn't. `ingest --strict` returns 1 if any line was rejected. Both can be used as CI or cron gates.

## Retention policy

```json
{
  "redact_payload_after_days": {"login": 30, "export": 60, "*": 365},
  "delete_after_days": 90,
  "legal_hold": {"actors": [], "resources": ["customers/1042"]}
}
```

Action names accept shell-style patterns (`user.*`). `--now` lets you run backfills and tests with a fixed clock.

## Design choices

* **Hash the payload's digest, not the payload.** This is what lets privacy redaction and tamper evidence coexist. A redacted row keeps its `payload_hash`, so the chain still checks out, and setting the redaction flag on a row whose payload is still present is reported as tampering.
* **Delete only a prefix, and leave an anchor.** Deleting rows from the middle would be impossible to tell apart from an attack. Prefix deletion plus an anchor keeps "missing rows" a reliable signal.
* **Publish the head.** A hash chain cannot see rows cut off the end, because the shorter chain is still internally valid. `head` prints the latest hash so you can store it somewhere the database admin can't write to (a ticket, a separate bucket, a daily email). `verify --expect-head` then catches truncation. The tests show both halves of this.
* **DuckDB.** One file, fast SQL for the report, and easy export to Parquet when logs move to a lake.

## Limits

* This makes tampering evident, not impossible. Someone with the database and the HMAC key can rewrite the whole chain. That is why the published head matters.
* Rows are chained in arrival order. Events that arrive late are stored after newer ones, and their `ts` keeps the real time.
* Single writer. Concurrent ingests would need a lock or a queue in front.

## Tests

`pytest -q` runs 15 tests. They cover chain linking, validation, duplicates, each kind of tampering, tail truncation with and without a published head, HMAC keys, redaction, prefix deletion with anchors and legal hold, the report, and the CLI end to end. CI runs them on Python 3.10 and 3.12. It then replays the demo and fails if a deliberate edit is **not** detected.

All sample data is synthetic.

## License

MIT
