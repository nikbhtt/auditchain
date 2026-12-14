import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from auditchain import GENESIS, AuditStore, verify
from auditchain.cli import main
from auditchain.schema import normalise

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
NOW = datetime(2026, 11, 1, tzinfo=timezone.utc)


def ev(i, ts="2026-10-01T10:00:00Z", **kw):
    base = {"event_id": f"e{i}", "ts": ts, "actor": "asha", "action": "login", "resource": "auth",
            "outcome": "success", "payload": {"ip": f"10.0.0.{i}"}}
    base.update(kw)
    return base


@pytest.fixture
def store():
    s = AuditStore()
    s.ingest_records([ev(i) for i in range(1, 11)])
    return s


def test_ingest_builds_linked_chain(store):
    rows = store.rows()
    assert [r["seq"] for r in rows] == list(range(1, 11))
    assert rows[0]["prev_hash"] == GENESIS
    assert all(rows[i]["prev_hash"] == rows[i - 1]["hash"] for i in range(1, 10))
    assert verify(store).ok


def test_duplicates_and_bad_lines_are_not_stored():
    s = AuditStore()
    res = s.ingest_jsonl(EXAMPLES / "app_audit.jsonl")
    assert res.added == 60
    assert res.duplicates == 1
    reasons = sorted(r.reason for r in res.rejected)
    assert reasons == ["invalid JSON", "missing ts, action"]
    assert verify(s).ok


def test_normalise_converts_timezones_and_rejects_naive_ts():
    e = normalise(ev(1, ts="2026-10-01T15:30:00+05:30"))
    assert e["ts"] == "2026-10-01T10:00:00.000000Z"
    with pytest.raises(ValueError, match="timezone"):
        normalise(ev(1, ts="2026-10-01T10:00:00"))
    with pytest.raises(ValueError, match="outcome"):
        normalise(ev(1, outcome="maybe"))


def test_edited_field_is_detected(store):
    store.con.execute("UPDATE events SET actor = 'mallory' WHERE seq = 4")
    report = verify(store)
    assert not report.ok
    assert report.issues[0].seq == 4 and report.issues[0].kind == "row modified"


def test_edited_payload_is_detected(store):
    store.con.execute("""UPDATE events SET payload = '{"ip": "1.2.3.4"}' WHERE seq = 6""")
    report = verify(store)
    assert [i.kind for i in report.issues] == ["payload modified"]


def test_recomputing_one_hash_still_breaks_the_next_link(store):
    # An attacker who edits a row and fixes its hash still breaks the following row's prev_hash.
    store.con.execute("UPDATE events SET actor = 'mallory', hash = repeat('a', 64) WHERE seq = 3")
    kinds = {(i.seq, i.kind) for i in verify(store).issues}
    assert (3, "row modified") in kinds and (4, "broken link") in kinds


def test_deleted_middle_row_is_detected(store):
    store.con.execute("DELETE FROM events WHERE seq = 5")
    report = verify(store)
    assert report.issues[0].seq == 6
    assert report.issues[0].kind == "missing rows"


def test_tail_truncation_needs_published_head(store):
    witness = store.head()[1]
    store.con.execute("DELETE FROM events WHERE seq >= 9")
    assert verify(store).ok  # a chain alone can't see a cut-off tail...
    report = verify(store, expect_head=witness)
    assert [i.kind for i in report.issues] == ["head mismatch"]  # ...the published head can


def test_hmac_key_changes_hashes_and_is_required_to_verify():
    plain, keyed = AuditStore(), AuditStore(key=b"k1")
    plain.ingest_records([ev(1)])
    keyed.ingest_records([ev(1)])
    assert plain.head()[1] != keyed.head()[1]
    assert verify(keyed).ok
    keyed.key = b"wrong"
    assert not verify(keyed).ok


def test_append_continues_chain_across_batches(store):
    store.ingest_records([ev(11), ev(12)])
    assert store.count() == 12
    assert verify(store).ok


def test_retention_redacts_payload_but_chain_still_verifies():
    s = AuditStore()
    s.ingest_records([
        ev(1, ts="2026-08-01T00:00:00Z", action="login"),
        ev(2, ts="2026-10-25T00:00:00Z", action="login"),
        ev(3, ts="2026-08-01T00:00:00Z", action="export"),
    ])
    res = s.apply_retention({"redact_payload_after_days": {"login": 30, "*": 365}}, now=NOW)
    assert res.redacted == 1
    rows = {r["event_id"]: r for r in s.rows()}
    assert rows["e1"]["payload"] is None and rows["e1"]["redacted"]
    assert rows["e2"]["payload"] is not None and rows["e3"]["payload"] is not None
    assert verify(s).ok


def test_retention_deletes_prefix_writes_anchor_and_respects_legal_hold():
    s = AuditStore()
    s.ingest_records([
        ev(1, ts="2026-01-01T00:00:00Z"),
        ev(2, ts="2026-01-02T00:00:00Z"),
        ev(3, ts="2026-01-03T00:00:00Z", resource="invoices/77"),
        ev(4, ts="2026-01-04T00:00:00Z"),
        ev(5, ts="2026-10-30T00:00:00Z"),
    ])
    res = s.apply_retention({"delete_after_days": 90, "legal_hold": {"resources": ["invoices/77"]}}, now=NOW)
    assert res.deleted == 2 and res.anchor_seq == 2
    assert [r["seq"] for r in s.rows()] == [3, 4, 5]  # held row stops the prefix; row 4 stays too
    report = verify(s)
    assert report.ok and report.start_seq == 3
    s.ingest_records([ev(6)])
    assert verify(s).ok


def test_forged_redaction_is_detected(store):
    store.con.execute("UPDATE events SET redacted = TRUE WHERE seq = 2")
    assert verify(store).issues[0].kind == "redaction flag set but payload present"


def test_summary_counts_failures(tmp_path):
    s = AuditStore()
    s.ingest_jsonl(EXAMPLES / "app_audit.jsonl")
    summary = s.summary()
    assert summary["events"] == 60
    assert summary["top_failing_actors"][0]["actor"] == "dev-intern"
    assert sum(r["count"] for r in summary["by_action"]) == 60


def test_cli_end_to_end(tmp_path, capsys):
    db = str(tmp_path / "a.duckdb")
    assert main(["--db", db, "ingest", str(EXAMPLES / "app_audit.jsonl")]) == 0
    assert main(["--db", db, "ingest", "--strict", str(EXAMPLES / "app_audit.jsonl")]) == 1
    capsys.readouterr()
    assert main(["--db", db, "head"]) == 0
    head = json.loads(capsys.readouterr().out)
    assert head["seq"] == 60
    assert main(["--db", db, "verify", "--expect-head", head["hash"]]) == 0
    assert main(["--db", db, "retain", "--policy", str(EXAMPLES / "retention_policy.json"),
                 "--now", "2026-12-14T00:00:00Z"]) == 0
    assert main(["--db", db, "verify"]) == 0
    import duckdb
    con = duckdb.connect(db)
    con.execute("UPDATE events SET outcome = 'success' WHERE outcome = 'denied'")
    con.close()
    assert main(["--db", db, "verify"]) == 2
