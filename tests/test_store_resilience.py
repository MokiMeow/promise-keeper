"""Fault, concurrency and recovery checks against real disposable SQLite stores."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading

import pytest

from promise_keeper.rules import Rule
from promise_keeper.store import Store


def seeded(tmp_path, status="active"):
    path = tmp_path / "rules.db"
    store = Store.open_path(path)
    store.save(Rule(id=store.next_id(), kind="protect_path", path="prod", quote="never touch prod",
                    root=str(tmp_path), status=status), "seeded", "user")
    return path, store


@pytest.mark.parametrize("action", ["ask", "block"])
@pytest.mark.parametrize("status", ["proposed", "active", "revoked"])
def test_field_update_preserves_every_other_field(tmp_path, action, status):
    path, store = seeded(tmp_path, status)
    before = store.get("R1").to_dict()
    result = store.update("r1", "mode", "user", action=action)
    assert result.to_dict() == {**before, "action": action}
    assert Store.open_path(path).get("R1").to_dict() == result.to_dict()


@pytest.mark.parametrize("phase", ["rules", "history"])
@pytest.mark.parametrize("method", ["save", "update"])
def test_failed_write_keeps_policy_and_receipt_unchanged(tmp_path, phase, method):
    path, store = seeded(tmp_path)
    observer = Store.open_path(path)
    before, history = observer.get("R1").to_dict(), observer.history()
    store._db.execute(f"""
        CREATE TRIGGER reject_write BEFORE INSERT ON {phase}
        BEGIN SELECT RAISE(ABORT, 'injected write failure'); END
    """)
    with pytest.raises(sqlite3.IntegrityError, match="injected write failure"):
        if method == "save":
            draft = store.get("R1")
            draft.status = "revoked"
            store.save(draft, "revoked", "user")
        else:
            store.update("R1", "revoked", "user", status="revoked")
    assert store.get("R1").to_dict() == before
    assert observer.get("R1").to_dict() == before
    assert observer.history() == history
    assert not store._db.in_transaction
    store._db.execute("DROP TRIGGER reject_write")
    store.update("R1", "revoked", "user", status="revoked")
    assert observer.active() == []


def test_busy_writer_failure_recovers_without_changing_policy(tmp_path):
    path, store = seeded(tmp_path)
    peer = Store.open_path(path)
    peer._db.execute("BEGIN IMMEDIATE")
    store._db.execute("PRAGMA busy_timeout=10")
    try:
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            store.update("R1", "revoked", "user", status="revoked")
        assert not store._db.in_transaction
        assert store.get("R1").status == "active"
    finally:
        peer._db.execute("ROLLBACK")
    assert store.update("R1", "revoked", "user", status="revoked").status == "revoked"


@pytest.mark.parametrize("kwargs", [{"status": "invalid"}, {"action": "allow"}, {}])
def test_invalid_updates_leave_database_unchanged(tmp_path, kwargs):
    _, store = seeded(tmp_path)
    before = store.get("R1").to_dict()
    with pytest.raises(ValueError):
        store.update("R1", "invalid", "user", **kwargs)
    assert store.get("R1").to_dict() == before
    assert len(store.history()) == 1
    assert not store._db.in_transaction


def test_missing_or_revoked_rule_is_not_updated(tmp_path):
    _, store = seeded(tmp_path, "revoked")
    assert store.update("R404", "mode", "user", action="ask") is None
    assert store.update("R1", "mode", "user", action="ask", include_revoked=False) is None
    assert store.get("R1").action == "block"
    assert len(store.history()) == 1
    assert not store._db.in_transaction


def test_parallel_writers_allocate_unique_ids_and_keep_all_receipts(tmp_path):
    path = tmp_path / "rules.db"
    Store.open_path(path)._db.close()
    start = threading.Barrier(4)

    def writer(worker):
        store = Store.open_path(path)
        start.wait(timeout=10)
        ids = []
        try:
            for n in range(100):
                rid = store.next_id()
                ids.append(rid)
                store.save(Rule(id=rid, kind="forbid_tool", tool_glob=f"blocked_{worker}_{n}",
                                quote="test rule", status="active"), "added", str(worker))
            return ids
        finally:
            store._db.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        ids = [rid for group in pool.map(writer, range(4)) for rid in group]
    observer = Store.open_path(path)
    assert len(ids) == len(set(ids)) == 400
    assert len(observer.active()) == 400
    assert len(observer.history(limit=1000)) == 400
    assert observer._db.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def test_concurrent_status_and_mode_changes_do_not_clobber_other_fields(tmp_path):
    path, store = seeded(tmp_path)
    start = threading.Barrier(2)

    def writer(field):
        peer = Store.open_path(path)
        start.wait(timeout=10)
        try:
            for _ in range(100):
                changes = {"status": "revoked"} if field == "status" else {"action": "ask"}
                peer.update("R1", field, "user", **changes)
        finally:
            peer._db.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(writer, ["status", "action"]))
    result = store.get("R1")
    assert result.status == "revoked" and result.action == "ask"
    assert len(store.history(limit=1000)) == 201


@pytest.mark.parametrize("method", ["save", "update"])
@pytest.mark.parametrize("initial_status", ["proposed", "active"])
def test_process_exit_between_rule_and_history_rolls_back(tmp_path, method, initial_status):
    path, store = seeded(tmp_path, initial_status)
    before = store.get("R1").to_dict()
    # Terminate only this disposable child at a real SQLite authorizer boundary,
    # after the rule INSERT and before its history INSERT. No mocked database.
    program = """
import os, sqlite3, sys
from pathlib import Path
from promise_keeper.store import Store
s = Store.open_path(Path(sys.argv[1]))
def interrupt(operation, table, *unused):
    if operation == sqlite3.SQLITE_INSERT and table == 'history':
        os._exit(73)
    return sqlite3.SQLITE_OK
s._db.set_authorizer(interrupt)
if sys.argv[2] == 'save':
    r = s.get('R1')
    r.status = 'revoked'
    s.save(r, 'revoked', 'user')
else:
    s.update('R1', 'revoked', 'user', status='revoked')
"""
    result = subprocess.run([sys.executable, "-c", program, str(path), method],
                            cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=20)
    assert result.returncode == 73, result.stderr.decode(errors="replace")
    assert store.get("R1").to_dict() == before
    restarted = Store.open_path(path)
    assert restarted.get("R1").to_dict() == before
    assert len(restarted.history()) == 1
    assert restarted._db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    restarted.update("R1", "confirmed", "user", status="active")
    assert store.get("R1").status == "active"


def test_old_json_with_unknown_fields_remains_readable(tmp_path):
    _, store = seeded(tmp_path)
    record = store.get("R1").to_dict()
    record["future_metadata"] = {"ignored": True}
    store._db.execute("UPDATE rules SET data=? WHERE id='R1'", (json.dumps(record),))
    store._cache = None
    assert store.get("R1").status == "active"
    store.update("R1", "mode", "user", action="ask")
    assert store.get("R1").action == "ask"


def test_failed_id_allocation_rolls_back_and_recovers(tmp_path):
    _, store = seeded(tmp_path)
    store._db.execute("UPDATE meta SET v='invalid' WHERE k='seq'")
    with pytest.raises(ValueError):
        store.next_id()
    assert not store._db.in_transaction
    assert store._db.execute("SELECT v FROM meta WHERE k='seq'").fetchone() == ("invalid",)
    store._db.execute("UPDATE meta SET v='1' WHERE k='seq'")
    assert store.next_id() == "R2"
