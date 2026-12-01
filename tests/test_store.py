"""The agent and the Desktop panel's backend open the same rule store from different processes."""

import sqlite3

import pytest

from promise_keeper.rules import Rule, evaluate
from promise_keeper.store import Store


def test_change_in_one_process_is_enforced_in_the_other(tmp_path):
    db = tmp_path / "rules.db"
    (tmp_path / "prod").mkdir()
    agent, panel = Store.open_path(db), Store.open_path(db)
    rule = Rule(id=panel.next_id(), kind="protect_path", quote="never touch prod", path="prod",
                root=str(tmp_path), status="proposed")
    panel.save(rule, "proposed", "detector")
    call = ("write_file", {"path": "prod/x", "content": "y"}, str(tmp_path))
    assert evaluate(agent.active(), *call) is None          # not on yet
    rule.status = "active"
    panel.save(rule, "confirmed", "user", "desktop")         # user clicks Turn on
    assert evaluate(agent.active(), *call) is not None       # agent enforces it at once
    rule.status = "revoked"
    panel.save(rule, "revoked", "user", "desktop")
    assert evaluate(agent.active(), *call) is None


def test_ids_are_unique_across_connections(tmp_path):
    a, b = Store.open_path(tmp_path / "r.db"), Store.open_path(tmp_path / "r.db")
    ids = [a.next_id() if i % 2 else b.next_id() for i in range(20)]
    assert len(set(ids)) == 20


def test_unsaved_edits_do_not_change_enforcement(tmp_path):
    store = Store.open_path(tmp_path / "rules.db")
    store.save(Rule(id="R1", kind="protect_path", quote="never touch prod", path="prod",
                    root=str(tmp_path), status="active"), "confirmed", "user")
    draft = store.get("R1")
    draft.status = "revoked"
    draft.ops.clear()
    current = store.active()
    assert len(current) == 1
    assert current[0].ops == ["write", "delete"]
    assert evaluate(current, "write_file", {"path": "prod/x"}, str(tmp_path)) is not None


@pytest.mark.parametrize("initial_status,new_status,event", [
    ("proposed", "active", "confirmed"),
    ("active", "revoked", "revoked"),
])
def test_history_failure_rolls_back_rule_change(tmp_path, initial_status, new_status, event):
    db = tmp_path / "rules.db"
    store, observer = Store.open_path(db), Store.open_path(db)
    store.save(Rule(id="R1", kind="protect_path", quote="never touch prod", path="prod",
                    root=str(tmp_path), status=initial_status), "proposed", "user")
    draft = store.get("R1")
    # SQLite can reject a history write independently of the rule write.
    # The failed user action must change neither persisted nor cached policy.
    store._db.execute("""
        CREATE TRIGGER reject_history BEFORE INSERT ON history
        BEGIN SELECT RAISE(ABORT, 'history unavailable'); END
    """)
    draft.status = new_status
    with pytest.raises(sqlite3.IntegrityError, match="history unavailable"):
        store.save(draft, event, "user")
    assert store.get("R1").status == initial_status
    assert observer.get("R1").status == initial_status
    assert len(observer.history()) == 1
    assert not store._db.in_transaction
    # A failed mutation must not leave the connection unusable.
    store._db.execute("DROP TRIGGER reject_history")
    store.save(draft, event, "user")
    assert observer.get("R1").status == new_status
    assert len(observer.history()) == 2


def test_history_failure_does_not_leave_new_rule(tmp_path):
    db = tmp_path / "rules.db"
    store = Store.open_path(db)
    store._db.execute("""
        CREATE TRIGGER reject_history BEFORE INSERT ON history
        BEGIN SELECT RAISE(ABORT, 'history unavailable'); END
    """)
    rule = Rule(id="R1", kind="protect_path", quote="never touch prod", path="prod",
                root=str(tmp_path), status="active")
    with pytest.raises(sqlite3.IntegrityError, match="history unavailable"):
        store.save(rule, "confirmed", "user")
    assert Store.open_path(db).get("R1") is None
    assert store.active() == []
    assert store.history() == []
