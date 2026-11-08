"""The agent and the Desktop panel's backend open the same rule store from different processes."""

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
