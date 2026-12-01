"""Real ASGI router checks. Host authentication is tested by the live host harness."""
import importlib.util
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from promise_keeper.rules import Rule
from promise_keeper.store import Store


@pytest.fixture()
def panel(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    source = Path(__file__).resolve().parents[1] / "dashboard" / "plugin_api.py"
    spec = importlib.util.spec_from_file_location("pk_dashboard_test", source)
    api = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(api)
    path = tmp_path / "rules.db"
    store = Store.open_path(path)
    for n, status in enumerate(("active", "proposed", "revoked"), 1):
        store.save(Rule(id=f"R{n}", kind="protect_path", quote=f"protect folder {n}",
                        path=f"folder{n}", status=status), "seeded", "user")
    monkeypatch.setattr(api, "_store", store)
    app = FastAPI()
    app.include_router(api.router, prefix="/api/plugins/promise-keeper")
    with TestClient(app) as client:
        yield client, store, path


BASE = "/api/plugins/promise-keeper"


def test_rules_show_only_active_and_proposed_with_coverage(panel):
    client, _, _ = panel
    result = client.get(BASE + "/rules")
    assert result.status_code == 200
    rules = result.json()["rules"]
    assert [r["id"] for r in rules] == ["R1", "R2"]
    for rule in rules:
        assert rule["coverage"]["enforced"]
        assert rule["quote"] == f"protect folder {rule['id'][1:]}"


def test_dashboard_reports_actual_persisted_mode(panel):
    client, store, _ = panel
    assert client.get(BASE + "/rules").json()["enforcement_mode"] == "standard"
    store.set_enforcement_mode("strict")
    assert client.get(BASE + "/rules").json()["enforcement_mode"] == "strict"


@pytest.mark.parametrize("verb,status", [("confirm", "active"), ("revoke", "revoked")])
@pytest.mark.parametrize("rid", ["R1", "R2", "R3", "r1"])
def test_user_status_changes_persist_with_one_receipt(panel, verb, status, rid):
    client, store, path = panel
    previous = len(store.history())
    result = client.post(f"{BASE}/rules/{rid}/{verb}")
    assert result.status_code == 200
    assert Store.open_path(path).get(rid).status == status
    assert len(store.history()) == previous + 1


@pytest.mark.parametrize("mode", ["ask", "block"])
def test_mode_change_preserves_status_and_other_fields(panel, mode):
    client, store, _ = panel
    before = store.get("R1").to_dict()
    assert client.post(f"{BASE}/rules/R1/mode/{mode}").status_code == 200
    assert store.get("R1").to_dict() == {**before, "action": mode}


@pytest.mark.parametrize("path,expected", [
    ("/rules/R1/mode/allow", 400), ("/rules/R404/mode/ask", 404),
    ("/rules/R3/mode/ask", 404), ("/rules/R404/confirm", 404), ("/rules/R404/revoke", 404),
])
def test_invalid_controls_do_not_mutate_policy_or_history(panel, path, expected):
    client, store, _ = panel
    before, history = [r.to_dict() for r in store.all()], store.history()
    assert client.post(BASE + path).status_code == expected
    assert [r.to_dict() for r in store.all()] == before
    assert store.history() == history


def test_mode_request_does_not_resurrect_a_concurrently_revoked_rule(panel, monkeypatch):
    client, store, path = panel
    stale = store.get("R1")
    peer = Store.open_path(path)
    peer.update("R1", "revoked", "user", status="revoked")
    monkeypatch.setattr(store, "get", lambda _: stale)
    assert client.post(f"{BASE}/rules/R1/mode/ask").status_code == 404
    assert peer.get("R1").status == "revoked"
    assert peer.get("R1").action == "block"


def test_control_failure_keeps_persisted_policy_unchanged(panel):
    client, store, path = panel
    store._db.execute("""
        CREATE TRIGGER reject_history BEFORE INSERT ON history
        BEGIN SELECT RAISE(ABORT, 'injected failure'); END
    """)
    with pytest.raises(Exception, match="injected failure"):
        client.post(f"{BASE}/rules/R1/revoke")
    assert Store.open_path(path).get("R1").status == "active"
    assert len(store.history()) == 3
