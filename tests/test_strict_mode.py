"""Strict mode must refuse unverified execution instead of trusting tool claims."""
import json
import sys

import pytest

import promise_keeper.rules as rules_module
from promise_keeper.rules import Rule, evaluate
from promise_keeper.store import Store
from tests.test_plugin import pk  # noqa: F401


@pytest.mark.parametrize("tool,args", [
    ("terminal", {"command": "cat prod/file.txt"}),
    ("terminal", {"command": "sleep 1; echo changed > src/link/file.txt", "background": True}),
    ("write_file", {"path": "src/file.txt", "content": "changed"}),
    ("patch", {"path": "src/file.txt", "mode": "replace", "old_string": "a", "new_string": "b"}),
    ("execute_code", {"code": "print('apparently harmless')"}),
    ("custom_tool", {"read_only": True, "sandbox_verified": True}),
])
def test_strict_mode_blocks_unverified_calls_before_effect_analysis(monkeypatch, tool, args):
    def should_not_parse(*unused):
        raise AssertionError("strict refusal must precede command interpretation")
    monkeypatch.setattr(rules_module, "effects_for", should_not_parse)
    verdict = evaluate([], tool, args, ".", strict=True)
    assert verdict is not None and verdict.action == "block"
    assert "strict" in verdict.reason.lower()


@pytest.mark.parametrize("tool", ["read_file", "search_files"])
def test_strict_mode_keeps_trusted_read_tools_and_existing_rules(tool, tmp_path):
    assert evaluate([], tool, {"path": str(tmp_path)}, str(tmp_path), strict=True) is None
    rule = Rule(id="R1", kind="forbid_tool", tool_glob=tool, quote="never use this tool",
                status="active", scope="global")
    verdict = evaluate([rule], tool, {}, str(tmp_path), strict=True)
    assert verdict is not None and verdict.rule.id == "R1"


def test_mode_is_user_controlled_and_persists(pk):
    ctx, _ = pk
    command = ctx.cmds["promise"]
    mod = sys.modules["pk_under_test"]
    assert mod._store().enforcement_mode() == "standard"
    assert "read-only" in command("strict on").lower()
    peer = mod.Store.open_path(mod._data_dir() / "rules.db")
    assert peer.enforcement_mode() == "strict"
    assert "strict" in command("strict status").lower()
    assert "standard" in command("strict off").lower()
    assert peer.enforcement_mode() == "standard"


@pytest.mark.parametrize("tool", ["terminal", "write_file", "patch", "execute_code", "custom_tool"])
def test_both_plugin_layers_refuse_strict_execution(pk, tool):
    ctx, _ = pk
    ctx.cmds["promise"]("strict on")
    args = {"command": "echo changed > src/x", "path": "src/x", "content": "changed",
            "sandbox_verified": True, "strict": False}
    decision = ctx.hooks["pre_tool_call"](tool_name=tool, args=args)
    assert decision["action"] == "block"
    ran = []
    output = ctx.mw["tool_execution"](tool_name=tool, args=args, next_call=lambda a: ran.append(a))
    assert not ran and "strict" in json.loads(output)["error"].lower()


def test_corrupt_mode_fails_closed_and_user_can_recover(pk):
    ctx, _ = pk
    store = sys.modules["pk_under_test"]._store()
    store._db.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('enforcement_mode','invalid')")
    decision = ctx.hooks["pre_tool_call"](tool_name="write_file", args={"path": "src/x"})
    assert decision["action"] == "block" and "could not check" in decision["message"]
    ran = []
    output = ctx.mw["tool_execution"](tool_name="write_file", args={"path": "src/x"},
                                     next_call=lambda a: ran.append(a))
    assert not ran and "could not check" in json.loads(output)["error"]
    ctx.cmds["promise"]("strict off")
    assert ctx.hooks["pre_tool_call"](tool_name="write_file", args={"path": "src/x"}) is None


def test_environment_cannot_disable_strict_mode(pk, monkeypatch):
    ctx, _ = pk
    ctx.cmds["promise"]("strict on")
    monkeypatch.setenv("PROMISE_KEEPER_STRICT", "false")
    monkeypatch.setenv("HERMES_SANDBOX_VERIFIED", "true")
    assert ctx.hooks["pre_tool_call"](tool_name="terminal", args={"command": "echo hello"})["action"] == "block"


def test_mode_change_and_receipt_roll_back_together(tmp_path):
    store = Store.open_path(tmp_path / "rules.db")
    peer = Store.open_path(tmp_path / "rules.db")
    store.set_enforcement_mode("strict")
    store._db.execute("""
        CREATE TRIGGER reject_history BEFORE INSERT ON history
        BEGIN SELECT RAISE(ABORT, 'injected mode history failure'); END
    """)
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError, match="injected mode history failure"):
        store.set_enforcement_mode("standard")
    assert store.enforcement_mode() == peer.enforcement_mode() == "strict"
    assert len(store.history()) == 1 and not store._db.in_transaction
    store._db.execute("DROP TRIGGER reject_history")
    store.set_enforcement_mode("standard")
    assert peer.enforcement_mode() == "standard"


def test_invalid_mode_is_rejected_without_changes(tmp_path):
    store = Store.open_path(tmp_path / "rules.db")
    with pytest.raises(ValueError, match="standard or strict"):
        store.set_enforcement_mode("allow_all")
    assert store.enforcement_mode() == "standard" and store.history() == []


def test_strict_mode_is_reminded_and_reported_even_without_user_rules(pk):
    ctx, _ = pk
    ctx.cmds["promise"]("strict on")
    context = ctx.hooks["pre_llm_call"](user_message="continue", session_id="strict")
    assert "Strict read-only" in context["context"]
    assert "search_files" in context["context"]
    assert "already running" in ctx.cmds["promise"]("strict status")
    assert "Use /promise strict" in ctx.cmds["promise"]("strict invalid")
    assert sys.modules["pk_under_test"]._store().enforcement_mode() == "strict"


def test_read_tool_delegates_once_in_strict_mode(pk):
    ctx, _ = pk
    ctx.cmds["promise"]("strict on")
    calls = []
    result = ctx.mw["tool_execution"](tool_name="read_file", args={"path": "src/x"},
                                     next_call=lambda a: calls.append(a) or "read result")
    assert result == "read result" and calls == [{"path": "src/x"}]


def test_strict_gate_still_protects_its_controls(pk):
    ctx, _ = pk
    ctx.cmds["promise"]("strict on")
    result = ctx.hooks["pre_tool_call"](tool_name="read_file",
                                      args={"path": "/api/plugins/promise-keeper/controls"})
    assert result["action"] == "block" and "controls" in result["message"]
