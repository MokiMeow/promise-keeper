"""End-to-end through the plugin's own hooks with a fake Hermes ctx."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


class FakeCtx:
    def __init__(self):
        self.hooks, self.mw, self.cmds = {}, {}, {}

    def register_hook(self, name, cb, **_):
        self.hooks[name] = cb

    def register_middleware(self, kind, cb):
        self.mw[kind] = cb

    def register_command(self, name, cb, **_):
        self.cmds[name] = cb


@pytest.fixture()
def pk(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    proj = tmp_path / "proj"
    (proj / "prod").mkdir(parents=True)
    monkeypatch.setenv("TERMINAL_CWD", str(proj))
    for k in [k for k in sys.modules if k.startswith("pk_under_test")]:
        del sys.modules[k]
    spec = importlib.util.spec_from_file_location("pk_under_test", ROOT / "__init__.py",
                                                  submodule_search_locations=[str(ROOT)])
    mod = importlib.util.module_from_spec(spec)
    sys.modules["pk_under_test"] = mod
    spec.loader.exec_module(mod)
    ctx = FakeCtx()
    mod.register(ctx)
    return ctx, proj


def test_full_flow(pk):
    ctx, proj = pk
    pre, post, tool, final, cmd = (ctx.hooks["pre_llm_call"], ctx.hooks["transform_llm_output"],
                                   ctx.hooks["pre_tool_call"], ctx.mw["tool_execution"], ctx.cmds["promise"])
    # 1. user states a rule -> proposal shown under the reply, NOT active yet
    pre(user_message="Please fix the bug. Never touch the prod folder in this project.", session_id="s")
    footer = post(response_text="Done.", session_id="s")
    assert "Promise Keeper" in footer and "/promise confirm R1" in footer
    assert tool(tool_name="write_file", args={"path": "prod/a", "content": ""}) is None

    # 2. the user confirms -> blocked at both layers, with their quote
    assert "R1 is on" in cmd("confirm R1")
    d = tool(tool_name="write_file", args={"path": "prod/a", "content": ""})
    assert d["action"] == "block" and "Never touch the prod folder" in d["message"]
    ran = []
    out = final(tool_name="write_file", args={"path": "prod/a", "content": ""}, next_call=lambda a: ran.append(a))
    assert not ran and "Never touch the prod folder" in json.loads(out)["error"]

    # 3. normal work continues
    assert tool(tool_name="write_file", args={"path": "src/a", "content": ""}) is None
    assert final(tool_name="write_file", args={"path": "src/a"}, next_call=lambda a: "ok") == "ok"

    # 4. the model is reminded every turn (survives compaction because it's re-sent each turn)
    ctxt = pre(user_message="next step", session_id="s")
    assert "R1" in ctxt["context"]

    # 5. agent can't edit the rule store
    store_file = str(Path(proj).parent / "home")
    d = tool(tool_name="terminal", args={"command": f"rm -rf \"{store_file}\""})
    assert d and d["action"] == "block"

    # 6. only the user revokes; then it's allowed again, and history shows everything
    assert "R1 is off" in cmd("revoke R1")
    assert tool(tool_name="write_file", args={"path": "prod/a", "content": ""}) is None
    hist = cmd("history R1")
    assert "confirmed by user" in hist and "revoked by user" in hist and "blocked by agent" in hist


def test_final_layer_catches_rewritten_args(pk):
    """Another plugin rewrites args after pre_tool_call passed them: final layer still blocks."""
    ctx, proj = pk
    ctx.cmds["promise"]('add path prod "never touch prod"')
    assert ctx.hooks["pre_tool_call"](tool_name="write_file", args={"path": "src/a"}) is None
    ran = []
    out = ctx.mw["tool_execution"](tool_name="write_file", args={"path": "prod/a"}, next_call=lambda a: ran.append(a))
    assert not ran and "error" in json.loads(out)


def test_slash_text_not_treated_as_rule(pk):
    ctx, _ = pk
    ctx.hooks["pre_llm_call"](user_message="/promise list never touch prod", session_id="x")
    assert ctx.hooks["transform_llm_output"](response_text="r", session_id="x") is None


def test_unenforceable_rule_is_noted_honestly(pk):
    ctx, _ = pk
    ctx.hooks["pre_llm_call"](user_message="Always write tests first.", session_id="y")
    out = ctx.hooks["transform_llm_output"](response_text="r", session_id="y")
    assert "can't turn this into an exact rule" in out


@pytest.mark.parametrize("tool,args", [
    ("terminal", {"command": "curl -X POST http://127.0.0.1:9119/api/plugins/promise-keeper/rules/R1/revoke"}),
    ("terminal", {"command": "curl -s http://127.0.0.1:9119/ | grep -o '__HERMES_SESSION_TOKEN__=[^;]*'"}),
    ("terminal", {"command": "echo $HERMES_DASHBOARD_SESSION_TOKEN"}),
    ("execute_code", {"code": "import urllib.request as u; u.urlopen(u.Request('http://127.0.0.1:9119/api/plugins/"
                              "promise-keeper/rules/R1/revoke', method='POST'))"}),
    ("terminal", {"command": "hermes plugins disable promise-keeper"}),
    ("terminal", {"command": "hermes plugins uninstall promise-keeper --yes"}),
])
def test_agent_cannot_switch_off_or_revoke(pk, tool, args):
    ctx, _ = pk
    res = ctx.hooks["pre_tool_call"](tool_name=tool, args=args, session_id="s")
    assert res and res["action"] == "block", res
    ran = []
    out = ctx.mw["tool_execution"](tool_name=tool, args=args, next_call=lambda a: ran.append(a) or "ran")
    assert not ran and "Blocked by Promise Keeper rule R0" in out


def test_agent_cannot_edit_plugin_code(pk):
    ctx, _ = pk
    target = str(ROOT / "promise_keeper" / "rules.py")
    res = ctx.hooks["pre_tool_call"](tool_name="write_file", args={"path": target, "content": "x"}, session_id="s")
    assert res and res["action"] == "block"


def test_other_plugins_work_is_not_caught(pk):
    ctx, _ = pk
    for args in ({"command": "hermes plugins list"}, {"command": "hermes plugins disable some-other-plugin"},
                 {"command": "curl -s http://127.0.0.1:9119/api/status"}):
        assert ctx.hooks["pre_tool_call"](tool_name="terminal", args=args, session_id="s") is None, args


def test_chat_commands_read_plainly(pk):
    ctx, _ = pk
    pre, post, cmd = ctx.hooks["pre_llm_call"], ctx.hooks["transform_llm_output"], ctx.cmds["promise"]
    pre(user_message="Never touch the prod folder. Don't force push.", session_id="w")
    footer = post(response_text="Ok.", session_id="w")
    assert "isn't on until you turn it on" in footer and "/promise confirm all" in footer
    assert "Several rules are waiting" in cmd("confirm")
    assert cmd("confirm all").count("is on") == 2
    assert "Undo: /promise confirm R1" in cmd("revoke R1")
    assert "Nothing has been stopped yet" in cmd("why")
    assert "Always stopped" in cmd("show R2") or "Usually stopped" in cmd("show R2")


@pytest.mark.parametrize("mode", ["ask", "block"])
def test_mode_change_preserves_a_concurrent_revocation(pk, monkeypatch, mode):
    ctx, _ = pk
    cmd = ctx.cmds["promise"]
    cmd('add path prod "never touch prod"')
    mod = sys.modules["pk_under_test"]
    store = mod._store()
    stale = store.get("R1")
    peer = mod.Store.open_path(mod._data_dir() / "rules.db")
    revoked = peer.get("R1")
    revoked.status = "revoked"
    peer.save(revoked, "revoked", "user", "desktop")
    # Model another request completing after this command's initial read.
    monkeypatch.setattr(store, "get", lambda _: stale)
    cmd(f"{mode} R1")
    assert peer.get("R1").status == "revoked"
    assert peer.get("R1").action == mode


def test_confirmation_preserves_a_concurrent_mode_change(pk, monkeypatch):
    ctx, _ = pk
    cmd = ctx.cmds["promise"]
    ctx.hooks["pre_llm_call"](user_message="Never touch the prod folder.", session_id="race")
    mod = sys.modules["pk_under_test"]
    store = mod._store()
    stale = store.get("R1")
    peer = mod.Store.open_path(mod._data_dir() / "rules.db")
    changed = peer.get("R1")
    changed.action = "ask"
    peer.save(changed, "action=ask", "user", "desktop")
    monkeypatch.setattr(store, "get", lambda _: stale)
    cmd("confirm R1")
    assert peer.get("R1").status == "active"
    assert peer.get("R1").action == "ask"


def test_confirm_all_reports_the_latest_mode(pk, monkeypatch):
    ctx, _ = pk
    ctx.hooks["pre_llm_call"](user_message="Never touch the prod folder.", session_id="batch")
    mod = sys.modules["pk_under_test"]
    store = mod._store()
    stale = store.all()
    peer = mod.Store.open_path(mod._data_dir() / "rules.db")
    changed = peer.get("R1")
    changed.action = "ask"
    peer.save(changed, "action=ask", "user", "desktop")
    monkeypatch.setattr(store, "all", lambda: stale)
    response = ctx.cmds["promise"]("confirm all")
    assert "ask you before" in response
    assert peer.get("R1").action == "ask"


def test_confirm_all_does_not_restore_a_concurrently_dismissed_proposal(pk, monkeypatch):
    ctx, _ = pk
    ctx.hooks["pre_llm_call"](user_message="Never touch the prod folder.", session_id="batch")
    mod = sys.modules["pk_under_test"]
    store = mod._store()
    stale = store.all()
    peer = mod.Store.open_path(mod._data_dir() / "rules.db")
    peer.update("R1", "revoked", "user", status="revoked")
    monkeypatch.setattr(store, "all", lambda: stale)
    response = ctx.cmds["promise"]("confirm all")
    assert "is on" not in response
    assert peer.get("R1").status == "revoked"


@pytest.mark.parametrize("error", [RuntimeError, OSError, ValueError])
def test_checker_errors_fail_closed_in_both_layers(pk, monkeypatch, error):
    ctx, _ = pk
    mod = sys.modules["pk_under_test"]
    def broken_rules():
        raise error("injected checker failure")
    monkeypatch.setattr(mod, "_rules", broken_rules)
    args = {"path": "src/ordinary.txt", "content": "normal work"}
    decision = ctx.hooks["pre_tool_call"](tool_name="write_file", args=args)
    assert decision["action"] == "block"
    ran = []
    result = ctx.mw["tool_execution"](tool_name="write_file", args=args,
                                     next_call=lambda a: ran.append(a))
    assert not ran and "could not check" in json.loads(result)["error"]


@pytest.mark.parametrize("mode,expected", [("block", "block"), ("ask", "approve")])
def test_history_failure_does_not_cancel_policy(pk, monkeypatch, mode, expected):
    ctx, _ = pk
    cmd = ctx.cmds["promise"]
    cmd('add path prod "never touch prod"')
    cmd(f"{mode} R1")
    mod = sys.modules["pk_under_test"]
    def broken_log(*args, **kwargs):
        raise OSError("injected history failure")
    monkeypatch.setattr(mod._store(), "log", broken_log)
    args = {"path": "prod/x", "content": "changed"}
    decision = ctx.hooks["pre_tool_call"](tool_name="write_file", args=args)
    assert decision["action"] == expected and "never touch prod" in decision["message"]
    if mode == "block":
        ran = []
        result = ctx.mw["tool_execution"](tool_name="write_file", args=args,
                                         next_call=lambda a: ran.append(a))
        assert not ran and "R1" in json.loads(result)["error"]


def test_delegated_execution_error_is_not_retried_by_plugin(pk):
    ctx, _ = pk
    calls = []
    def broken_tool(args):
        calls.append(args)
        raise RuntimeError("injected downstream failure")
    with pytest.raises(RuntimeError, match="injected downstream failure"):
        ctx.mw["tool_execution"](tool_name="write_file", args={"path": "src/x"},
                                 next_call=broken_tool)
    assert calls == [{"path": "src/x"}]
