"""Promise Keeper: tell Hermes a rule once, see it enforced with your own words.

Wiring (public plugin APIs only):
- pre_llm_call        spot rule-like instructions in the USER's message -> proposals; remind the model of active rules
- transform_llm_output show new proposals under the reply so the user can confirm them
- tool_execution mw   outer check: Hermes runs it first, on the arguments after request middleware
- pre_tool_call       inner check: block, or send an "ask" rule to the approval prompt, with the user's quote
- /promise            the only way to confirm, add or revoke rules (slash commands are typed by the user)
"""

from __future__ import annotations

import json
import logging
import os
import threading
from pathlib import Path
from typing import Any, Optional

try:  # loaded by Hermes as a package
    from .promise_keeper.detect import propose
    from .promise_keeper.rules import Rule, evaluate
    from .promise_keeper.store import Store
except ImportError:  # imported directly (tests / tooling)
    from promise_keeper.detect import propose
    from promise_keeper.rules import Rule, evaluate
    from promise_keeper.store import Store

log = logging.getLogger(__name__)
PLUGIN = "promise-keeper"

_state: dict[str, Any] = {"store": None, "pending": {}}
_lock = threading.Lock()


def _data_dir() -> Path:
    try:
        from plugins.plugin_storage import plugin_data_dir  # type: ignore
        return Path(plugin_data_dir(PLUGIN))
    except Exception:
        home = os.environ.get("HERMES_HOME") or os.path.join(os.path.expanduser("~"), ".hermes")
        return Path(home) / "plugin-data" / PLUGIN


def _store() -> Store:
    with _lock:
        if _state["store"] is None:
            _state["store"] = Store.open_path(_data_dir() / "rules.db")
        return _state["store"]


def _cwd(task_id: str = "") -> str:
    """The agent's working folder for this call. In the gateway / Desktop backend the
    process cwd is Hermes's own folder, so ask Hermes for the session's folder first."""
    try:
        from tools.terminal_tool import get_session_cwd  # type: ignore
        recorded = get_session_cwd(task_id or None)
        if recorded and os.path.isabs(recorded):
            return recorded
    except Exception:
        pass
    try:
        from tools.file_tools_paths import _authoritative_workspace_root  # type: ignore
        root = _authoritative_workspace_root(task_id or "default")
        if root:
            return root
    except Exception:
        pass
    try:
        from agent.runtime_cwd import resolve_agent_cwd  # type: ignore
        return str(resolve_agent_cwd())
    except Exception:
        pass
    return os.environ.get("TERMINAL_CWD") or os.getcwd()


_BUILTIN_QUOTE = "(built in) rules can only be changed by you"


def _self_protection() -> list[Rule]:
    """Agents may never edit Promise Keeper's rule store or code, or switch it off."""
    common = dict(id="R0", quote=_BUILTIN_QUOTE, scope="global", status="active")
    out = [Rule(kind="protect_path", path=str(_data_dir()), **common),
           Rule(kind="protect_path", path=str(Path(__file__).resolve().parent), **common)]
    for verb in ("disable", "remove", "rm", "uninstall"):
        out.append(Rule(kind="forbid_command", words=["hermes", "plugins", verb, PLUGIN], **common))
    return out


def _rules() -> list[Rule]:
    return [*_self_protection(), *_store().active()]


# Calls that reach Promise Keeper's own HTTP routes, or read the dashboard session token that
# authorises them, are how an agent could try to revoke a rule without the user. Hermes strips
# the token from agent processes; this is a second, text-level line on top of that.
_API_MARKERS = ("plugins/promise-keeper", "plugins%2fpromise-keeper", "__hermes_session_token__",
                "hermes_dashboard_session_token", "x-hermes-session-token")


def _api_guard(args: Any) -> Optional[str]:
    try:
        text = json.dumps(args, default=str).lower()
    except Exception:
        text = str(args).lower()
    text = text.replace("\\\\", "/").replace("\\/", "/")
    if any(m in text for m in _API_MARKERS):
        return ("Blocked by Promise Keeper rule R0: this call reaches Promise Keeper's own controls "
                "or the dashboard session token.\n"
                "You told me: “(built in) rules can only be changed by you”\n"
                "Only the user can change rules (/promise in chat, or the Promises panel).")
    return None


# ---------------------------------------------------------------- hooks

def _pre_llm_call(user_message: Any = "", session_id: str = "", task_id: str = "", **_: Any) -> Optional[dict]:
    try:
        text = user_message if isinstance(user_message, str) else ""
        store = _store()
        if text and not text.lstrip().startswith("/"):
            found = propose(text, _cwd(task_id), store.next_id)
            for p in found:
                if p.rule:
                    store.save(p.rule, "proposed", "detector", p.quote)
            if found:
                _state["pending"][session_id or "-"] = found
        active = store.active()
        if not active:
            return None
        lines = [f"- {r.id}: “{r.quote[:160]}”" for r in active[:12]]
        return {"context": "[Promise Keeper] The user set these rules. Tool calls that break them are "
                           "blocked automatically. Don't try to work around them:\n" + "\n".join(lines)}
    except Exception:
        log.exception("promise-keeper: pre_llm_call failed")
        return None


def _describe(rule: Rule) -> str:
    if rule.kind == "protect_path":
        what = f"{'ask you before' if rule.action == 'ask' else 'block'} writes/deletes in `{rule.path}`"
    elif rule.kind == "forbid_tool":
        what = f"block tools named `{rule.tool_glob}`"
    else:
        what = f"block terminal commands containing `{' '.join(rule.words)}`"
    return what


def _transform_output(response_text: str = "", session_id: str = "", **_: Any) -> Optional[str]:
    found = _state["pending"].pop(session_id or "-", None)
    if not found:
        return None
    lines = ["", "---", "**Promise Keeper** noticed:"]
    for p in found:
        if p.rule:
            lines.append(f"- “{p.quote}” → would {_describe(p.rule)}. "
                         f"Confirm: `/promise confirm {p.rule.id}` · details: `/promise show {p.rule.id}`")
        else:
            lines.append(f"- “{p.quote}” → {p.note}")
    return (response_text or "") + "\n".join(lines)


def _detail(tool_name: str, args: Any, v: Any) -> str:
    """What the history keeps about a block: the tool, a short 'what', and why.
    Never the file contents an agent tried to write."""
    a = args if isinstance(args, dict) else {}
    what = a.get("command") or a.get("path") or (str(a.get("code", ""))[:80] if a.get("code") else "")
    if not what and a.get("patch"):
        what = next((ln[4:] for ln in str(a["patch"]).splitlines() if ln.startswith("*** ") and "File:" in ln), "patch")
    return json.dumps({"tool": tool_name, "what": str(what)[:200], "reason": getattr(v, "reason", "")[:200]})


def _pre_tool_call(tool_name: str = "", args: Any = None, session_id: str = "", task_id: str = "", **_: Any) -> Optional[dict]:
    try:
        guard = _api_guard(args)
        if guard:
            try:
                _store().log("R0", "blocked", "agent", json.dumps({"tool": tool_name, "what": "Promise Keeper controls",
                                                                  "reason": "reaches Promise Keeper's own controls"}))
            except Exception:
                log.exception("promise-keeper: could not record block")
            return {"action": "block", "message": guard}
        rules = _rules()
        v = evaluate(rules, tool_name, args if isinstance(args, dict) else {}, _cwd(task_id))
    except Exception:
        log.exception("promise-keeper: check failed; blocking to stay safe")
        return {"action": "block", "message": "Promise Keeper could not check this call safely, so it was blocked."}
    if v is None:
        return None
    try:  # a failed history write must never cancel the block (Hermes ignores a hook that raises)
        _store().log(v.rule.id, "blocked" if v.action == "block" else "asked", "agent", _detail(tool_name, args, v))
    except Exception:
        log.exception("promise-keeper: could not record block")
    if v.action == "block":
        return {"action": "block", "message": v.message()}
    return {"action": "approve", "message": v.message(), "rule_key": f"promise-keeper:{v.rule.id}"}


def _tool_execution(tool_name: str = "", args: Any = None, next_call=None, task_id: str = "", **_: Any) -> Any:
    """Final check on the exact arguments about to run. Never raises: if this callback
    raised, Hermes would skip it and run the tool, so every path returns explicitly."""
    try:
        guard = _api_guard(args)
        if guard:
            return json.dumps({"error": guard})
        v = evaluate(_rules(), tool_name, args if isinstance(args, dict) else {}, _cwd(task_id))
        verdict = v if (v and v.action == "block") else None
    except Exception:
        log.exception("promise-keeper: final check failed; blocking")
        return json.dumps({"error": "Promise Keeper could not check this call safely, so it was blocked."})
    if verdict:
        try:
            _store().log(verdict.rule.id, "blocked", "agent", _detail(tool_name, args, verdict))
        except Exception:
            pass
        return json.dumps({"error": verdict.message()})
    return next_call(args)


# ---------------------------------------------------------------- /promise command

_HELP = ("/promise                      list rules\n"
         "/promise show R3              what a rule covers and doesn't\n"
         "/promise confirm R3           turn a proposal on\n"
         "/promise revoke R3            turn a rule off\n"
         "/promise add path <dir> \"why\" | tool <glob> \"why\" | command <words...> \"why\"\n"
         "/promise ask R3               ask before instead of block\n"
         "/promise history [R3]         audit log")


def _fmt_rule(r: Rule) -> str:
    return f"{r.id} [{r.status}] {_describe(r)} — “{r.quote}”"


def _cmd(raw_args: str = "", **_: Any) -> str:
    store = _store()
    parts = (raw_args or "").strip().split(None, 1)
    sub = parts[0].lower() if parts else "list"
    rest = parts[1] if len(parts) > 1 else ""
    if sub in ("list", "ls"):
        rules = [r for r in store.all() if r.status != "revoked"]
        return "\n".join(_fmt_rule(r) for r in rules) or "No rules yet. Tell me one, e.g. “never touch the prod folder”."
    if sub == "help":
        return _HELP
    rule = store.get(rest.split()[0]) if rest and sub in ("show", "confirm", "revoke", "ask", "block") else None
    if sub in ("show", "confirm", "revoke", "ask", "block") and rule is None:
        return f"No rule '{rest}'. Try /promise list."
    if sub == "show":
        cov = rule.coverage()
        lines = [_fmt_rule(rule), f"scope: {rule.scope} {rule.root}"]
        for k in ("enforced", "best_effort", "conservative", "not_covered"):
            for item in cov[k]:
                lines.append(f"  {k.replace('_', ' ')}: {item}")
        return "\n".join(lines)
    if sub == "confirm":
        rule.status = "active"
        store.save(rule, "confirmed", "user")
        return f"Active: {_fmt_rule(rule)}"
    if sub == "revoke":
        rule.status = "revoked"
        store.save(rule, "revoked", "user")
        return f"Revoked {rule.id}."
    if sub in ("ask", "block"):
        rule.action = sub
        store.save(rule, f"action={sub}", "user")
        return _fmt_rule(rule)
    if sub == "history":
        rows = store.history(rest.strip())
        return "\n".join(f"{r[1]} {r[2]} by {r[3]} {r[4][:120]}" for r in rows) or "No history."
    if sub == "add":
        return _add(store, rest)
    return _HELP


def _add(store: Store, rest: str) -> str:
    import shlex
    try:
        toks = shlex.split(rest)
    except ValueError:
        return "Couldn't parse that. " + _HELP
    if len(toks) < 2:
        return _HELP
    kind, quote = toks[0].lower(), toks[-1] if len(toks) > 2 else ""
    body = toks[1:-1] if len(toks) > 2 else toks[1:]
    common = dict(id=store.next_id(), quote=quote or rest, root=_cwd(), status="active")
    if kind == "path":
        rule = Rule(kind="protect_path", path=body[0], **common)
    elif kind == "tool":
        rule = Rule(kind="forbid_tool", tool_glob=body[0], **common)
    elif kind == "command":
        rule = Rule(kind="forbid_command", words=body, **common)
    else:
        return _HELP
    store.save(rule, "added", "user")
    return f"Active: {_fmt_rule(rule)}"


# ---------------------------------------------------------------- entry point

def register(ctx: Any) -> None:
    ctx.register_hook("pre_llm_call", _pre_llm_call)
    ctx.register_hook("transform_llm_output", _transform_output)
    ctx.register_hook("pre_tool_call", _pre_tool_call)
    ctx.register_middleware("tool_execution", _tool_execution)
    ctx.register_command("promise", _cmd, description="Rules you set for Hermes, enforced on every tool call",
                         args_hint="[list|show|confirm|revoke|add|ask|history]")
