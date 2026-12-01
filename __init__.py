"""Promise Keeper: tell Hermes a rule once, see it enforced with your own words.

Wiring (public plugin APIs only):
- pre_llm_call        spot rule-like instructions in the USER's message -> proposals; remind the model of active rules
- transform_llm_output show new proposals under the reply so the user can confirm them
- pre_tool_call       check effective arguments, block or send an "ask" rule to the approval prompt
- tool_execution mw   repeat the check on arguments immediately before delegation
- /promise            the only way to confirm, add or revoke rules (slash commands are typed by the user)
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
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
        strict_context = ("[Promise Keeper] Strict read-only mode is on. Only read_file and search_files "
                          "are permitted. Shell, code, writes and unknown tools are blocked.\n"
                          if store.enforcement_mode() == "strict" else "")
        if not active:
            return {"context": strict_context} if strict_context else None
        lines = [f"- {r.id}: {_describe(r)} (user said: “{r.quote[:160]}”)" for r in active[:12]]
        return {"context": strict_context + "[Promise Keeper] The user set these rules. Tool calls that break them are "
                           "blocked automatically, and only the user can change them, so don't try to work "
                           "around them:\n" + "\n".join(lines) + "\nProtected paths may still be read "
                           "(cat, open for reading, copying out); only changes and deletes are stopped."}
    except Exception:
        log.exception("promise-keeper: pre_llm_call failed")
        return None


def _describe(rule: Rule) -> str:
    """What the rule does, in plain words: 'stop any change or delete in `prod`'."""
    ask = rule.action == "ask"
    if rule.kind == "protect_path":
        return f"{'ask you before any change in' if ask else 'stop any change or delete in'} `{rule.path}`"
    if rule.kind == "forbid_tool":
        return f"{'ask you before using' if ask else 'stop'} the `{rule.tool_glob}` tool"
    return f"{'ask you before running' if ask else 'stop'} `{' '.join(rule.words)}`"


_STATUS = {"active": "on", "proposed": "waiting for your OK", "revoked": "off"}


def _transform_output(response_text: str = "", session_id: str = "", **_: Any) -> Optional[str]:
    found = _state["pending"].pop(session_id or "-", None)
    if not found:
        return None
    rules = [p for p in found if p.rule]
    head = ("**Promise Keeper** heard a rule. It isn't on until you turn it on:" if rules
            else "**Promise Keeper** heard:")
    lines = ["", "---", head]
    for p in found:
        if p.rule:
            lines.append(f"- “{p.quote}” → I'd {_describe(p.rule)}. Turn on: `/promise confirm {p.rule.id}`")
        else:
            lines.append(f"- “{p.quote}” → {p.note}")
    if len(rules) > 1:
        lines.append("Turn them all on: `/promise confirm all` · or use the Promises panel")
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
        v = evaluate(rules, tool_name, args if isinstance(args, dict) else {}, _cwd(task_id),
                     strict=_store().enforcement_mode() == "strict")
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
    """Block checking failures explicitly; Hermes skips middleware that raises
    before delegating. Downstream tool errors propagate without a second call."""
    try:
        guard = _api_guard(args)
        if guard:
            return json.dumps({"error": guard})
        v = evaluate(_rules(), tool_name, args if isinstance(args, dict) else {}, _cwd(task_id),
                     strict=_store().enforcement_mode() == "strict")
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

_HELP = ("/promise                       your rules\n"
         "/promise confirm R3            turn a rule on (no id: the one waiting; `all`: every waiting rule)\n"
         "/promise revoke R3             turn a rule off (undo: /promise confirm R3)\n"
         "/promise ask R3 | block R3     ask you first, or block outright\n"
         "/promise show R3               what a rule covers, and what it can't\n"
         "/promise why                   the last thing a rule stopped, and why\n"
         "/promise strict on|off|status   opt-in read-only execution policy\n"
         "/promise history [R3]          everything that happened\n"
         "/promise add path prod \"it's live\"            protect a folder or file\n"
         "/promise add command git push --force \"why\"  forbid a command\n"
         "/promise add tool browser_* \"why\"            forbid a tool")

_COVERAGE_LABELS = (("enforced", "Always stopped"), ("best_effort", "Usually stopped"),
                    ("conservative", "Stopped to be safe"), ("not_covered", "Not protected"))
_ID_VERBS = ("show", "confirm", "revoke", "ask", "block")


def _fmt_rule(r: Rule) -> str:
    return f"{r.id} ({_STATUS.get(r.status, r.status)}): I {_describe(r)}. You said: “{r.quote}”"


def _why(store: Store) -> str:
    for at, rule_id, event, actor, detail in store.history(limit=200):
        if not (event.startswith("blocked") or event == "asked"):
            continue
        try:
            d = json.loads(detail or "{}")
        except ValueError:
            d = {}
        rule = store.get(rule_id)
        verb = "asked you about" if event == "asked" else "stopped"
        when = time.strftime("%H:%M", time.localtime(at))
        lines = [f"At {when}, {rule_id} {verb}: {d.get('what') or d.get('tool') or 'a tool call'}",
                 f"Why: {d.get('reason') or 'it breaks the rule'}"]
        if rule is not None:
            lines.append(f"You said: “{rule.quote}”")
        if rule_id != "R0":
            lines.append(f"To allow it: /promise revoke {rule_id}, or /promise ask {rule_id} to be asked each time.")
        return "\n".join(lines)
    return "Nothing has been stopped yet."


def _cmd(raw_args: str = "", **_: Any) -> str:
    store = _store()
    parts = (raw_args or "").strip().split(None, 1)
    sub = parts[0].lower() if parts else "list"
    rest = parts[1].strip() if len(parts) > 1 else ""
    if sub in ("list", "ls"):
        rules = [r for r in store.all() if r.status != "revoked"]
        if not rules:
            return "No rules yet. Say one in chat, like “never touch the prod folder”, then turn it on."
        out = [_fmt_rule(r) for r in rules]
        if any(r.status == "proposed" for r in rules):
            out.append("Turn one on with /promise confirm <id>.")
        return "\n".join(out)
    if sub == "help":
        return _HELP
    if sub == "strict":
        choice = rest.lower()
        if choice in ("on", "off"):
            store.set_enforcement_mode("strict" if choice == "on" else "standard")
        elif choice not in ("", "status"):
            return "Use /promise strict on, /promise strict off, or /promise strict status."
        if store.enforcement_mode() == "strict":
            return ("Strict read-only mode is on. Only read_file and search_files are permitted; "
                    "shell, code, writes and unknown tools are blocked. This applies to new tool calls, "
                    "not commands already running. /promise strict off restores standard checks.")
        return "Standard mode is on. Rules are checked before execution; runtime filesystem races require OS isolation."
    if sub == "why":
        return _why(store)
    if sub == "confirm" and (not rest or rest.lower() == "all"):
        waiting = [r for r in store.all() if r.status == "proposed"]
        if not waiting:
            return "Nothing is waiting. /promise lists your rules."
        if not rest and len(waiting) > 1:
            return "Several rules are waiting: " + ", ".join(r.id for r in waiting) + ". Use /promise confirm <id> or /promise confirm all."
        confirmed = []
        for r in waiting:
            changed = store.update(r.id, "confirmed", "user", status="active", include_revoked=False)
            if changed is not None:
                confirmed.append(changed)
        return ("\n".join(f"{r.id} is on. I'll {_describe(r)}." for r in confirmed)
                or "Nothing is waiting. /promise lists your rules.")
    rule = store.get(rest.split()[0]) if rest and sub in _ID_VERBS else None
    if sub in _ID_VERBS and rule is None:
        return f"No rule '{rest}'. /promise lists your rules." if rest else f"Which rule? /promise {sub} R1"
    if sub == "show":
        cov = rule.coverage()
        lines = [_fmt_rule(rule)]
        if rule.scope != "global" and rule.root:
            lines.append(f"Applies to the project at {rule.root}")
        for key, label in _COVERAGE_LABELS:
            for item in cov[key]:
                lines.append(f"  {label}: {item}")
        return "\n".join(lines)
    if sub == "confirm":
        rule = store.update(rule.id, "confirmed", "user", status="active")
        if rule is None:
            return f"No rule '{rest}'. /promise lists your rules."
        return f"{rule.id} is on. I'll {_describe(rule)}."
    if sub == "revoke":
        rule = store.update(rule.id, "revoked", "user", status="revoked")
        if rule is None:
            return f"No rule '{rest}'. /promise lists your rules."
        return f"{rule.id} is off. Undo: /promise confirm {rule.id}"
    if sub in ("ask", "block"):
        rule = store.update(rule.id, f"action={sub}", "user", action=sub)
        if rule is None:
            return f"No rule '{rest}'. /promise lists your rules."
        return f"{rule.id}: I'll {_describe(rule)}."
    if sub == "history":
        rows = store.history(rest)
        out = []
        for at, rule_id, event, actor, detail in rows:
            try:
                d = json.loads(detail) if detail.startswith("{") else {}
            except ValueError:
                d = {}
            what = d.get("what") or detail
            out.append(f"{time.strftime('%m-%d %H:%M', time.localtime(at))}  {rule_id}  {event} by {actor}"
                       + (f": {what[:100]}" if what else ""))
        return "\n".join(out) or "Nothing yet."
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
    return f"{rule.id} is on. I'll {_describe(rule)}."


# ---------------------------------------------------------------- entry point

def register(ctx: Any) -> None:
    ctx.register_hook("pre_llm_call", _pre_llm_call)
    ctx.register_hook("transform_llm_output", _transform_output)
    ctx.register_hook("pre_tool_call", _pre_tool_call)
    ctx.register_middleware("tool_execution", _tool_execution)
    ctx.register_command("promise", _cmd, description="Rules you set for Hermes, enforced on every tool call",
                         args_hint="[list|show|confirm|revoke|add|ask|history|strict]")
