"""Backend routes for the Promise Keeper panel: /api/plugins/promise-keeper/*

The Desktop panel is driven by a person, so confirm/revoke here count as user actions.
Agents have no tool that reaches these routes, and the rule store is self-protected.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from promise_keeper.store import Store  # noqa: E402

router = APIRouter()
_store: Store | None = None


def _data_dir() -> Path:
    try:
        from plugins.plugin_storage import plugin_data_dir  # type: ignore
        return Path(plugin_data_dir("promise-keeper"))
    except Exception:
        import os
        home = os.environ.get("HERMES_HOME") or os.path.join(os.path.expanduser("~"), ".hermes")
        return Path(home) / "plugin-data" / "promise-keeper"


def store() -> Store:
    global _store
    if _store is None:
        _store = Store.open_path(_data_dir() / "rules.db")
    return _store


def _describe(r) -> str:
    verb = "Asks first" if r.action == "ask" else "Blocks"
    if r.kind == "protect_path":
        return f"{verb}: changes to {r.path}"
    if r.kind == "forbid_tool":
        return f"{verb}: the {r.tool_glob} tool"
    return f"{verb}: {' '.join(r.words)}"


@router.get("/rules")
async def rules():
    s = store()
    counts: dict[str, int] = {}
    day_ago = time.time() - 86400
    recent = []
    for at, rule_id, event, actor, detail in s.history(limit=200):
        if event.startswith("blocked") or event == "asked":
            counts[rule_id] = counts.get(rule_id, 0) + 1
            if len(recent) < 12:
                try:
                    d = json.loads(detail or "{}")
                except ValueError:
                    d = {}
                recent.append({"at": at, "rule": rule_id, "event": event, "tool": str(d.get("tool", ""))[:60],
                               "what": str(d.get("what", ""))[:160], "reason": str(d.get("reason", ""))[:200]})
    out = []
    for r in s.all():
        if r.status == "revoked":
            continue
        d = r.to_dict()
        d.update(summary=_describe(r), coverage=r.coverage(), blocks=counts.get(r.id, 0))
        out.append(d)
    blocked_today = sum(1 for e in recent if e["at"] > day_ago)
    return {"rules": out, "recent": recent, "blocked_today": blocked_today}


def _change(rule_id: str, status: str, event: str):
    s = store()
    r = s.get(rule_id)
    if r is None:
        raise HTTPException(404, "no such rule")
    r.status = status
    s.save(r, event, "user", "desktop")
    return {"ok": True, "id": r.id, "status": r.status}


@router.post("/rules/{rule_id}/confirm")
async def confirm(rule_id: str):
    return _change(rule_id, "active", "confirmed")


@router.post("/rules/{rule_id}/revoke")
async def revoke(rule_id: str):
    return _change(rule_id, "revoked", "revoked")
