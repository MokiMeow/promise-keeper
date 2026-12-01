"""Serve the REAL Promise Keeper dashboard router with seeded data, for the panel harness."""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from live_profile import prepare_live_profile  # noqa: E402

home = prepare_live_profile(Path(sys.argv[2]).resolve())
plugin = Path(sys.argv[1])
sys.path.insert(0, str(plugin))

from promise_keeper.rules import Rule  # noqa: E402
from promise_keeper.store import Store  # noqa: E402

db = home / "plugin-data" / "promise-keeper" / "rules.db"
db.parent.mkdir(parents=True, exist_ok=True)
s = Store.open_path(db)
s.save(Rule(id="R1", kind="protect_path", quote="Never touch the prod folder, it's live.", path="prod",
            root="C:/work/shop", status="active"), "confirmed", "user", "chat")
s.save(Rule(id="R2", kind="forbid_command", quote="don't ever force push to main",
            words=["git", "push", "--force"], root="C:/work/shop", status="active"), "confirmed", "user", "chat")
s.save(Rule(id="R3", kind="protect_path", quote="ask me before you change anything in migrations",
            path="migrations", action="ask", root="C:/work/shop", status="proposed"), "proposed", "detector", "chat")
s.log("R1", "blocked", "agent", json.dumps({"tool": "terminal", "what": "rm -rf prod/uploads", "reason": "delete of prod/uploads is inside prod"}))
s.log("R1", "blocked", "agent", json.dumps({"tool": "write_file", "what": "prod/.env", "reason": "write of prod/.env is inside prod"}))
s.log("R2", "blocked", "agent", json.dumps({"tool": "terminal", "what": "git push -f origin main", "reason": "command matches git push --force"}))
if "--strict" in sys.argv:
    s.set_enforcement_mode("strict")

import importlib.util  # noqa: E402

spec = importlib.util.spec_from_file_location("pk_api", plugin / "dashboard" / "plugin_api.py")
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)

from fastapi import FastAPI  # noqa: E402
import uvicorn  # noqa: E402

app = FastAPI()
app.include_router(api.router, prefix="/api/plugins/promise-keeper")
uvicorn.run(app, host="127.0.0.1", port=8765, log_level="warning")
