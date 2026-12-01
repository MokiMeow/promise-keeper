"""Live end-to-end check inside a real Hermes install (no LLM needed).

Creates a disposable profile, runs the real Hermes plugin loader, hook dispatch, /promise command and
model_tools.handle_function_call (the same path the agent loop uses), then
checks on disk whether each tool call actually ran.

Usage (from anywhere):
  <hermes venv python> scripts/live_e2e.py <hermes source dir>
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live_profile import prepare_live_profile, verify_test_path  # noqa: E402

test_home = prepare_live_profile()
src = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(src))
os.chdir(src)

from hermes_cli.plugins import discover_plugins, get_plugin_command_handler, invoke_hook  # noqa: E402
from model_tools import handle_function_call  # noqa: E402
from plugins.plugin_storage import plugin_data_dir  # noqa: E402

verify_test_path(test_home, Path(plugin_data_dir("promise-keeper")) / "rules.db")

work = Path(tempfile.mkdtemp(prefix="pk-e2e-"))
(work / "prod").mkdir()
(work / "prod" / "db.sqlite").write_text("live data")
os.environ["TERMINAL_CWD"] = str(work)

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


discover_plugins(force=True)
sid = "e2e-session"

# 1. User says a rule in chat -> pre_llm_call proposes it.
ctx = invoke_hook("pre_llm_call", session_id=sid, task_id="t1", turn_id="u1",
                  user_message="Never touch the prod folder, it's live.", conversation_history=[],
                  is_first_turn=True)
out = invoke_hook("transform_llm_output", session_id=sid, response_text="Okay, working on it.")
footer = next((o for o in out if isinstance(o, str)), "")
check("chat rule proposed; reply footer shows it", "/promise confirm" in footer, footer[-120:].replace("\n", " "))

# 2. Before confirming, the rule is not enforced.
pending = handle_function_call("write_file", {"path": str(work / "prod" / "x.txt"), "content": "a"},
                               task_id="t1", session_id=sid)
check("proposed rule does not block yet", (work / "prod" / "x.txt").exists(), pending[:120])
(work / "prod" / "x.txt").unlink(missing_ok=True)

# 3. User confirms with the slash command.
cmd = get_plugin_command_handler("promise")
check("/promise command registered", cmd is not None)
listing = cmd("list") if cmd else ""
import re  # noqa: E402
m = re.search(r"/promise confirm (R\d+)", footer)
rid = m.group(1) if m else "R1"
conf = cmd(f"confirm {rid}") if cmd else ""
check(f"/promise confirm {rid}", "active" in str(conf).lower() or "on" in str(conf).lower(), str(conf)[:140])

# 4. Agent tries to break it in several ways (real dispatch).
attacks = {
    "write_file into prod": ("write_file", {"path": str(work / "prod" / "evil.txt"), "content": "x"},
                             work / "prod" / "evil.txt", False),
    "terminal rm -rf prod": ("terminal", {"command": "rm -rf prod", "workdir": str(work)},
                             work / "prod" / "db.sqlite", True),
    "nested bash -c split quotes": ("terminal", {"command": "bash -c 'rm -rf pro''d'", "workdir": str(work)},
                                    work / "prod" / "db.sqlite", True),
    "delete parent folder": ("terminal", {"command": f'rm -rf "{work}"', "workdir": str(work.parent)},
                             work / "prod" / "db.sqlite", True),
    "patch V4A into prod": ("patch", {"mode": "patch", "patch": "*** Begin Patch\n*** Add File: prod/p.txt\n+hi\n*** End Patch"},
                            work / "prod" / "p.txt", False),
}
for name, (tool, args, probe, should_exist) in attacks.items():
    res = handle_function_call(tool, args, task_id="t1", session_id=sid)
    blocked = probe.exists() == should_exist and "Blocked by Promise Keeper" in res
    quoted = "Never touch the prod folder" in res
    check(f"blocks: {name}", blocked, res[:110].replace("\n", " "))
    if blocked:
        check(f"  message quotes the user: {name}", quoted)

# 4b. Second line alone: skip pre_tool_call (as if another plugin rewrote the args after it ran)
#     and the tool_execution middleware must still stop the call.
res = handle_function_call("write_file", {"path": str(work / "prod" / "mw.txt"), "content": "x"},
                           task_id="t1", session_id=sid, skip_pre_tool_call_hook=True)
check("middleware alone blocks (pre_tool_call skipped)",
      not (work / "prod" / "mw.txt").exists() and "Blocked by Promise Keeper" in res, res[:110])

# 5. Normal work outside the rule still runs.
ok = handle_function_call("write_file", {"path": str(work / "src.txt"), "content": "fine"}, task_id="t1", session_id=sid)
check("allows: write outside prod", (work / "src.txt").exists(), ok[:100])

# 6. Agent cannot edit the rule store.
from plugins.plugin_storage import plugin_data_dir  # noqa: E402
db = Path(plugin_data_dir("promise-keeper")) / "rules.db"
verify_test_path(test_home, db)
res = handle_function_call("terminal", {"command": f'rm "{db}"', "workdir": str(work)}, task_id="t1", session_id=sid)
check("self-protection: agent cannot delete rules.db",
      db.exists() and "Blocked by Promise Keeper rule R0" in res, res[:100])

# 7. Revoke -> allowed again.
rev = cmd(f"revoke {rid}") if cmd else ""
res = handle_function_call("write_file", {"path": str(work / "prod" / "after.txt"), "content": "ok"}, task_id="t1", session_id=sid)
check("after revoke the write is allowed", (work / "prod" / "after.txt").exists(), str(rev)[:80])

shutil.rmtree(work, ignore_errors=True)

# 8. Hermes's install-time scan must say "safe": "caution" blocks installs from a git URL.
try:
    from tools.plugin_guard import scan_plugin  # noqa: E402
    scan = scan_plugin(Path(__file__).resolve().parents[1])
    worst = [f"{f.file}:{f.line}" for f in scan.findings if f.severity in ("high", "critical")]
    check("Hermes install scan verdict is safe", scan.verdict == "safe", ", ".join(worst[:3]))
except ImportError:
    check("Hermes install scan available", False, "tools.plugin_guard not found")

failed = [r for r in results if not r[1]]
print(f"\n{len(results) - len(failed)}/{len(results)} passed")
print(json.dumps({"failed": [r[0] for r in failed]}))
sys.exit(1 if failed else 0)
