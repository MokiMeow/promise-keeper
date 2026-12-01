"""Real Hermes dispatch and approval regression checks, using disposable data.

Creates and enables a disposable profile before importing Hermes.
The real human-approval gate uses deterministic test callbacks, never a model.
"""
from pathlib import Path
import json
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live_profile import prepare_live_profile, verify_test_path  # noqa: E402

test_home = prepare_live_profile()
source = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(source))
os.chdir(source)
os.environ["HERMES_YOLO_MODE"] = "false"
os.environ["HERMES_EXEC_ASK"] = "false"
os.environ["HERMES_SESSION_KEY"] = "promise-keeper-isolated-regression"
os.environ["HERMES_SESSION_PLATFORM"] = "cli"

from hermes_cli.plugins import discover_plugins, get_plugin_command_handler  # noqa: E402
from model_tools import handle_function_call  # noqa: E402
from tools.approval_context import reset_hermes_interactive_context, set_hermes_interactive_context  # noqa: E402
from tools.approval_prompt import Unanswered  # noqa: E402
from tools.terminal_tool import set_approval_callback  # noqa: E402
from plugins.plugin_storage import plugin_data_dir  # noqa: E402

verify_test_path(test_home, Path(plugin_data_dir("promise-keeper")) / "rules.db")

work = Path(tempfile.mkdtemp(prefix="pk-regression-"))
(work / "prod").mkdir()
os.environ["TERMINAL_CWD"] = str(work)
discover_plugins(force=True)
command = get_plugin_command_handler("promise")
assert command is not None
added = command('add path prod "ask before changing prod"')
rid = re.search(r"R\d+", added).group()
command(f"ask {rid}")
results = []
calls = []
choices = []


def check(name, ok):
    results.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name)


def callback(target, reason, **kwargs):
    calls.append((target, reason))
    choice = choices.pop(0)
    if isinstance(choice, Exception):
        raise choice
    return choice


def write(name, *, skip_hook=False):
    target = work / "prod" / name
    result = handle_function_call("write_file", {"path": str(target), "content": "fixture"},
                                 task_id="pk-regression", session_id="pk-regression",
                                 skip_pre_tool_call_hook=skip_hook)
    return target, result


token = set_hermes_interactive_context(False)
try:
    target, result = write("unattended.txt")
    check("ask rule fails closed with no human present",
          not target.exists() and "approval" in result.lower())
finally:
    reset_hermes_interactive_context(token)

token = set_hermes_interactive_context(True)
set_approval_callback(callback)
try:
    choices.append("deny")
    target, result = write("denied.txt")
    check("human denial blocks the actual write", not target.exists() and len(calls) == 1)
    check("approval prompt carries the user's rule", rid in calls[-1][1] and "ask before changing prod" in calls[-1][1])
    choices.append("once")
    target, result = write("once.txt")
    check("one-shot approval executes the real tool", target.exists() and target.read_text() == "fixture")
    choices.append("deny")
    target, result = write("after-once.txt")
    check("one-shot approval does not approve the next write", not target.exists() and len(calls) == 3)
    choices.append(RuntimeError("injected approval callback failure"))
    target, result = write("callback-error.txt")
    check("approval callback error fails closed", not target.exists() and len(calls) == 4)
    choices.append(Unanswered("injected unanswered prompt"))
    target, result = write("unanswered.txt")
    check("unanswered approval fails closed", not target.exists() and len(calls) == 5)
    command(f"block {rid}")
    target, result = write("blocked.txt")
    check("block rule does not open an approval prompt",
          not target.exists() and len(calls) == 5 and "Blocked by Promise Keeper" in result)
    target, result = write("middleware.txt", skip_hook=True)
    check("execution middleware independently blocks the real tool",
          not target.exists() and "Blocked by Promise Keeper" in result)
    outside = work / "outside.txt"
    handle_function_call("write_file", {"path": str(outside), "content": "ordinary"},
                         task_id="pk-regression", session_id="pk-regression")
    check("ordinary writes still execute without prompting",
          outside.exists() and outside.read_text() == "ordinary" and len(calls) == 5)
    command(f"revoke {rid}")
    target, result = write("revoked.txt")
    check("explicit revocation restores the actual write", target.exists() and len(calls) == 5)
    check("every queued test decision was consumed", not choices)
    check("user can enable strict read-only mode", "read-only" in command("strict on").lower())
    for skip_hook in (False, True):
        target, result = write(f"strict-{skip_hook}.txt", skip_hook=skip_hook)
        check(f"strict mode blocks the real write (skip hook={skip_hook})",
              not target.exists() and "strict" in result.lower() and "Blocked by Promise Keeper" in result)
    escaped = work / "strict-background.txt"
    result = handle_function_call("terminal", {"command": f'echo changed > "{escaped}"', "background": True},
                                  task_id="pk-regression", session_id="pk-regression")
    check("strict mode refuses the background launch", not escaped.exists() and "strict" in result.lower())
    result = handle_function_call("read_file", {"path": str(outside)},
                                  task_id="pk-regression", session_id="pk-regression")
    check("strict mode keeps the real read tool working", "ordinary" in result)
    check("user can return to standard checks", "Standard mode" in command("strict off"))
finally:
    set_approval_callback(None)
    reset_hermes_interactive_context(token)
    shutil.rmtree(work)

failed = [name for name, ok in results if not ok]
print(f"{len(results) - len(failed)}/{len(results)} passed")
print(json.dumps({"failed": failed}))
raise SystemExit(bool(failed))
