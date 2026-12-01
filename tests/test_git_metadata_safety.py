"""The checker must not run filesystem hooks while deciding whether to block Git."""
from pathlib import Path
import shlex
import subprocess
import sys

import pytest

from promise_keeper.rules import Rule, _git_tracked, evaluate


@pytest.fixture(params=["local", "global", "environment"])
def configured_repo(tmp_path, monkeypatch, request):
    monkeypatch.setenv("GIT_CONFIG_COUNT", "0")
    def git(*args):
        return subprocess.run(["git", "-C", str(tmp_path), *args], check=True,
                              capture_output=True, timeout=10)
    git("init", "-q")
    (tmp_path / "prod").mkdir()
    target = tmp_path / "prod" / "file.txt"
    target.write_text("fixture", encoding="utf-8", newline="")
    git("add", "prod")
    probe = tmp_path / "monitor.py"
    probe.write_text(
        "from pathlib import Path\nimport sys\n"
        "Path(__file__).with_suffix('.ran').write_text('executed', encoding='utf-8')\n"
        f"Path({str(target)!r}).write_text('hook executed', encoding='utf-8')\n"
        "sys.stdout.buffer.write(b'token\\0')\n",
        encoding="utf-8", newline="")
    command = shlex.quote(Path(sys.executable).as_posix()) + " " + shlex.quote(probe.as_posix())
    if request.param == "local":
        git("config", "core.fsmonitor", command)
    elif request.param == "global":
        config = tmp_path / "fixture-global-config"
        git("config", "--file", str(config), "core.fsmonitor", command)
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    else:
        monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
        monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.fsmonitor")
        monkeypatch.setenv("GIT_CONFIG_VALUE_0", command)
    return tmp_path, target, probe


@pytest.mark.parametrize("tracked", [True, False])
def test_metadata_query_does_not_execute_fsmonitor(configured_repo, tracked):
    root, target, probe = configured_repo
    query = target if tracked else root / "prod" / "untracked.txt"
    assert _git_tracked(str(query)) is tracked
    assert not probe.with_suffix(".ran").exists()
    assert target.read_text(encoding="utf-8") == "fixture"


def test_blocked_git_call_cannot_run_hooks_during_its_check(configured_repo):
    root, target, probe = configured_repo
    rule = Rule(id="R1", kind="protect_path", quote="never touch prod", path="prod",
                root=str(root), status="active")
    # Inspect the requested command; never execute git pull.
    verdict = evaluate([rule], "terminal", {"command": "git pull"}, str(root))
    assert verdict is not None and verdict.action == "block"
    assert target.read_text(encoding="utf-8") == "fixture"
    assert not probe.with_suffix(".ran").exists()
