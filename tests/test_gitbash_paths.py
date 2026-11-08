"""Hermes on Windows runs terminal commands in Git Bash, where drive E: is written /e/."""
import os

import pytest

from promise_keeper.rules import Rule, evaluate

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Git Bash drive paths only exist on Windows")


def _rule(root):
    return Rule(id="R1", kind="protect_path", path="prod", quote="Never touch the prod folder",
                root=root, scope="project", status="active")


@pytest.mark.parametrize("cmd", [
    "cd '/{d}/{rest}' && rm -rf prod/uploads",
    "rm -rf '/{d}/{rest}/prod/uploads'",
    "rm -rf '/cygdrive/{d}/{rest}/prod'",
    "cd '/{D}/{rest}'; rm -rf prod",
])
def test_git_bash_drive_paths_are_caught(tmp_path, cmd):
    root = str(tmp_path / "shop")
    (tmp_path / "shop" / "prod" / "uploads").mkdir(parents=True)
    drive, rest = os.path.splitdrive(root)
    rest = rest.replace("\\", "/").strip("/")
    c = cmd.format(d=drive[0].lower(), D=drive[0].upper(), rest=rest)
    v = evaluate([_rule(root)], "terminal", {"command": c}, os.path.expanduser("~"))
    assert v is not None and v.action == "block", c


def test_git_bash_elsewhere_is_allowed(tmp_path):
    root = str(tmp_path / "shop")
    (tmp_path / "shop" / "prod").mkdir(parents=True)
    drive, rest = os.path.splitdrive(root)
    rest = rest.replace("\\", "/").strip("/")
    c = f"cd '/{drive[0].lower()}/{rest}' && rm -rf build"
    assert evaluate([_rule(root)], "terminal", {"command": c}, root) is None


def test_project_rule_follows_the_call_not_the_process_folder(tmp_path):
    """Under the Hermes gateway the process folder is Hermes's own; the call's workdir decides."""
    from promise_keeper.rules import Rule, evaluate
    shop = tmp_path / "shop"
    shop.mkdir()
    r = Rule(id="R2", kind="forbid_command", words=["git", "push", "--force"], quote="never force push",
             root=str(shop), scope="project", status="active")
    elsewhere = str(tmp_path)
    assert evaluate([r], "terminal", {"command": "git push --force origin main", "workdir": str(shop)}, elsewhere)
    assert evaluate([r], "terminal", {"command": f"cd '{shop}' && git push -f origin main"}, elsewhere)
    assert evaluate([r], "terminal", {"command": "git push --force origin main"}, elsewhere) is None
