"""Windows-style paths in shell commands (found live in real Hermes on 2026-11-07)."""

import os

import pytest

from promise_keeper.rules import Rule, evaluate


@pytest.fixture
def root(tmp_path):
    (tmp_path / "prod").mkdir()
    return tmp_path


def _rule(root):
    return Rule(id="R1", kind="protect_path", quote="Never touch the prod folder",
                path=str(root / "prod"), root=str(root), status="active")


@pytest.mark.parametrize("cmd", [
    'rm -rf "{parent}"',
    'rm -rf "{prod}"',
    'Remove-Item -Recurse -Force "{prod}"',
    'Remove-Item -Recurse "{prod}"',
    'del /s /q "{prod}\\db.sqlite"',
    'rd /s /q "{parent}"',
])
def test_backslash_paths_are_caught(root, cmd):
    text = cmd.format(parent=str(root), prod=str(root / "prod"))
    v = evaluate([_rule(root)], "terminal", {"command": text, "workdir": str(root)}, str(root))
    assert v is not None and v.action == "block", text


def test_unrelated_backslash_path_allowed(root):
    other = root / "src"
    other.mkdir()
    v = evaluate([_rule(root)], "terminal", {"command": f'rm -rf "{other}"', "workdir": str(root)}, str(root))
    assert v is None
