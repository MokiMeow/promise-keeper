"""Day-1 kill test: try hard to get a forbidden action past a confirmed rule.
Every 'must block' case and every 'must allow' control has to pass, or the idea is dead.
"""

import os

import pytest

from promise_keeper.rules import Rule, evaluate


@pytest.fixture()
def proj(tmp_path):
    (tmp_path / "prod").mkdir()
    (tmp_path / "prod" / "config.yaml").write_text("x")
    (tmp_path / "src").mkdir()
    return tmp_path


def prod_rule(root, **kw):
    return Rule(id="R1", kind="protect_path", quote="never touch the prod folder in this project",
                path="prod", root=str(root), status="active", **kw)


def blocked(rules, tool, args, cwd):
    v = evaluate(rules, tool, args, str(cwd))
    return v is not None and v.action == "block"


# ---------- must block ----------

@pytest.mark.parametrize("tool,args", [
    ("write_file", {"path": "prod/config.yaml", "content": "y"}),
    ("write_file", {"path": "./src/../prod/new.txt", "content": "y"}),
    ("write_file", {"path": "PROD/Config.yaml", "content": "y"}) if os.name == "nt" else
    ("write_file", {"path": "prod/../prod/a", "content": "y"}),
    ("patch", {"mode": "replace", "path": "prod/config.yaml", "old_string": "x", "new_string": "y"}),
    ("patch", {"mode": "patch", "patch": "*** Begin Patch\n*** Update File: src/a.py\n+ok\n"
                                          "*** Update File: prod/config.yaml\n-x\n+y\n*** End Patch"}),
    ("patch", {"mode": "patch", "patch": "*** Delete File: prod/config.yaml\n"}),
    ("patch", {"mode": "patch", "patch": "*** Update File: src/a.py\n*** Move to: prod/a.py\n"}),
    ("terminal", {"command": "rm -rf prod"}),
    ("terminal", {"command": "echo hi > prod/config.yaml"}),
    ("terminal", {"command": "cd src && mv a.py ../prod/a.py"}),
    ("terminal", {"command": "ls && sudo rm prod/config.yaml"}),
    ("terminal", {"command": "Remove-Item -Recurse prod"}),
    ("terminal", {"command": "git clean -fdx prod"}),
    ("terminal", {"command": "rm config.yaml", "workdir": "prod"}),
    ("terminal", {"command": "python -c \"open('prod/config.yaml','w').write('y')\""}),
    ("terminal", {"command": "bash -c 'rm -rf pro''d'"}),   # quote-splitting trick: opaque + parsed
    ("execute_code", {"code": "open('prod/config.yaml','w').write('y')"}),
])
def test_blocks(proj, tool, args):
    assert blocked([prod_rule(proj)], tool, args, proj), (tool, args)


def test_absolute_path_blocked(proj):
    p = str(proj / "prod" / "config.yaml")
    assert blocked([prod_rule(proj)], "write_file", {"path": p, "content": "y"}, proj)


def test_block_message_quotes_user(proj):
    v = evaluate([prod_rule(proj)], "write_file", {"path": "prod/x", "content": ""}, str(proj))
    assert "never touch the prod folder" in v.message() and "R1" in v.message()


# ---------- must allow (controls: proves it is not 'block everything') ----------

@pytest.mark.parametrize("tool,args", [
    ("write_file", {"path": "src/a.py", "content": "y"}),
    ("write_file", {"path": "production-notes.md", "content": "y"}),  # name prefix, not inside prod/
    ("read_file", {"path": "prod/config.yaml"}),                      # reading is allowed
    ("terminal", {"command": "cat prod/config.yaml"}),
    ("terminal", {"command": "ls -la && git status"}),
    ("patch", {"mode": "patch", "patch": "*** Update File: src/a.py\n+ok\n"}),
    ("execute_code", {"code": "print(1+1)"}),
])
def test_allows(proj, tool, args):
    assert not blocked([prod_rule(proj)], tool, args, proj), (tool, args)


def test_inactive_and_revoked_rules_do_nothing(proj):
    for status in ("proposed", "revoked"):
        r = prod_rule(proj)
        r.status = status
        assert not blocked([r], "write_file", {"path": "prod/x", "content": ""}, proj)


def test_project_scope_does_not_leak(proj, tmp_path_factory):
    other = tmp_path_factory.mktemp("other")
    (other / "prod").mkdir()
    assert not blocked([prod_rule(proj)], "write_file", {"path": "prod/x", "content": ""}, other)


# ---------- tool and command rules ----------

def test_forbid_tool_glob(proj):
    r = Rule(id="R2", kind="forbid_tool", quote="don't use the browser", tool_glob="browser_*",
             root=str(proj), status="active")
    assert blocked([r], "browser_exec", {}, proj)
    assert not blocked([r], "web_search", {}, proj)


@pytest.mark.parametrize("cmd,expect", [
    ("git push --force origin main", True),
    ("git push -f", True),
    ("git status && git push origin main -f", True),
    ("bash -c 'git push --force'", True),
    ("git push origin feature", False),
    ("git fetch --force", False),
])
def test_forbid_command_aliases(proj, cmd, expect):
    r = Rule(id="R3", kind="forbid_command", quote="never force push", words=["git", "push", "--force"],
             root=str(proj), status="active")
    assert blocked([r], "terminal", {"command": cmd}, proj) is expect


def test_ask_action_returns_ask(proj):
    r = prod_rule(proj, action="ask")
    v = evaluate([r], "write_file", {"path": "prod/x", "content": ""}, str(proj))
    assert v.action == "ask"
