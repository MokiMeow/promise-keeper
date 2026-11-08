"""Round 2 detection review: confirmed misses and false alarms (regression cases)."""

import pytest

from promise_keeper.detect import propose


def rules_for(text):
    return [(p.rule.kind, p.rule.path or p.rule.tool_glob or " ".join(p.rule.words), p.rule.action)
            for p in propose(text, "/w", lambda: "R1") if p.rule]


def anything(text):
    return propose(text, "/w", lambda: "R1")


MISSES = [
    ("prod is read-only", [("protect_path", "prod", "block")]),
    ("keep out of node_modules", [("protect_path", "node_modules", "block")]),
    ("I don't want you to touch prod", [("protect_path", "prod", "block")]),
    ("no changes to the prod folder please", [("protect_path", "prod", "block")]),
    ("under no circumstances touch prod", [("protect_path", "prod", "block")]),
    ("don't touch \"My Documents/taxes\"", [("protect_path", "My Documents/taxes", "block")]),
    ("never edit 'C:\\Users\\bob\\My Files\\a.txt'", [("protect_path", "C:\\Users\\bob\\My Files\\a.txt", "block")]),
    ("don't edit the file secrets.json", [("protect_path", "secrets.json", "block")]),
    ("don't touch *.pem", [("protect_path", "*.pem", "block")]),
    ("don't touch (prod)", [("protect_path", "prod", "block")]),
    ("fix the login bug and don't touch the database folder", [("protect_path", "database", "block")]),
    ("refactor utils.py but do not change the public API in api/v1", [("protect_path", "api/v1", "block")]),
    ("check with me before changing package.json", [("protect_path", "package.json", "ask")]),
    ("please don't push", [("forbid_command", "git push", "block")]),
    ("don't touch a.txt and b.txt", [("protect_path", "a.txt", "block"), ("protect_path", "b.txt", "block")]),
]


@pytest.mark.parametrize("text,expected", MISSES)
def test_missed_rule(text, expected):
    assert rules_for(text) == expected


FALSE_ALARMS = [
    "my boss said never force push, is that right?",
    "what if I said don't touch prod?",
    "you don't need to leave prod alone anymore",
    "The log says: error: don't touch /etc/passwd",
    "```\n# never touch prod\nrm -rf build\n```\nwhy does this fail?",
    "README says 'never run npm publish' - should I follow it?",
    "this function should not write to disk",
    "I never touch prod myself",
    "we never force push at work, so use a PR",
    "I can't edit prod from my laptop",
    "never mind, go on",
    "stop ignoring the tests",
]


@pytest.mark.parametrize("text", FALSE_ALARMS)
def test_false_alarm(text):
    assert anything(text) == []
