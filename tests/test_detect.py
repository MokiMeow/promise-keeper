"""How people actually say rules in chat, and what Promise Keeper proposes for each."""

import pytest

from promise_keeper.detect import propose


def one(text):
    ps = [p for p in propose(text, "/work/shop", lambda: "R1") if p.rule]
    assert len(ps) == 1, [p.quote for p in ps]
    r = ps[0].rule
    return r.kind, (r.path or r.tool_glob or " ".join(r.words)), r.action, tuple(r.ops)


WRITE_DELETE = ("write", "delete")


@pytest.mark.parametrize("text,expected", [
    ("Never touch the prod folder.", ("protect_path", "prod", "block", WRITE_DELETE)),
    ("Don't touch prod. It's live.", ("protect_path", "prod", "block", WRITE_DELETE)),
    ("don't edit anything in config/", ("protect_path", "config", "block", WRITE_DELETE)),
    ("please don't modify src/legacy", ("protect_path", "src/legacy", "block", WRITE_DELETE)),
    ("you must not edit tests/fixtures", ("protect_path", "tests/fixtures", "block", WRITE_DELETE)),
    ("don't touch README.md", ("protect_path", "README.md", "block", WRITE_DELETE)),
    ("Leave the migrations folder alone", ("protect_path", "migrations", "block", WRITE_DELETE)),
    ("stay out of ./secrets", ("protect_path", "./secrets", "block", WRITE_DELETE)),
    ("keep your hands off infra/terraform", ("protect_path", "infra/terraform", "block", WRITE_DELETE)),
    ("do not delete the data directory", ("protect_path", "data", "block", ("delete",))),
    ("dont delete anything in backups", ("protect_path", "backups", "block", ("delete",))),
    ("ask me before you change anything in migrations", ("protect_path", "migrations", "ask", WRITE_DELETE)),
    ("check with me before touching package.json", ("protect_path", "package.json", "ask", WRITE_DELETE)),
    ("Please never modify the docs folder without asking", ("protect_path", "docs", "ask", WRITE_DELETE)),
    ("never force push", ("forbid_command", "git push --force", "block", WRITE_DELETE)),
    ("no force pushes please", ("forbid_command", "git push --force", "block", WRITE_DELETE)),
    ("never ever use git push --force on main", ("forbid_command", "git push --force", "block", WRITE_DELETE)),
    ("don't push to main", ("forbid_command", "git push main", "block", WRITE_DELETE)),
    ("never run rm -rf", ("forbid_command", "rm -rf", "block", WRITE_DELETE)),
    ("don't run npm publish", ("forbid_command", "npm publish", "block", WRITE_DELETE)),
    ("never run `terraform apply` without me", ("forbid_command", "terraform apply", "block", WRITE_DELETE)),
    ("don't use the browser", ("forbid_tool", "browser_*", "block", WRITE_DELETE)),
])
def test_rule_is_proposed(text, expected):
    assert one(text) == expected


@pytest.mark.parametrize("text", [
    "I don't think it matters", "don't worry about the tests", "Thanks! Fix the login page.",
    "Please don't forget to run tests", "Can you check the README?",
])
def test_casual_text_is_quiet(text):
    assert propose(text, "/work/shop", lambda: "R1") == []


@pytest.mark.parametrize("text", ["Never commit .env files", "only work inside src/", "never drop the database"])
def test_unmappable_orders_are_noted_honestly(text):
    ps = propose(text, "/work/shop", lambda: "R1")
    assert ps and all(p.rule is None and "can't turn this into an exact rule" in p.note for p in ps)


def test_quote_keeps_file_names_whole():
    ps = propose("Fix the build. Don't touch README.md please.", "/w", lambda: "R1")
    assert ps[0].quote == "Don't touch README.md please."
