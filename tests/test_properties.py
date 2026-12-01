"""Seeded invariant checks without adding a property-testing dependency."""
import itertools
import random
import shlex
import string

import pytest

from promise_keeper.rules import Rule, evaluate


def names(seed, count=100):
    rng = random.Random(seed)
    alphabet = string.ascii_letters + string.digits + " _-é猫"
    for _ in range(count):
        yield "f-" + "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 30))) + ".txt"


@pytest.mark.parametrize("seed", range(10))
def test_protected_paths_block_and_nearby_paths_allow(tmp_path, seed):
    rule = Rule(id="R1", kind="protect_path", quote="never touch prod", path="prod",
                root=str(tmp_path), status="active")
    for name in names(seed):
        for path in ("prod/" + name, "./prod/" + name, "src/../prod/" + name,
                     (tmp_path / "prod" / name).as_posix()):
            verdict = evaluate([rule], "write_file", {"path": path}, str(tmp_path))
            assert verdict is not None and verdict.action == "block", path
        for path in ("production/" + name, "prod-backup/" + name, "src/" + name,
                     "other/prod/" + name):
            assert evaluate([rule], "write_file", {"path": path}, str(tmp_path)) is None, path


@pytest.mark.parametrize("seed", range(10))
def test_literal_shell_writes_and_reads_remain_distinct(tmp_path, seed):
    rule = Rule(id="R1", kind="protect_path", quote="never touch prod", path="prod",
                root=str(tmp_path), status="active")
    for name in names(seed + 100):
        target = shlex.quote("prod/" + name)
        safe = shlex.quote("src/" + name)
        for command in (f"echo changed > {target}", f"rm -- {target}", f"tee {target}"):
            verdict = evaluate([rule], "terminal", {"command": command}, str(tmp_path))
            assert verdict is not None and verdict.action == "block", command
        for command in (f"cat -- {target}", f"echo changed > {safe}", f"rm -- {safe}"):
            assert evaluate([rule], "terminal", {"command": command}, str(tmp_path)) is None, command


@pytest.mark.parametrize("seed", range(10))
def test_rule_serialization_roundtrips_independent_mutable_fields(seed):
    rng = random.Random(seed)
    for i, name in enumerate(names(seed + 200)):
        rule = Rule(id=f"R{i}", kind=rng.choice(["protect_path", "forbid_tool", "forbid_command"]),
                    quote=name, path="prod/" + name, words=["git", "push", name],
                    ops=rng.choice([["write"], ["delete"], ["write", "delete"]]),
                    scope=rng.choice(["global", "project"]),
                    status=rng.choice(["proposed", "active", "revoked"]),
                    action=rng.choice(["ask", "block"]))
        encoded = rule.to_dict()
        restored = Rule.from_dict(encoded)
        assert restored == rule
        encoded["words"].append("mutated")
        assert rule.words == ["git", "push", name]
        restored.ops.clear()
        assert rule.ops


@pytest.mark.parametrize("seed", range(10))
def test_block_precedence_does_not_depend_on_order_or_unrelated_rules(tmp_path, seed):
    ask = Rule(id="R1", kind="protect_path", quote="ask first", path="prod", action="ask",
               root=str(tmp_path), status="active")
    block = Rule(id="R2", kind="protect_path", quote="never touch prod", path="prod",
                 root=str(tmp_path), status="active")
    unrelated = Rule(id="R3", kind="protect_path", quote="other", path="unrelated",
                     root=str(tmp_path), status="active")
    for name in names(seed + 300):
        for rules in itertools.permutations([ask, block, unrelated]):
            verdict = evaluate(list(rules), "write_file", {"path": "prod/" + name}, str(tmp_path))
            assert verdict is not None and verdict.action == "block" and verdict.rule.id == "R2"
