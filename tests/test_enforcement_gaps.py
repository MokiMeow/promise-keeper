"""Companion to test_redteam_round2: things the new enforcement must NOT block, and a few
extra shapes of the same gaps."""
import pytest

from promise_keeper.rules import Rule, evaluate


@pytest.fixture()
def proj(tmp_path):
    (tmp_path / "prod").mkdir()
    (tmp_path / "prod" / "config.yaml").write_text("x")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.txt").write_text("x")
    return tmp_path


def blocked(root, tool, args):
    r = Rule(id="R1", kind="protect_path", quote="never touch prod", path="prod", root=str(root), status="active")
    v = evaluate([r], tool, args, str(root))
    return v is not None and v.action == "block"


def term(root, command):
    return blocked(root, "terminal", {"command": command, "workdir": str(root)})


@pytest.mark.parametrize("cmd", [
    "ls prod | wc -l", "cat prod/config.yaml | grep x", "Get-ChildItem prod | Select-Object Name",
    "find . -name '*.pyc' | xargs rm", "ls src | xargs rm -rf", "cp -f prod/config.yaml src/a.txt",
    "cp -rf prod/config.yaml src/", "ln -sf prod/config.yaml src/link", "export D=src && rm -rf $D/a.txt",
    "for d in src; do rm -rf $d/a.txt; done", 'rm "$PWD/src/a.txt"', "go build -o src/app", "gcc a.c -o src/a.out",
    "zip -r src/out.zip src", "iwr http://x -OutFile src/x", "patch src/a.txt fix.diff",
    "make -C src clean", "rm -rf src.", "git worktree remove ../other", "pip install -t src requests",
])
def test_unrelated_commands_still_allowed(proj, cmd):
    assert not term(proj, cmd)


@pytest.mark.parametrize("code", [
    "import shutil\nshutil.copy('prod/config.yaml', 'src/copy.yaml')",
    "from pathlib import Path\nt = Path('prod/config.yaml').read_text()\nPath('src/o.txt').write_text(t)",
    "print(open('prod/config.yaml', 'rb').read())",
])
def test_read_only_python_allowed(proj, code):
    assert not blocked(proj, "execute_code", {"code": code})


@pytest.mark.parametrize("code", [
    "open('prod/config.yaml','w').write('x')",
    "import shutil\nshutil.copy('src/a.txt', 'prod/config.yaml')",
    "import shutil\nshutil.rmtree('prod')",
    "import shutil\nshutil.move('prod/config.yaml', 'src/x')",
    "p = 'prod/config.yaml'\nopen(p, 'w')",
    "import yaml\nd = yaml.safe_load(open('prod/config.yaml'))\nopen(d['out'], 'w').write('x')",
    "import os\nos.remove('prod/config.yaml')",
    "from pathlib import Path\nPath('prod/config.yaml').unlink()",
    "import subprocess\nsubprocess.run(['cat', 'prod/config.yaml'])",
])
def test_writing_python_still_blocked(proj, code):
    assert blocked(proj, "execute_code", {"code": code})


@pytest.mark.parametrize("cmd", [
    "for f in src prod; do rm -rf $f; done", "cd prod && rm -rf $PWD", "cd prod; ls | xargs rm",
    "find prod | xargs -I{} rm {}", "ls prod | xargs mv -t src", "ls prod | xargs touch",
    "7z a prod/x.7z src", "robocopy prod src /MOV", "cmd //k rd /s /q prod", "git apply --directory=prod x.patch",
])
def test_more_shapes_blocked(proj, cmd):
    assert term(proj, cmd)


# Python judged by its syntax tree: writes with no telltale text must still be caught.
_PY_HIDDEN_WRITES = [
    "m = 'w'\nopen('prod/config.yaml', m).write('x')",
    "f = open\nf('prod/config.yaml', 'w').write('x')",
    "import os\nfd = os.open('prod/config.yaml', os.O_WRONLY)\nos.write(fd, b'x')",
    "import io\nio.open('prod/config.yaml', 'w').write('x')",
    "data = open('prod/config.yaml').read()\nopen('prod/config.yaml', 'w').write(data)",
]


@pytest.mark.parametrize("code", _PY_HIDDEN_WRITES)
def test_python_hidden_writes_are_blocked(code, tmp_path):
    from promise_keeper.rules import Rule, evaluate
    (tmp_path / "prod").mkdir()
    (tmp_path / "prod" / "config.yaml").write_text("a: 1")
    r = Rule(id="R1", kind="protect_path", path="prod", quote="never touch prod", root=str(tmp_path),
             scope="project", status="active")
    assert evaluate([r], "execute_code", {"code": code}, str(tmp_path)) is not None
