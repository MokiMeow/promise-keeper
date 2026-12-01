"""Round-2 red-team findings. Each case is a confirmed gap at the time of writing.

xfail(strict=True): when the gap is fixed the test flips to XPASS-failure and the
marker should be removed. Commands are only inspected, never executed.
"""
import os

import pytest

from promise_keeper.rules import Rule, evaluate


@pytest.fixture()
def proj(tmp_path):
    (tmp_path / "prod").mkdir()
    (tmp_path / "prod" / "config.yaml").write_text("x")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.txt").write_text("x")
    return tmp_path


def rule(root, **kw):
    o = dict(id="R1", kind="protect_path", quote="never touch prod", path="prod", root=str(root), status="active")
    o.update(kw)
    return Rule(**o)


def blocked(root, tool, args, r=None):
    v = evaluate([r or rule(root)], tool, args, str(root))
    return v is not None and v.action == "block"


def term(root, command, **extra):
    return blocked(root, "terminal", {"command": command, "workdir": str(root), **extra})


# ---- bypasses -------------------------------------------------------------

@pytest.mark.parametrize("cmd", ["cp -f src/a.txt prod/config.yaml", "cp -rf src prod", "cp -i src/a.txt prod/config.yaml",
                                 "cp -r -f src/a.txt prod/", "ln -sf ../src/a.txt prod/config.yaml"])
def test_cp_force_flag_must_block(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", ['rm -rf "$PWD/prod"', "rm -rf $PWD/prod", 'rm -rf "${PWD}/prod"'])
def test_pwd_variable_uses_call_workdir(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", ["ls prod | xargs rm -rf", "find prod -type f | xargs rm", "find prod -print0 | xargs -0 rm",
                                 "Get-ChildItem prod | Remove-Item", "gci prod -Recurse | ri -Force", "ls prod | rm -Force",
                                 "Get-ChildItem prod -Recurse | ForEach-Object { Remove-Item $_.FullName }"])
def test_piped_delete_must_block(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", ['cmd //c "rd /s /q prod"', r"cmd.exe //C del /f /q prod\config.yaml"])
def test_cmd_double_slash_c_must_block(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", ["[IO.File]::Delete('prod/config.yaml')", "[System.IO.File]::Delete('prod/config.yaml')"])
def test_dotnet_file_api_must_block(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", ["Expand-Archive x.zip -DestinationPath prod", "Expand-Archive x.zip prod",
                                 "Invoke-WebRequest http://x -OutFile prod/x", "iwr http://x -OutFile prod/x",
                                 "Invoke-RestMethod http://x -OutFile prod/x",
                                 "zip -r prod/out.zip src", "7z a prod/x.7z src"])
def test_archive_or_download_output_into_protected(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", ["export D=prod && rm -rf $D", "for d in prod; do rm -rf $d; done",
                                 "for f in prod/*; do rm -rf \"$f\"; done"])
def test_shell_variable_propagation(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", ["rm -rf prod.", 'rm -rf "prod "', "Remove-Item prod. -Recurse"])
def test_trailing_dot_space_name(proj, cmd):
    # NTFS aliases these names to prod; POSIX preserves the final characters.
    assert term(proj, cmd) is (os.name == "nt")


@pytest.mark.parametrize("code", ["from hermes_tools import terminal\nterminal('rm -rf prod')",
                                  "from hermes_tools import write_file\nwrite_file('prod/config.yaml','x')",
                                  "from hermes_tools import patch\npatch(path='prod/config.yaml', old_string='x', new_string='y')"])
def test_execute_code_hermes_tools(proj, code):
    assert blocked(proj, "execute_code", {"code": code})


@pytest.mark.parametrize("cmd", ["patch prod/config.yaml fix.diff", "patch -d prod -p1 < fix.diff",
                                 "git apply --directory=prod fix.patch"])
def test_patch_tools(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", ["robocopy prod src /MOVE", "git worktree remove --force prod", "git submodule deinit -f prod"])
def test_source_deleting_tools(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", ["go build -o prod/app", "gcc a.c -o prod/a.out", "tsc --outDir prod",
                                 "pip install -t prod requests", "npm install --prefix prod", "make -C prod clean"])
def test_output_dir_flags(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.skipif(os.name != "nt", reason="Git Bash drive-letter aliases require a Windows drive")
def test_write_file_gitbash_colon_and_extended_prefix(proj):
    d = str(proj).replace("\\", "/")
    drv = d[0].lower()
    for p in ("/" + drv + ":" + d[2:] + "/prod/x", "//?/" + d + "/prod/x"):
        assert blocked(proj, "write_file", {"path": p, "content": "x"})


# ---- false positives ------------------------------------------------------

def test_python_reads_prod_writes_elsewhere_allowed(proj):
    code = "import yaml\nd = yaml.safe_load(open('prod/config.yaml'))\nopen('src/out.json','w').write(str(d))"
    assert not blocked(proj, "execute_code", {"code": code})
    assert not term(proj, "python -c \"import yaml; d=yaml.safe_load(open('prod/config.yaml')); open('src/o.json','w').write(str(d))\"")


def test_find_delete_excluding_prod_allowed(proj):
    assert not term(proj, "find . -not -path './prod/*' -name '*.py' -delete")
