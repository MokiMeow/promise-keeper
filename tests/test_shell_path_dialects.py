"""Recognized Windows filesystem verbs retain their path syntax on either host."""
import os

import pytest

from promise_keeper.rules import Rule, evaluate


def rule(root):
    return Rule(id="R1", kind="protect_path", path="prod", root=str(root),
                quote="never change prod", status="active")


@pytest.mark.parametrize("command", [
    r"Remove-Item prod\file.txt", r"Set-Content prod\file.txt changed",
    r"Copy-Item src\file.txt prod\file.txt", r"Move-Item src\file.txt prod\file.txt",
    r"New-Item prod\file.txt", r"del /q prod\file.txt",
    r"cmd /c del prod\file.txt", r"cmd /c for %f in (prod\*) do del %f",
    r"set target=prod\file.txt & del %target%", r"(Get-Item prod\file.txt).Delete()",
])
def test_windows_command_paths_still_reach_protected_folder(tmp_path, command):
    (tmp_path / "prod").mkdir()
    verdict = evaluate([rule(tmp_path)], "terminal", {"command": command}, str(tmp_path))
    assert verdict is not None and verdict.action == "block", command


@pytest.mark.parametrize("command", [
    r"Remove-Item src\file.txt", r"Set-Content src\file.txt changed",
    r"Copy-Item prod\file.txt src\file.txt", r"del /q production\file.txt",
])
def test_windows_command_paths_outside_target_remain_allowed(tmp_path, command):
    (tmp_path / "prod").mkdir()
    assert evaluate([rule(tmp_path)], "terminal", {"command": command}, str(tmp_path)) is None


@pytest.mark.parametrize("argument", [r"src\cleanup.ps1", "src/cleanup.ps1"])
def test_powershell_script_lookup_uses_provider_separators(tmp_path, argument):
    (tmp_path / "prod").mkdir()
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "cleanup.ps1").write_text(r"Set-Content prod\file.txt changed", encoding="utf-8", newline="")
    command = f'powershell -File "{argument}"'
    verdict = evaluate([rule(tmp_path)], "terminal", {"command": command}, str(tmp_path))
    assert verdict is not None and verdict.action == "block"


@pytest.mark.skipif(os.name == "nt", reason="Backslashes are literal filename characters only on POSIX")
@pytest.mark.parametrize("tool,args", [
    ("write_file", {"path": r"prod\file.txt", "content": "ordinary"}),
    ("terminal", {"command": r"rm 'prod\file.txt'"}),
    ("terminal", {"command": r"mkdir 'prod\child'"}),
])
def test_posix_literal_backslashes_are_not_windows_paths(tmp_path, tool, args):
    (tmp_path / "prod").mkdir()
    assert evaluate([rule(tmp_path)], tool, args, str(tmp_path)) is None


@pytest.mark.skipif(os.name == "nt", reason="A native cwd can contain a literal backslash only on POSIX")
@pytest.mark.parametrize("explicit_workdir", [False, True])
@pytest.mark.parametrize("command", [
    "Set-Content prod/file.txt changed", r"Remove-Item prod\file.txt",
    'Set-Content "$PWD/prod/file.txt" changed',
    "powershell -File src/cleanup.ps1", r"powershell -File src\cleanup.ps1",
    'powershell -Command \'Set-Location "$PWD/prod"; Set-Content file.txt changed\'',
])
def test_windows_syntax_preserves_the_native_posix_working_directory(tmp_path, command, explicit_workdir):
    project = tmp_path / r"project\name"
    (project / "prod").mkdir(parents=True)
    (project / "src").mkdir()
    (project / "src" / "cleanup.ps1").write_text("Set-Content prod/file.txt changed", encoding="utf-8", newline="")
    args = {"command": command}
    if explicit_workdir:
        args["workdir"] = str(project)
    verdict = evaluate([rule(project)], "terminal", args, str(project))
    assert verdict is not None and verdict.action == "block"


@pytest.mark.skipif(os.name == "nt", reason="Distinct literal and separator paths require POSIX")
@pytest.mark.parametrize("protected_script", ["literal", "separators"])
def test_script_lookup_checks_both_native_and_provider_path_readings(tmp_path, protected_script):
    (tmp_path / "prod").mkdir()
    (tmp_path / "src").mkdir()
    for kind, path in (("literal", tmp_path / r"src\cleanup.ps1"),
                       ("separators", tmp_path / "src" / "cleanup.ps1")):
        path.write_text("Set-Content prod/file.txt changed" if kind == protected_script else "Write-Output safe",
                        encoding="utf-8", newline="")
    verdict = evaluate([rule(tmp_path)], "terminal",
                       {"command": r"powershell -File src\cleanup.ps1"}, str(tmp_path))
    assert verdict is not None and verdict.action == "block"


@pytest.mark.parametrize("command", [
    r"Set-Location prod\sub; Set-Content file.txt changed",
    r'cmd /c "cd prod\sub && del file.txt"',
])
def test_directory_changes_normalize_only_the_new_path_component(tmp_path, command):
    (tmp_path / "prod" / "sub").mkdir(parents=True)
    verdict = evaluate([rule(tmp_path)], "terminal", {"command": command}, str(tmp_path))
    assert verdict is not None and verdict.action == "block"
