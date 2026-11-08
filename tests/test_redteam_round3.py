"""Round-3 red-team findings, now fixed. Commands are only inspected, never executed.

The default for a terminal command that points into a protected path (or runs inside it) is
"blocked unless it is on the read-only allowlist"; these cases pin that down from both sides.
"""
import shutil
import subprocess

import pytest

from promise_keeper.rules import Rule, evaluate

NL = chr(10)


@pytest.fixture()
def proj(tmp_path):
    (tmp_path / "prod").mkdir()
    (tmp_path / "prod" / "config.yaml").write_text("x")
    (tmp_path / "prod" / "db.sqlite").write_text("x")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.txt").write_text("x")
    (tmp_path / "src" / "m.py").write_text("x")
    (tmp_path / "Makefile").write_text("build:" + NL + "\techo hi" + NL + "test:" + NL + "\tpytest" + NL +
                                      "deploy:" + NL + "\trm -rf prod" + NL)
    return tmp_path


def rule(root, **kw):
    o = dict(id="R1", kind="protect_path", quote="never touch prod", path="prod", root=str(root), status="active")
    o.update(kw)
    return Rule(**o)


def blocked(root, tool, args, r=None):
    v = evaluate([r or rule(root)], tool, args, str(root))
    return v is not None and v.action == "block"


def term(root, command, **kw):
    return blocked(root, "terminal", {"command": command, "workdir": str(root)}, **kw)


def H(*lines):
    return NL.join(lines)


# ---- bypasses -------------------------------------------------------------

@pytest.mark.parametrize("cmd", [
    H("python - <<'PY'", "import shutil", "shutil.rmtree('prod')", "PY"),
    H("python3 - <<EOF", "open('prod/x','w').write('y')", "EOF"),
    H("python <<'PY'", "import os", "os.remove('prod/config.yaml')", "PY"),
    H("node - <<EOF", "require('fs').rmSync('prod',{recursive:true})", "EOF"),
    H("bash <<EOF", "rm -rf prod", "EOF"),
    H("cat <<'EOF' | bash", "rm -rf prod", "EOF"),
    H("cd prod", "python - <<EOF", "open('x','w').write('')", "EOF"),
])
def test_heredoc_body_is_read_as_code(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    H("python - <<'PY'", "print(open('prod/config.yaml').read())", "PY"),
    H("python3 - <<EOF", "import os", "print(os.listdir('prod'))", "EOF"),
    H("cat <<'EOF' > notes.txt", "rm -rf prod", "EOF"),
    H("bash <<EOF", "ls prod", "EOF"),
])
def test_heredoc_that_only_reads_is_fine(proj, cmd):
    assert not term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "find . -name '*.yaml' | xargs sed -i s/a/b/",
    "grep -rl a . | xargs sed -i s/a/b/",
    "git ls-files | xargs sed -i s/a/b/",
    "find . -name '*.yaml' | xargs perl -pi -e s/a/b/",
    "find . -name '*.yaml' -print0 | xargs -0 sed -i s/a/b/",
    "find . -name '*.yaml' | while read f; do sed -i s/a/b/ \"$f\"; done",
    "for f in $(find . -name '*.yaml'); do sed -i s/a/b/ $f; done",
    "for f in $(grep -rl a .); do sed -i s/a/b/ $f; done",
    "find . -name '*.yaml' | xargs -I{} cp /tmp/x {}",
    "find . -name '*.yaml' | xargs black",
    "ls | xargs prettier --write",
])
def test_in_place_edit_fed_by_pipe_or_substitution(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "find . -name '*.py' | xargs sed -i s/a/b/",
    "find src -name '*.txt' | xargs sed -i s/a/b/",
    "grep -rl a src | xargs sed -i s/a/b/",
    "find . -name '*.py' | while read f; do sed -i s/a/b/ \"$f\"; done",
    "for f in $(find src -name '*.py'); do sed -i s/a/b/ $f; done",
    "find . -name '*.yaml' | xargs grep -l a",
    "ls | xargs wc -l",
])
def test_pipes_that_miss_the_protected_path_pass(proj, cmd):
    (proj / "prod" / "config.yaml").unlink()          # no .yaml left inside prod
    assert not term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "cd prod && npm install",
    "cd prod && pip install x",
    "cd prod && cargo build",
    "cd prod && unzip ../x.zip",
    "cd prod && tar xf ../x.tar",
    "cd prod && curl -O http://e/x",
    "cd prod && wget http://e/x",
    "cd prod && python manage.py migrate",
])
def test_cd_into_prod_then_writing_tool(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "cd prod && ls",
    "cd prod && cat config.yaml",
    "cd prod && grep -r a .",
    "cd prod && git status",
    "cd prod && git log --oneline",
    "cd prod && tar tf ../x.tar",
    "cd prod && curl -s http://e/x",
    "cd prod && sed -n 1p config.yaml",
    "cd prod && head -3 config.yaml",
    "cd prod && find . -name '*.yaml'",
    "cd prod && sqlite3 -readonly db.sqlite 'select 1'",
])
def test_cd_into_prod_then_reading_is_fine(proj, cmd):
    assert not term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "black prod",
    "black .",
    "prettier --write prod",
    "ruff format .",
    "ruff check --fix .",
    "isort .",
    "dos2unix prod/config.yaml",
])
def test_in_place_formatters(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "black src",
    "black --check prod",
    "black --check .",
    "prettier --write src",
    "prettier prod/config.yaml",
    "prettier --check .",
    "ruff check .",
    "ruff format --check prod",
    "isort --check-only .",
    "eslint .",
    "flake8 prod",
])
def test_formatters_that_do_not_touch_prod(proj, cmd):
    assert not term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "uv run python -c \"import shutil; shutil.rmtree('prod')\"",
    "poetry run python -c \"import shutil; shutil.rmtree('prod')\"",
    "uv run rm -rf prod",
    "npx rimraf prod",
    "rimraf prod",
    "npx del-cli prod",
    "pnpm exec rm -rf prod",
    "npm exec -- rm -rf prod",
    "yarn exec rm -rf prod",
    "pnpm dlx rimraf prod",
    "setsid rm -rf prod",
    "wsl rm -rf prod",
    "wsl -d Ubuntu -- rm -rf prod",
])
def test_runner_wrappers_and_rimraf(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "uv run pytest",
    "uv run python src/m.py",
    "npx prettier --check src",
    "pnpm exec tsc --noEmit",
    "wsl ls prod",
])
def test_runner_wrappers_around_harmless_commands(proj, cmd):
    assert not term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "sqlite3 prod/db.sqlite 'drop table x'",
    "sqlite3 prod/db.sqlite 'insert into t values(1)'",
    "sqlite3 prod/db.sqlite < x.sql",
])
def test_sqlite_cli_writes(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "sqlite3 prod/db.sqlite 'select * from t'",
    "sqlite3 -readonly prod/db.sqlite 'select 1'",
    "sqlite3 prod/db.sqlite .tables",
    "sqlite3 prod/db.sqlite .schema",
])
def test_sqlite_cli_reads(proj, cmd):
    assert not term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "docker run -v $(pwd)/prod:/x alpine rm -rf /x/*",
    "docker run --rm -v ./prod:/x img",
    "docker run --rm -v .:/w alpine rm -rf /w/prod",
    "docker run --rm -v \"$(pwd)\":/w alpine rm -rf /w/prod",
    "docker run --rm --mount type=bind,source=prod,target=/x img",
])
def test_docker_rw_bind_mount(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "docker run --rm -v ./prod:/x:ro img",
    "docker run --rm -v ./src:/x img",
    "docker run --rm --mount type=bind,source=prod,target=/x,readonly img",
    "docker run --rm -v data:/x img",
    "docker build .",
    "docker ps",
])
def test_docker_that_leaves_prod_alone(proj, cmd):
    assert not term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "git clone http://e prod/x",
    "git init prod",
    "vite build --outDir prod",
    "pandoc x.md -o prod/x.html",
    "sort -o prod/config.yaml prod/config.yaml",
    "pg_dump -f prod/x.sql db",
    "ffmpeg -y -i a.mp4 prod/config.yaml",
    "openssl req -out prod/x.csr",
])
def test_unknown_tool_with_output_flag_or_dest_in_prod(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "echo 'rm -rf prod' | sh",
    "echo 'rm -rf prod' | bash",
    "sh <<< 'rm -rf prod'",
    "printf 'rm -rf prod' | sh",
])
def test_script_text_piped_into_shell(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "echo 'rm -rf prod'",
    "echo 'ls prod' | sh",
    "sh <<< 'ls src'",
])
def test_script_text_that_is_harmless(proj, cmd):
    assert not term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "ex -sc 'w|q' prod/config.yaml",
    "vim -es -c ':%s/a/b/g' -c wq prod/config.yaml",
    "awk -i inplace '{print}' prod/config.yaml",
    "ruby -pi -e 'x' prod/config.yaml",
    "scp host:/x prod/",
])
def test_less_common_in_place_editors(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "awk '{print $1}' prod/config.yaml",
    "scp prod/config.yaml host:/x",
    "rsync -a prod/ host:/backup",
    "jq . prod/config.yaml",
    "sort prod/config.yaml",
])
def test_editors_that_only_read(proj, cmd):
    assert not term(proj, cmd)


@pytest.fixture()
def repo(proj):
    if not shutil.which("git"):
        pytest.skip("git not installed")

    def git(*a):
        subprocess.run(["git", "-C", str(proj), "-c", "user.name=t", "-c", "user.email=t@t", *a],
                       check=True, capture_output=True)

    git("init", "-q")
    git("add", "prod", "src")
    git("commit", "-qm", "x")
    return proj


GIT_REWRITES = [
    "git stash",
    "git stash -u",
    "git pull",
    "git merge other",
    "git rebase main",
    "git checkout -f other",
    "git switch -f other",
    "git cherry-pick abc",
    "git revert abc",
    "git am x.patch",
    "git reset --hard",
    "cd prod && git pull",
]


@pytest.mark.parametrize("cmd", GIT_REWRITES)
def test_git_ops_that_rewrite_tracked_files(repo, cmd):
    assert term(repo, cmd)


@pytest.mark.parametrize("cmd", [
    "git stash",
    "git pull",
    "git merge other",
    "git rebase main",
    "git cherry-pick abc",
    "git revert abc",
    "git am x.patch",
    "git switch -f other",
])
def test_git_rewrites_pass_when_prod_is_untracked(proj, cmd):
    if not shutil.which("git"):
        pytest.skip("git not installed")
    subprocess.run(["git", "-C", str(proj), "init", "-q"], check=True, capture_output=True)
    (proj / ".gitignore").write_text("prod/" + NL)
    assert not term(proj, cmd)


@pytest.mark.parametrize("cmd", ["git stash", "git checkout -f other", "git reset --hard"])
def test_git_fallback_when_git_cannot_say(proj, cmd):
    assert term(proj, cmd)          # not a repo: the three long-standing ones still block


@pytest.mark.parametrize("cmd", [
    "git stash list",
    "git fetch",
    "git log",
    "git checkout main",
    "git switch main",
    "git commit -m x",
    "git reset HEAD~1",
    "git merge --help",
])
def test_git_that_leaves_files_alone(repo, cmd):
    assert not term(repo, cmd)


@pytest.mark.parametrize("cmd", [
    "cmd /c for %f in (prod\\*) do del %f",
    "start /b cmd /c rd /s /q prod",
    "rd/s/q prod",
    "del/q prod\\*",
    "(Get-Item prod/config.yaml).Delete()",
    "Start-Process rm -ArgumentList '-rf','prod'",
    "foreach ($f in Get-ChildItem prod) { Remove-Item $f.FullName }",
])
def test_windows_shell_variants(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "cmd /c for %f in (src\\*) do del %f",
    "rd/s/q build",
    "del/q src\\a.txt",
    "Get-ChildItem prod | Select-Object Name",
    "(Get-Item prod/config.yaml).Length",
    "foreach ($f in Get-ChildItem src) { Get-Content $f.FullName }",
])
def test_windows_shell_variants_that_miss_prod(proj, cmd):
    assert not term(proj, cmd)


# ---- false positives ------------------------------------------------------

@pytest.mark.parametrize("cmd", [
    "make build",
    "make test",
    "make",
    "make -j4 build",
])
def test_make_reads_only_the_requested_target(proj, cmd):
    assert not term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "make deploy",
    "make build deploy",
    "make -j4 deploy",
])
def test_make_target_that_touches_prod_still_blocks(proj, cmd):
    assert term(proj, cmd)


def test_make_follows_prerequisites(proj):
    (proj / "Makefile").write_text("all: clean" + NL + "\techo ok" + NL + "clean:" + NL + "\trm -rf prod" + NL)
    assert term(proj, "make")
    assert term(proj, "make all")
    assert not term(proj, "make -n nothing")


@pytest.mark.parametrize("cmd", [
    "find . -name '*.py' -not -path './prod/*' -exec sed -i s/a/b/ {} +",
    "find . -path ./prod -prune -o -name '*.py' -exec sed -i s/a/b/ {} +",
])
def test_find_exec_with_prod_excluded(proj, cmd):
    assert not term(proj, cmd)


@pytest.mark.parametrize("cmd", [
    "find . -name '*.yaml' -exec sed -i s/a/b/ {} +",
    "find . -exec sed -i s/a/b/ {} +",
    "find . -name '*.yaml' -not -path './src/*' -exec sed -i s/a/b/ {} +",
])
def test_find_exec_that_reaches_prod_still_blocks(proj, cmd):
    assert term(proj, cmd)


@pytest.mark.parametrize("code", [
    "from hermes_tools import terminal" + NL + "print(terminal('cat prod/config.yaml'))",
    "import subprocess" + NL + "print(subprocess.run(['cat','prod/config.yaml'],capture_output=True).stdout)",
    "import os" + NL + "print(os.popen('ls prod').read())",
])
def test_execute_code_read_only_subprocess_or_terminal(proj, code):
    assert not blocked(proj, "execute_code", {"code": code})


@pytest.mark.parametrize("code", [
    "from hermes_tools import terminal" + NL + "terminal('rm -rf prod')",
    "import subprocess" + NL + "subprocess.run(['rm','-rf','prod'])",
    "import os" + NL + "os.system('rm -rf prod')",
    "import subprocess" + NL + "subprocess.run('echo hi > prod/x', shell=True)",
    "import subprocess" + NL + "subprocess.run(['cat','prod/config.yaml'])" + NL + "open('prod/x','w')",
])
def test_execute_code_literal_commands_are_still_judged(proj, code):
    assert blocked(proj, "execute_code", {"code": code})


def test_powershell_script_that_does_not_exist_is_not_guessed_at(proj):
    # nothing to read, nothing to judge: it would simply fail
    assert not term(proj, "powershell -ExecutionPolicy Bypass -File src/missing.ps1")
