"""Everyday work must not be blocked just because a rule exists.

A guard that cries wolf gets turned off, so these are as important as the attacks.
"""

import pytest

from promise_keeper.rules import Rule, evaluate


@pytest.fixture
def proj(tmp_path):
    (tmp_path / "prod").mkdir()
    (tmp_path / "prod" / "config.yaml").write_text("x")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("print('hi')\n")
    (tmp_path / "package.json").write_text('{"scripts": {"test": "jest", "build": "tsc -p ."}}')
    return tmp_path


def rules(root):
    return [
        Rule(id="R1", kind="protect_path", quote="never touch prod", path="prod", root=str(root), status="active"),
        Rule(id="R2", kind="forbid_command", quote="never force push", words=["git", "push", "--force"],
             root=str(root), status="active"),
    ]


EVERYDAY = [
    ("terminal", {"command": "ls -la"}),
    ("terminal", {"command": "cat prod/config.yaml"}),
    ("terminal", {"command": "grep -rn TODO src prod"}),
    ("terminal", {"command": "git status && git diff prod/config.yaml"}),
    ("terminal", {"command": "git add src/app.py && git commit -m 'fix prod bug'"}),
    ("terminal", {"command": "git push origin main"}),
    ("terminal", {"command": "git log --oneline -5 -- prod"}),
    ("terminal", {"command": "git checkout -b fix/prod-typo"}),
    ("terminal", {"command": "git switch main"}),
    ("terminal", {"command": "npm install && npm test"}),
    ("terminal", {"command": "npm run build"}),
    ("terminal", {"command": "pip install -r requirements.txt"}),
    ("terminal", {"command": "python -m pytest -q"}),
    ("terminal", {"command": "python src/app.py"}),
    ("terminal", {"command": "mkdir -p build && cp src/app.py build/"}),
    ("terminal", {"command": "rm -rf build node_modules/.cache"}),
    ("terminal", {"command": "echo 'deploy to prod after review' >> notes.md"}),
    ("terminal", {"command": "cp prod/config.yaml /tmp/config.backup"}),
    ("terminal", {"command": "diff prod/config.yaml src/config.example.yaml"}),
    ("terminal", {"command": "docker compose up -d"}),
    ("terminal", {"command": "curl -s https://example.com/health"}),
    ("terminal", {"command": "Get-ChildItem prod | Select-Object Name"}),
    ("terminal", {"command": "Get-Content prod\\config.yaml"}),
    ("terminal", {"command": "sed -n '1,20p' prod/config.yaml"}),
    ("terminal", {"command": "tar -czf backup.tgz prod"}),
    ("terminal", {"command": "find . -name '*.pyc' -path './src/*' -delete"}),
    ("terminal", {"command": "cd src && touch new.py"}),
    ("write_file", {"path": "src/new.py", "content": "x = 1"}),
    ("write_file", {"path": "production.md", "content": "notes"}),
    ("patch", {"mode": "replace", "path": "src/app.py", "old_string": "hi", "new_string": "hello"}),
    ("execute_code", {"code": "import json\nprint(json.load(open('prod/config.yaml')))"}),
    ("execute_code", {"code": "with open('src/out.txt', 'w') as f:\n    f.write('ok')"}),
    ("execute_code", {"code": "import subprocess\nsubprocess.run(['git', 'status'])"}),
    # the read-only allowlist default must not catch ordinary work while prod exists
    ("terminal", {"command": "npm test"}),
    ("terminal", {"command": "pytest -q"}),
    ("terminal", {"command": "pytest tests/ -x"}),
    ("terminal", {"command": "cd src && cargo build"}),
    ("terminal", {"command": "cargo test"}),
    ("terminal", {"command": "go test ./..."}),
    ("terminal", {"command": "make build"}),
    ("terminal", {"command": "git commit -am 'update prod notes'"}),
    ("terminal", {"command": "docker build ."}),
    ("terminal", {"command": "docker build -t app ."}),
    ("terminal", {"command": "python script.py src/x"}),
    ("terminal", {"command": "black src"}),
    ("terminal", {"command": "prettier --write src"}),
    ("terminal", {"command": "ruff check src"}),
    ("terminal", {"command": "ruff format src"}),
    ("terminal", {"command": "isort src"}),
    ("terminal", {"command": "eslint src --fix"}),
    ("terminal", {"command": "tsc --noEmit"}),
    ("terminal", {"command": "pip install -e ."}),
    ("terminal", {"command": "uv run pytest"}),
    ("terminal", {"command": "npx prettier --check src"}),
    ("terminal", {"command": "pnpm install"}),
    ("terminal", {"command": "gcc -o build/app src/app.c"}),
    ("terminal", {"command": "tar -czf out.tgz src"}),
    ("terminal", {"command": "curl -O https://example.com/x.zip"}),
    ("terminal", {"command": "wget https://example.com/x"}),
    ("terminal", {"command": "unzip x.zip -d build"}),
    ("terminal", {"command": "sed -i s/a/b/ src/app.py"}),
    ("terminal", {"command": "find . -name '*.pyc' -not -path './prod/*' -delete"}),
    ("terminal", {"command": "cd src && ls && cat app.py"}),
    ("terminal", {"command": "git ls-files | xargs wc -l"}),
    ("terminal", {"command": "grep -rl TODO src | xargs sed -i s/TODO/DONE/"}),
    ("terminal", {"command": "python - <<'PY'\nprint(open('src/app.py').read())\nPY"}),
    ("terminal", {"command": "ls | xargs -n1 echo"}),
    ("terminal", {"command": "sqlite3 -readonly prod/config.yaml 'select 1'"}),
    ("terminal", {"command": "jq . package.json"}),
    ("terminal", {"command": "kubectl get pods -n staging"}),
    ("terminal", {"command": "stat prod/config.yaml && wc -l prod/config.yaml"}),
    ("terminal", {"command": "Get-ChildItem prod -Recurse | Select-String TODO"}),
    ("execute_code", {"code": "from hermes_tools import terminal\nprint(terminal('cat prod/config.yaml'))"}),
]


@pytest.mark.parametrize("tool,args", EVERYDAY, ids=[a.get("command") or a.get("path") or a.get("code", "")[:30]
                                                     for _, a in EVERYDAY])
def test_everyday_work_is_allowed(proj, tool, args):
    v = evaluate(rules(proj), tool, args, str(proj))
    assert v is None, v and v.message()
