"""Release verification must reject missing analyses and unsafe fixture targets."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("sarif_gate", ROOT / "scripts" / "check_sarif.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def test_security_gate_requires_an_actual_report(tmp_path):
    with pytest.raises(ValueError, match="No SARIF"):
        gate.check(tmp_path)


@pytest.mark.parametrize("run,passed", [
    ({}, False),
    ({"tool": {"driver": {"name": "Other"}}, "results": [],
      "invocations": [{"executionSuccessful": True}]}, False),
    ({"results": [], "invocations": [{"executionSuccessful": True}]}, True),
    ({"results": [{"ruleId": "injected-real-finding"}],
      "invocations": [{"executionSuccessful": True}]}, False),
    ({"results": [], "invocations": []}, False),
    ({"results": [], "invocations": [{"executionSuccessful": False}]}, False),
    ({"invocations": [{"executionSuccessful": True}]}, False),
    ({"results": [], "invocations": [{"executionSuccessful": True,
      "toolExecutionNotifications": [{"level": "error"}]}]}, False),
    ({"results": [], "invocations": [{"executionSuccessful": True,
      "toolConfigurationNotifications": [{"level": "error"}]}]}, False),
])
def test_security_gate_rejects_findings_and_failed_analysis(tmp_path, run, passed):
    run.setdefault("tool", {"driver": {"name": "CodeQL"}})
    (tmp_path / "python.sarif").write_text(json.dumps({"version": "2.1.0", "runs": [run]}), encoding="utf-8")
    if passed:
        gate.check(tmp_path)
    else:
        with pytest.raises(ValueError):
            gate.check(tmp_path)


def test_electron_seed_refuses_unmarked_and_existing_profiles(tmp_path):
    home = tmp_path / "profile"
    home.mkdir()
    script = ROOT / "scripts" / "desktop-check" / "seed_profile.py"
    def run(*args):
        return subprocess.run([sys.executable, str(script), str(home), *args], capture_output=True, text=True)
    assert run().returncode != 0
    assert not (home / "plugin-data").exists()
    (home / ".promise-keeper-test-profile").write_text(str(home), encoding="utf-8", newline="")
    seeded = run("--strict")
    assert seeded.returncode == 0, seeded.stderr
    snapshot = json.loads(run("--show").stdout)
    assert snapshot["mode"] == "strict" and len(snapshot["rules"]) == 3
    assert run().returncode != 0
    assert json.loads(run("--show").stdout) == snapshot
