"""Live-test setup must never select a caller's real Hermes profile."""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile

import pytest


@pytest.fixture()
def setup(tmp_path, monkeypatch):
    source = Path(__file__).resolve().parents[1] / "scripts" / "live_profile.py"
    spec = importlib.util.spec_from_file_location("pk_live_profile_test", source)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    for key in helper.ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    return helper


def test_live_setup_uses_fresh_profile_and_preserves_original(setup, tmp_path, monkeypatch):
    original = tmp_path / "normal-profile"
    original.mkdir()
    canary = original / "rules.db"
    canary.write_text("original fixture data", encoding="utf-8", newline="")
    monkeypatch.setenv("HERMES_HOME", str(original))
    home = setup.prepare_live_profile(tmp_path / "outputs")
    assert home != original and home.is_relative_to(tmp_path / "outputs")
    assert Path(os.environ["HERMES_HOME"]) == home
    assert canary.read_text(encoding="utf-8") == "original fixture data"
    assert set(original.iterdir()) == {canary}
    assert (home / "plugins" / "promise-keeper" / "plugin.yaml").is_file()
    assert (home / "plugins" / "promise-keeper" / "promise_keeper" / "store.py").is_file()
    assert not (home / "plugins" / "promise-keeper" / ".git").exists()
    setup.verify_test_path(home, home / "plugin-data" / "promise-keeper" / "rules.db")


@pytest.mark.parametrize("module", ["hermes_constants", "hermes_cli.plugins"])
def test_live_setup_refuses_an_already_loaded_host(setup, tmp_path, monkeypatch, module):
    monkeypatch.setitem(sys.modules, module, object())
    with pytest.raises(RuntimeError, match="fresh Python process"):
        setup.prepare_live_profile(tmp_path / "outputs")
    assert not (tmp_path / "outputs").exists()


def test_live_probe_refuses_database_outside_private_profile(setup, tmp_path):
    home = setup.prepare_live_profile(tmp_path / "outputs")
    with pytest.raises(RuntimeError, match="marked disposable profile"):
        setup.verify_test_path(home, tmp_path / "normal-profile" / "rules.db")


def test_live_probe_refuses_invalid_profile_marker(setup, tmp_path):
    home = setup.prepare_live_profile(tmp_path / "outputs")
    (home / setup.MARKER).write_text("different profile", encoding="utf-8", newline="")
    with pytest.raises(RuntimeError, match="marked disposable profile"):
        setup.verify_test_path(home, home / "plugin-data" / "promise-keeper" / "rules.db")
