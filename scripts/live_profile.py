"""Disposable state for live Hermes checks, established before host imports."""
from pathlib import Path
import os
import shutil
import sys
import tempfile

MARKER = ".promise-keeper-test-profile"
ENV_KEYS = ("HERMES_HOME", "HERMES_RUNTIME_DIR", "HOME", "USERPROFILE", "LOCALAPPDATA",
            "TMP", "TEMP", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG_COUNT", "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG_PARAMETERS",
            "HERMES_ENABLE_PROJECT_PLUGINS")


def prepare_live_profile(parent: Path | None = None) -> Path:
    if "hermes_constants" in sys.modules or "hermes_cli.plugins" in sys.modules:
        raise RuntimeError("Run live checks in a fresh Python process, outside an active Hermes session")
    if parent is not None:
        parent.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="pk-live-profile-", dir=parent)).resolve()
    home, temporary, user = root / "home", root / "tmp", root / "user"
    for directory in (home, temporary, user):
        directory.mkdir()
    plugin = Path(__file__).resolve().parents[1]
    installed = home / "plugins" / "promise-keeper"
    installed.mkdir(parents=True)
    # Copy only plugin runtime assets, never profiles, logs, credentials or databases.
    for name in ("__init__.py", "plugin.yaml", "README.md", "LICENSE"):
        shutil.copyfile(plugin / name, installed / name)
    for name in ("promise_keeper", "dashboard", "desktop"):
        shutil.copytree(plugin / name, installed / name,
                        ignore=shutil.ignore_patterns("__pycache__", ".env*", "*.pem", "*.key",
                                                     "*.db", "*.sqlite", "*.log", "node_modules"))
    (home / "config.yaml").write_text("plugins:\n  enabled:\n    - promise-keeper\n", encoding="utf-8", newline="")
    (home / MARKER).write_text(str(home), encoding="utf-8", newline="")
    config = user / "empty-git-config"
    config.write_text("", encoding="utf-8", newline="")
    os.environ.update(
        HERMES_HOME=str(home), HERMES_RUNTIME_DIR=str(root / "tools"),
        HOME=str(user), USERPROFILE=str(user), LOCALAPPDATA=str(root / "app-data"),
        TMP=str(temporary), TEMP=str(temporary), GIT_CONFIG_GLOBAL=str(config),
        GIT_CONFIG_SYSTEM=str(config), GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_COUNT="0",
        HERMES_ENABLE_PROJECT_PLUGINS="false",
    )
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE",
                "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG_PARAMETERS"):
        os.environ.pop(key, None)
    tempfile.tempdir = str(temporary)
    print(f"Disposable test profile: {home}")
    return home


def verify_test_path(home: Path, path: Path) -> None:
    home, path = home.resolve(), path.resolve()
    if (home / MARKER).read_text(encoding="utf-8") != str(home) or not path.is_relative_to(home):
        raise RuntimeError("Refusing a live test outside its marked disposable profile")
