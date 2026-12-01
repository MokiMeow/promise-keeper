"""Run regressions without reading a developer's personal Git or Hermes state."""
from pathlib import Path
import argparse
import os
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path,
                        help="new disposable directory for test homes and reports")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    output = args.output.resolve()
    # Refuse reuse: pytest is allowed to remove its basetemp directory.
    output.mkdir(parents=True, exist_ok=False)
    home, temporary = output / "home", output / "tmp"
    home.mkdir()
    temporary.mkdir()
    config = home / "empty-git-config"
    config.write_text("", encoding="utf-8", newline="")
    os.environ.update(
        HOME=str(home), USERPROFILE=str(home), HERMES_HOME=str(home / "hermes"),
        TMP=str(temporary), TEMP=str(temporary),
        GIT_CONFIG_GLOBAL=str(config), GIT_CONFIG_SYSTEM=str(config), GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_COUNT="0",
        PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
    )
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE",
                "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG_PARAMETERS"):
        os.environ.pop(key, None)

    def guard(event, values):
        if event != "open" or not isinstance(values[0], (str, bytes, os.PathLike)):
            return
        path = Path(os.fsdecode(values[0])).resolve()
        git_config = path.name.lower() == ".gitconfig" or (
            path.name.lower() == "config" and path.parent.name.lower() == ".git")
        if git_config and not path.is_relative_to(output):
            raise PermissionError("Personal Git configuration excluded from regression tests")

    sys.addaudithook(guard)
    sys.path.insert(0, str(root))
    os.chdir(root)
    import pytest
    return pytest.main(["-q", "-rsx", "--basetemp", str(temporary / "pytest"),
                        "--junitxml", str(output / "unit-results.xml")])


if __name__ == "__main__":
    raise SystemExit(main())
