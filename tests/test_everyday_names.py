"""'prod' as an environment or test-filter name is not the prod folder."""
import pytest

from promise_keeper.rules import Rule, evaluate

NAMES = [
    "kubectl get pods -n prod",
    "kubectl logs deploy/api -n prod --tail 50",
    "pytest -k prod",
    "python src/app.py --env prod",
    "terraform plan -var env=prod",
    "helm status api -n prod",
]
PATHS = [
    "prettier --write prod",
    "black prod",
    "rsync -a build/ prod/",
]


def _rule(root):
    return Rule(id="R1", kind="protect_path", path="prod", quote="never touch prod", root=str(root),
                scope="project", status="active")


@pytest.mark.parametrize("cmd", NAMES)
def test_names_are_not_folders(tmp_path, cmd):
    (tmp_path / "prod").mkdir()
    (tmp_path / "src").mkdir()
    assert evaluate([_rule(tmp_path)], "terminal", {"command": cmd}, str(tmp_path)) is None


@pytest.mark.parametrize("cmd", PATHS)
def test_folder_targets_still_block(tmp_path, cmd):
    (tmp_path / "prod").mkdir()
    (tmp_path / "build").mkdir()
    assert evaluate([_rule(tmp_path)], "terminal", {"command": cmd}, str(tmp_path)) is not None
