import importlib
import json
import subprocess
from pathlib import Path

import pytest

from agents.lib.target_repositories.testing import get_test_function

runner = importlib.import_module("agents.lib.target_repositories.testing.microservices_go")


def test_expected_go_tests_require_each_function_to_run_and_pass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    (tmp_path / "go.mod").write_text("module example.com/app\n")
    expected = [{"path": "feature/feature_test.go", "tests": ["TestFeature"]}]
    for actions, passed in [([], False), (["pass"], False), (["run", "skip"], False), (["run", "pass", "fail"], False), (["run", "pass", "skip"], False), (["run", "pass"], True)]:
        output = "\n".join(json.dumps({"Action": action, "Package": "example.com/app/feature", "Test": "TestFeature"}) for action in actions)
        def run(command, *, _output=output, **kwargs):
            assert command[-2:] == ["-json", "-count=1"]
            return subprocess.CompletedProcess(command, 0, _output, "")
        monkeypatch.setattr(runner.subprocess, "run", run)
        result = get_test_function("microservices-go")(tmp_path, expected_tests=expected)
        assert result["passed"] is passed


def test_expected_go_tests_do_not_accept_another_package_or_a_subtest(tmp_path: Path):
    (tmp_path / "go.mod").write_text("module example.com/app\n")
    expected = [{"path": "feature/feature_test.go", "tests": ["TestFeature"]}]
    for package, test in [("example.com/app/other", "TestFeature"), ("example.com/app/feature", "TestFeature/child")]:
        output = "\n".join(json.dumps({"Action": action, "Package": package, "Test": test}) for action in ["run", "pass"])
        assert runner._missing_expected_tests(tmp_path, output, expected) == ["feature/feature_test.go:TestFeature"]


@pytest.mark.parametrize("action,missing", [("fail", ["feature/feature_test.go:TestFeature"]), ("skip", [])])
def test_expected_go_test_parent_result_accounts_for_child_failure(tmp_path: Path, action: str, missing: list[str]):
    (tmp_path / "go.mod").write_text("module example.com/app\n")
    expected = [{"path": "feature/feature_test.go", "tests": ["TestFeature"]}]
    events = [
        {"Action": "run", "Package": "example.com/app/feature", "Test": "TestFeature"},
        {"Action": action, "Package": "example.com/app/feature", "Test": "TestFeature/optional"},
        {"Action": "pass", "Package": "example.com/app/feature", "Test": "TestFeature"},
    ]
    assert runner._missing_expected_tests(tmp_path, "\n".join(map(json.dumps, events)), expected) == missing
