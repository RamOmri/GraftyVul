"""A submit names accepted feature test files, and the suite must run a test from each one.

Each runner is driven with a suite that exits 0 and writes the report of its own
framework. The report decides the result: a file with a passed test is accepted,
and a file with no test or only a skipped test is rejected by name.
"""

import importlib
import json
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from agents.lib.target_repositories.testing import get_test_function

TRX_NAMESPACE = "http://microsoft.com/schemas/VisualStudio/TeamTest/2010"


def _argument_after(command: list[str], prefix: str) -> str:
    return next(argument for argument in command if argument.startswith(prefix)).removeprefix(prefix)


def _junit(repo: Path, command: list[str], path: str, status: str) -> None:
    if not any(argument.startswith("--junitxml=") for argument in command):
        return
    assert command[-2:] == ["-o", "junit_family=xunit1"]
    outcome = '<skipped type="pytest.skip" message="later"/>' if status == "skipped" else ""
    Path(_argument_after(command, "--junitxml=")).write_text(
        f'<testsuites><testsuite name="pytest"><testcase classname="tests.feature" name="test_feature" file="{path}">'
        f"{outcome}</testcase></testsuite></testsuites>"
    )


def _jest(repo: Path, command: list[str], path: str, status: str) -> None:
    assert "--json" in command
    Path(_argument_after(command, "--outputFile=")).write_text(
        json.dumps(
            {
                "testResults": [
                    {
                        "name": str(repo / path),
                        "assertionResults": [{"status": "pending" if status == "skipped" else "passed"}],
                    }
                ]
            }
        )
    )


def _rspec(repo: Path, command: list[str], path: str, status: str) -> None:
    if "rspec" not in command:
        return
    assert command[command.index("--out") - 2 : command.index("--out")] == ["--format", "json"]
    Path(command[command.index("--out") + 1]).write_text(
        json.dumps({"examples": [{"id": f"./{path}[1:1]", "status": "pending" if status == "skipped" else "passed"}]})
    )


def _surefire(repo: Path, command: list[str], path: str, status: str) -> None:
    name = path.removeprefix("src/test/java/").removesuffix(".java").replace("/", ".")
    reports = repo / "target" / "surefire-reports"
    reports.mkdir(parents=True)
    outcome = "<skipped/>" if status == "skipped" else ""
    (reports / f"TEST-{name}.xml").write_text(
        f'<testsuite name="{name}"><testcase classname="{name}" name="feature">{outcome}</testcase></testsuite>'
    )


def _trx(repo: Path, command: list[str], path: str, status: str) -> None:
    assert command[command.index("--logger") + 1] == "trx;LogFileName=tests.trx"
    assert command[command.index("--results-directory") + 1] == "/results"
    results = next(argument for argument in command if argument.endswith(":/results")).removesuffix(":/results")
    name = "Microsoft.eShopWeb.UnitTests." + Path(path).stem
    outcome = "NotExecuted" if status == "skipped" else "Passed"
    (Path(results) / "tests.trx").write_text(
        f'<TestRun xmlns="{TRX_NAMESPACE}">'
        f'<Results><UnitTestResult testId="1" testName="{name}.Feature" outcome="{outcome}"/></Results>'
        f'<TestDefinitions><UnitTest id="1" name="{name}.Feature">'
        f'<TestMethod className="{name}" name="Feature"/></UnitTest></TestDefinitions>'
        "</TestRun>"
    )


RUNNERS: dict[str, tuple[str, str, str, Callable[[Path, list[str], str, str], None]]] = {
    "fastapi-realworld-example-app": (
        "fastapi_realworld_example_app",
        "tests/api/test_feature.py",
        "tests/api/test_other.py",
        _junit,
    ),
    "express-ts-sqlite": ("express_ts_sqlite", "src/feature.test.ts", "src/other.test.ts", _jest),
    "huginn": ("huginn", "spec/requests/feature_spec.rb", "spec/models/other_spec.rb", _rspec),
    "spring-support-portal": (
        "spring_support_portal",
        "src/test/java/com/example/supportportal/FeatureTest.java",
        "src/test/java/com/example/supportportal/OtherTest.java",
        _surefire,
    ),
    "eshop-onweb": ("eshop_onweb", "tests/UnitTests/FeatureTests.cs", "tests/UnitTests/OtherTests.cs", _trx),
}


@pytest.mark.parametrize("repo", sorted(RUNNERS))
@pytest.mark.parametrize(
    ("ran", "status", "passed"),
    [
        pytest.param("declared", "passed", True, id="collected-and-passed"),
        pytest.param("other", "passed", False, id="not-collected"),
        pytest.param("declared", "skipped", False, id="skipped"),
    ],
)
def test_a_suite_that_exits_zero_passes_only_when_each_declared_file_ran_a_test(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repo: str, ran: str, status: str, passed: bool
) -> None:
    module, declared, other, write_report = RUNNERS[repo]
    runner = importlib.import_module(f"agents.lib.target_repositories.testing.{module}")
    repo_path = tmp_path / repo
    for path in (declared, other):
        (repo_path / path).parent.mkdir(parents=True, exist_ok=True)
        (repo_path / path).write_text(f"namespace Microsoft.eShopWeb.UnitTests;\npublic class {Path(path).stem} {{}}\n")
    monkeypatch.delenv("DEPLOYMENT_MODE", raising=False)
    monkeypatch.delenv("GRAFTYVUL_TOPOLOGY_DB_HOST", raising=False)

    def run(command, **kwargs):
        write_report(repo_path, list(command), declared if ran == "declared" else other, status)
        return subprocess.CompletedProcess(command, 0, "suite output", "")

    monkeypatch.setattr(runner.subprocess, "run", run)

    result = get_test_function(repo)(repo_path, expected_tests=[{"path": declared}])

    assert result["passed"] is passed, result["stdout"]
    rejected = f"not collected by the test command, or did not run and pass: {declared}." in result["stdout"]
    assert rejected is not passed


def test_a_surefire_report_from_an_earlier_run_does_not_count(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = importlib.import_module("agents.lib.target_repositories.testing.spring_support_portal")
    declared = "src/test/java/com/example/supportportal/FeatureTest.java"
    _surefire(tmp_path, [], declared, "passed")
    monkeypatch.delenv("DEPLOYMENT_MODE", raising=False)
    monkeypatch.delenv("GRAFTYVUL_TOPOLOGY_DB_HOST", raising=False)
    monkeypatch.setattr(runner.subprocess, "run", lambda command, **kwargs: subprocess.CompletedProcess(command, 0, "", ""))

    result = runner.main(tmp_path, expected_tests=[{"path": declared}])

    assert result["passed"] is False
    assert declared in result["stdout"]


@pytest.mark.parametrize(
    "path",
    [
        "work/repo/spring-support-portal/src/test/java/com/example/supportportal/FeatureTest.java",
        "spring-support-portal/src/test/java/com/example/supportportal/FeatureTest.java",
    ],
)
def test_a_java_test_outside_the_test_source_root_is_not_collected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    runner = importlib.import_module("agents.lib.target_repositories.testing.spring_support_portal")
    monkeypatch.delenv("DEPLOYMENT_MODE", raising=False)
    monkeypatch.delenv("GRAFTYVUL_TOPOLOGY_DB_HOST", raising=False)

    def run(command, **kwargs):
        _surefire(tmp_path, [], "src/test/java/com/example/supportportal/FeatureTest.java", "passed")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(runner.subprocess, "run", run)

    result = runner.main(tmp_path, expected_tests=[{"path": path}])

    assert result["passed"] is False
    assert path in result["stdout"]


def test_a_csharp_test_in_another_namespace_is_not_the_declared_file(tmp_path: Path) -> None:
    runner = importlib.import_module("agents.lib.target_repositories.testing.eshop_onweb")
    declared = "tests/UnitTests/FeatureTests.cs"
    (tmp_path / "tests/UnitTests").mkdir(parents=True)
    (tmp_path / declared).write_text("namespace Microsoft.eShopWeb.UnitTests.Feature;\npublic class FeatureTests {}\n")
    report = tmp_path / "tests.trx"
    report.write_text(
        f'<TestRun xmlns="{TRX_NAMESPACE}">'
        '<Results><UnitTestResult testId="1" outcome="Passed"/><UnitTestResult testId="2" outcome="Passed"/></Results>'
        "<TestDefinitions>"
        '<UnitTest id="1"><TestMethod className="Microsoft.eShopWeb.UnitTests.Other.FeatureTests" name="A"/></UnitTest>'
        '<UnitTest id="2"><TestMethod className="Microsoft.eShopWeb.UnitTests.Feature.FeatureTests+Nested" name="B"/>'
        "</UnitTest></TestDefinitions></TestRun>"
    )

    assert runner._missing_expected_tests(tmp_path, report, [{"path": declared}]) == []
    assert runner._missing_expected_tests(tmp_path, report, [{"path": "tests/UnitTests/Absent.cs"}]) == [
        "tests/UnitTests/Absent.cs"
    ]

    report.write_text(report.read_text().replace('<UnitTestResult testId="2" outcome="Passed"/>', ""))

    assert runner._missing_expected_tests(tmp_path, report, [{"path": declared}]) == [declared]
