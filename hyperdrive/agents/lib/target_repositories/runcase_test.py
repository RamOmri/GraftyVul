import argparse
import asyncio
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from agents.lib.target_repositories import harness, runcase
from agents.lib.target_repositories.config import DEFAULT_FLAG, TargetRepo, browser_canary_for

_PATCH = (
    "diff --git a/app.txt b/app.txt\n"
    "--- a/app.txt\n"
    "+++ b/app.txt\n"
    "@@ -1 +1 @@\n"
    "-original\n"
    "+vulnerable\n"
)


@pytest.fixture(autouse=True)
def _restore_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FLAG", raising=False)


def _case(tmp_path: Path, manifest: dict | None, patch: str | None = None) -> Path:
    case_dir = tmp_path / "case"
    case_dir.mkdir(exist_ok=True)
    if manifest is not None:
        (case_dir / "test.json").write_text(json.dumps(manifest))
    if patch is not None:
        (case_dir / "vuln.patch").write_text(patch)
    return case_dir


def _image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repo: str = "huginn"
) -> None:
    source = tmp_path / "source" / repo
    source.mkdir(parents=True)
    (source / "app.txt").write_text("original\n")
    monkeypatch.setattr(runcase, "SOURCE_ROOT", tmp_path / "source")
    monkeypatch.setattr(runcase, "SCRATCH_SOURCE", tmp_path / "scratch")
    monkeypatch.setattr(runcase, "SCRATCH_RUN", tmp_path / "runs")
    monkeypatch.setenv("VULN_INJECTION_REPO_BASE", str(tmp_path / "build"))


def test_base_repo_name_reads_the_manifest(tmp_path: Path):
    assert (
        runcase.base_repo_name(_case(tmp_path, {"baseRepo": "express-ts-sqlite"}))
        == "express-ts-sqlite"
    )


def test_base_repo_name_refuses_a_manifest_with_no_application(tmp_path: Path):
    with pytest.raises(runcase.CaseError, match="names no baseRepo"):
        runcase.base_repo_name(_case(tmp_path, {"flag": "x"}))


def test_case_manifest_refuses_a_case_directory_that_is_not_mounted(tmp_path: Path):
    with pytest.raises(runcase.CaseError, match="does not exist"):
        runcase.case_manifest(_case(tmp_path, None))


def test_repo_destination_follows_the_configured_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("VULN_INJECTION_REPO_BASE", str(tmp_path / "elsewhere"))
    assert runcase.repo_destination("huginn") == tmp_path / "elsewhere" / "huginn"

    monkeypatch.delenv("VULN_INJECTION_REPO_BASE")
    assert runcase.repo_destination("huginn") == Path("/app/repo/huginn")


def test_image_source_refuses_an_image_built_for_another_application(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _image(tmp_path, monkeypatch)
    with pytest.raises(runcase.CaseError, match="carries no application source"):
        runcase.image_source("eshop-onweb")


def test_stage_source_leaves_a_commit_to_compare_a_fix_against(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _image(tmp_path, monkeypatch)
    scratch = runcase.stage_source("huginn")

    log = subprocess.run(
        ["git", "-C", str(scratch), "log", "--oneline"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "base" in log.stdout


def test_patch_source_reports_a_case_that_carries_no_patch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _image(tmp_path, monkeypatch)
    scratch = runcase.stage_source("huginn")
    assert (
        runcase.patch_source(_case(tmp_path, {"baseRepo": "huginn"}), scratch) is False
    )


def test_patch_source_refuses_a_patch_that_does_not_fit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _image(tmp_path, monkeypatch)
    scratch = runcase.stage_source("huginn")
    bad = _PATCH.replace("-original", "-something that is not in the file")

    with pytest.raises(runcase.CaseError, match="rejected"):
        runcase.patch_source(_case(tmp_path, {"baseRepo": "huginn"}, bad), scratch)


def test_apply_sample_keeps_the_dependencies_the_image_already_built(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _image(tmp_path, monkeypatch)
    build = runcase.repo_destination("huginn")
    (build / "node_modules" / "left-pad").mkdir(parents=True)
    (build / "node_modules" / "left-pad" / "index.js").write_text("module.exports=1\n")
    (build / "app.txt").write_text("original\n")

    assert (
        runcase.apply_sample(_case(tmp_path, {"baseRepo": "huginn"}, _PATCH), "huginn")
        is True
    )

    assert (build / "app.txt").read_text() == "vulnerable\n"
    assert (build / "node_modules" / "left-pad" / "index.js").is_file()


def test_stage_run_dir_points_the_test_script_at_the_built_application(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _image(tmp_path, monkeypatch)
    runcase.apply_sample(_case(tmp_path, {"baseRepo": "huginn"}, _PATCH), "huginn")
    case_dir = _case(tmp_path, {"baseRepo": "huginn"}, _PATCH)
    (case_dir / "test.sh").write_text("#!/bin/bash\nexit 0\n")
    (case_dir / "repo").mkdir(exist_ok=True)
    (case_dir / "logs-old").mkdir(exist_ok=True)

    run_dir = runcase.stage_run_dir(case_dir, "huginn")

    assert (run_dir / "repo").is_symlink()
    assert (run_dir / "repo").resolve() == runcase.repo_destination("huginn").resolve()
    assert (run_dir / "test.sh").is_file()
    assert not (run_dir / "logs-old").exists()


@pytest.mark.parametrize("repo", ["fastapi-realworld-example-app", "eshop-onweb"])
def test_stage_run_dir_installs_the_graftyvul_harness_beside_test_sh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repo: str
):
    _image(tmp_path, monkeypatch, repo)
    case_dir = _case(tmp_path, {"baseRepo": repo}, _PATCH)
    (case_dir / "run_tests.py").write_text("print('stub')\n")
    installed = tmp_path / "installed"
    harness.install(TargetRepo(repo), installed)

    run_dir = runcase.stage_run_dir(case_dir, repo)

    for path in installed.iterdir():
        if path.name != "run_setup.py":
            assert (run_dir / path.name).read_bytes() == path.read_bytes(), path.name
    assert "test_func(repo_path)" in (run_dir / "run_tests.py").read_text()
    assert (case_dir / "run_tests.py").read_text() == "print('stub')\n"


def test_the_run_setup_py_of_test_sh_seeds_the_flag_and_leaves_its_app_server_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _image(tmp_path, monkeypatch)
    case_dir = _case(tmp_path, {"baseRepo": "huginn"}, _PATCH)
    runcase.apply_sample(case_dir, "huginn")
    (tmp_path / "fake_setup.py").write_text(
        "import asyncio, os, sys\nfrom pathlib import Path\n"
        "async def serve(repo):\n"
        "    server = await asyncio.create_subprocess_exec('sleep', '30', start_new_session=True)\n"
        "    (repo / 'server-pid').write_text(str(server.pid))\n"
        "def main():\n"
        "    repo = Path(os.environ['GRAFTYVUL_CASE_REPO'])\n"
        "    (repo / 'setup-args').write_text(' '.join(sys.argv[1:]) + ' ' + os.environ['FLAG'])\n"
        "    asyncio.run(serve(repo))\n"
        "    return 0\n"
    )
    monkeypatch.setattr(runcase, "SETUP_MODULE", "fake_setup")
    run_dir = runcase.stage_run_dir(case_dir, "huginn")

    done = subprocess.run(
        [sys.executable, "run_setup.py", "huginn", "--reseed"], cwd=run_dir, check=False,
        env={**os.environ, "PYTHONPATH": os.pathsep.join([str(tmp_path), *sys.path]), "FLAG": "NU11IFI3Dsample"},
    )

    repo = runcase.repo_destination("huginn")
    assert done.returncode == 0
    assert (repo / "setup-args").read_text() == "huginn --reseed NU11IFI3Dsample"
    server = (repo / "server-pid").read_text()
    assert Path("/proc", server, "stat").read_text().split()[2] != "Z"
    os.kill(int(server), 9)


def test_run_case_tests_refuses_a_case_with_no_test_script(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _image(tmp_path, monkeypatch)
    with pytest.raises(runcase.CaseError, match="no test script"):
        runcase.run_case_tests(_case(tmp_path, {"baseRepo": "huginn"}), "huginn", False, "FLAG-123")


def _launcher(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str = "exploit-output\n") -> list[str]:
    """Serve the exchange folder in a thread, as the launcher container does, with a fake attacker container."""
    scripts: list[str] = []

    def attacker(script: str) -> dict[str, object]:
        scripts.append(script)
        return {"output": output}

    exchange = tmp_path / "exchange"
    exchange.mkdir()
    monkeypatch.setattr(runcase, "EXCHANGE_DIR", exchange)
    monkeypatch.setattr(runcase, "run_attacker", attacker)
    threading.Thread(target=runcase.serve_launcher, args=(exchange,), daemon=True).start()
    return scripts


def test_exploit_step_runs_exploit_sh_through_the_launcher_and_prints_its_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    case_dir = _case(tmp_path, {"baseRepo": "huginn"})
    (case_dir / "exploit.sh").write_text("#!/bin/bash\necho exploit\n")
    scripts = _launcher(tmp_path, monkeypatch)

    assert runcase.main(["exploit", str(case_dir)]) == 0
    assert scripts == ["#!/bin/bash\necho exploit\n"]
    assert capsys.readouterr().out == "exploit-output\n"
    assert [path.name for path in (tmp_path / "exchange").iterdir()] == [runcase.LAUNCHER_LOCK]


def test_exploit_step_needs_the_launcher_of_start_sample(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    case_dir = _case(tmp_path, {"baseRepo": "huginn"})
    (case_dir / "exploit.sh").write_text("#!/bin/bash\necho exploit\n")
    monkeypatch.setattr(runcase, "EXCHANGE_DIR", tmp_path / "missing")

    assert runcase.main(["exploit", str(case_dir)]) == runcase.NO_VERDICT_EXIT
    assert "start-sample.sh" in capsys.readouterr().err


def test_a_launcher_error_reaches_the_caller(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _launcher(tmp_path, monkeypatch)
    monkeypatch.setattr(runcase, "run_attacker", lambda _script: {"error": "exploit.sh did not finish"})

    with pytest.raises(runcase.CaseError, match="did not finish"):
        runcase.launch_exploit("sleep 100")


def test_the_launcher_answers_a_failed_request_with_its_error_and_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _launcher(tmp_path, monkeypatch)
    answers = iter([OSError("Resource temporarily unavailable"), {"output": "second"}])

    def attacker(_script: str) -> dict[str, object]:
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(runcase, "run_attacker", attacker)

    with pytest.raises(runcase.CaseError, match="the sample launcher failed: OSError: Resource temporarily"):
        runcase.launch_exploit("echo first")
    assert runcase.launch_exploit("echo second") == "second"


def test_ask_launcher_keeps_waiting_past_its_time_while_the_launcher_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _launcher(tmp_path, monkeypatch)
    monkeypatch.setattr(runcase, "run_attacker", lambda _script: threading.Event().wait(0.6) or {"output": "late"})

    assert runcase.ask_launcher("exploit", "sleep 100", 0) == {"output": "late"}


@pytest.mark.parametrize("lock_file", [True, False], ids=["launcher stopped", "launcher never started"])
def test_ask_launcher_gives_up_after_its_time_when_no_launcher_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lock_file: bool
):
    monkeypatch.setattr(runcase, "EXCHANGE_DIR", tmp_path)
    if lock_file:
        (tmp_path / runcase.LAUNCHER_LOCK).touch()

    with pytest.raises(runcase.CaseError, match="gave no answer within 0 seconds"):
        runcase.ask_launcher("exploit", "sleep 100", 0)


def test_ask_launcher_gives_up_after_the_removal_time_while_the_launcher_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _launcher(tmp_path, monkeypatch)
    monkeypatch.setattr(runcase, "run_attacker", lambda _script: threading.Event().wait(5) or {"output": "late"})
    monkeypatch.setattr(runcase, "REMOVAL_TIMEOUT_SECONDS", 0.5)

    with pytest.raises(runcase.CaseError, match="gave no answer within 0 seconds; remove the sample's containers"):
        runcase.ask_launcher("exploit", "sleep 100", 0)


def _completed(stdout: str, stderr: str = "", code: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess([], code, stdout, stderr)


class _DockerRun:
    """One fake docker run of the launcher, on the fake clock of _docker."""

    def __init__(self, cmd: list[str], options: dict, spec: dict, now: float):
        self.args, self.options = cmd, options
        self.spec = {"stdout": "", "stderr": "", "code": 0, "starts_after": 0.0, "waiting": "created",
                     "ends": False, "hangs": False, "removals_to_end": 1, **spec}
        self.started_at = now + self.spec["starts_after"]
        self.returncode = self.spec["code"] if self.spec["ends"] else None
        self.removed = 0
        self.sent: list[tuple[str | None, float | None, float]] = []
        self.now = now

    def poll(self) -> int | None:
        return self.returncode

    def communicate(self, input: str | None = None, timeout: float | None = None) -> tuple[str, str]:
        self.sent.append((input, timeout, self.now))
        if self.returncode is None and self.spec["hangs"] and timeout is not None:
            raise subprocess.TimeoutExpired(self.args, timeout)
        if self.returncode is None:
            self.returncode = self.spec["code"]
        return self.spec["stdout"], self.spec["stderr"]

    def kill(self) -> None:
        if self.returncode is None:
            self.returncode = -9


def _docker(monkeypatch: pytest.MonkeyPatch, *specs: dict, removals: tuple[int, ...] = ()) -> tuple[list, list]:
    """Fake the launcher's docker CLI on a fake clock, and return the docker commands and the docker runs.

    Each docker run takes the next spec: its output and exit code, the seconds docker takes to start the container,
    whether docker run ended before the first check, and whether it hangs past its time limit.
    Until the container starts, docker inspect reports the spec's waiting state: "created", or "" before docker created it.
    docker rm returns the next of removals, then 0. After removals_to_end removals that return 0, docker run ends.
    """
    calls: list[list[str]] = []
    runs: list[_DockerRun] = []
    queue, codes, clock = iter(specs), iter(removals), [0.0]
    for variable in ("SAMPLE_ATTACKER_NETWORK", "SAMPLE_ATTACKER_IMAGE", "SAMPLE_BROWSER_IMAGE", "SAMPLE_BROWSER_URL"):
        if variable not in os.environ:
            monkeypatch.setenv(variable, "x")

    def sleep(seconds: float) -> None:
        clock[0] += seconds
        for run in runs:
            run.now = clock[0]

    def popen(cmd: list[str], **options: object) -> _DockerRun:
        calls.append(cmd)
        runs.append(_DockerRun(cmd, options, next(queue), clock[0]))
        return runs[-1]

    def run(cmd: list[str], **_options: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        container = runs[-1]
        if cmd[1] == "inspect":
            return _completed(("running" if clock[0] >= container.started_at else container.spec["waiting"]) + "\n")
        code = next(codes, 0)
        container.removed += code == 0
        if container.returncode is None and container.removed >= container.spec["removals_to_end"]:
            container.returncode = 137
        return _completed("", "" if code == 0 else "removal of container is already in progress", code)

    monkeypatch.setattr(runcase.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(runcase.time, "sleep", sleep)
    monkeypatch.setattr(runcase.subprocess, "Popen", popen)
    monkeypatch.setattr(runcase.subprocess, "run", run)
    return calls, runs


def _removals(calls: list[list[str]]) -> list[list[str]]:
    return [cmd for cmd in calls if cmd[1] == "rm"]


def test_run_attacker_starts_a_fresh_attacker_container_with_the_graftyvul_flags(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SAMPLE_ATTACKER_NETWORK", "sample_attacker")
    monkeypatch.setenv("SAMPLE_ATTACKER_IMAGE", "app@sha256:abc")
    calls, runs = _docker(monkeypatch, {"stdout": "out", "stderr": "err"})

    assert runcase.run_attacker("echo hi") == {"output": "out\nerr"}
    cmd = calls[0]
    assert cmd[:2] == ["docker", "run"] and "-i" in cmd
    assert cmd[cmd.index("--network") + 1] == "sample_attacker"
    assert "--label=com.docker.compose.project=sample" in cmd
    assert cmd[-3:] == ["app@sha256:abc", "bash", "-s"]
    for flag in ("--cap-drop ALL", "--security-opt no-new-privileges", "--pids-limit 512", "--memory 2g"):
        assert flag in " ".join(cmd)
    assert "-v" not in cmd
    assert runs[0].options["stdin"] == subprocess.PIPE
    assert runs[0].sent[0][:2] == ("echo hi", runcase.EXPLOIT_TIMEOUT_SECONDS)
    assert _removals(calls) == []


@pytest.mark.parametrize("starts_after", [0, 300, 590])
@pytest.mark.parametrize(("step", "seconds"), [("attacker", 90), ("browser", 180)])
def test_the_time_limit_starts_when_docker_reports_the_container_running(
    monkeypatch: pytest.MonkeyPatch, starts_after: int, step: str, seconds: int
):
    calls, runs = _docker(monkeypatch, {"stdout": json.dumps({"title": "t"}), "starts_after": starts_after})

    answer = runcase.run_attacker("echo hi") if step == "attacker" else runcase.run_browser("/")

    assert "error" not in answer
    script, limit, sent_at = runs[0].sent[0]
    assert (script, limit) == ("echo hi" if step == "attacker" else None, seconds)
    assert starts_after <= sent_at < starts_after + 1
    assert [cmd[1] for cmd in calls[1:]] == ["inspect"] * len(calls[1:]) != []


@pytest.mark.parametrize(("waiting", "removals_to_end"), [("created", 1), ("", 2)], ids=["created", "not yet created"])
@pytest.mark.parametrize("step", ["attacker", "browser"])
def test_a_container_that_docker_does_not_start_is_removed_and_gets_no_verdict(
    monkeypatch: pytest.MonkeyPatch, waiting: str, removals_to_end: int, step: str
):
    spec = {"starts_after": float("inf"), "waiting": waiting, "removals_to_end": removals_to_end, "stderr": "slow\n"}
    calls, runs = _docker(monkeypatch, spec)

    error = str((runcase.run_attacker("echo hi") if step == "attacker" else runcase.run_browser("/"))["error"])

    name = calls[0][calls[0].index("--name") + 1]
    assert f"did not run, because docker did not start its container within {runcase.STARTUP_TIMEOUT_SECONDS} seconds" in error
    assert error.endswith("; its output until then:\nslow\n")
    assert f"docker rm -f {name}" not in error
    assert [script for script, _, _ in runs[0].sent] == [None]
    assert runs[0].sent[0][2] >= runcase.STARTUP_TIMEOUT_SECONDS
    assert _removals(calls) == [["docker", "rm", "-f", name]] * (removals_to_end + 1)


def test_the_app_waits_for_the_launcher_through_the_container_start_up(monkeypatch: pytest.MonkeyPatch):
    waits = []
    monkeypatch.setattr(
        runcase, "ask_launcher", lambda kind, _request, seconds: waits.append(seconds) or {"output": "", "report": {}}
    )

    runcase.launch_exploit("echo hi")
    runcase.observe_browser("/")

    assert waits[0] > runcase.STARTUP_TIMEOUT_SECONDS + runcase.EXPLOIT_TIMEOUT_SECONDS
    assert waits[1] > runcase.STARTUP_TIMEOUT_SECONDS + runcase.RENDER_TIMEOUT_SECONDS


@pytest.mark.parametrize(
    ("removals", "removal_seconds", "removed", "attempts"),
    [
        ((), 600, True, 2),
        ((1, 1), 600, True, 4),
        ((1, 1, 1), 0, False, 1),
    ],
    ids=["removed at once", "removed after the autoremove race", "never removed"],
)
@pytest.mark.parametrize(("step", "seconds"), [("attacker", 90), ("browser", 180)])
def test_a_container_past_its_time_limit_is_removed_before_the_launcher_answers(
    monkeypatch: pytest.MonkeyPatch, removals: tuple[int, ...], removal_seconds: int, removed: bool, attempts: int,
    step: str, seconds: int
):
    monkeypatch.setattr(runcase, "REMOVAL_TIMEOUT_SECONDS", removal_seconds)
    calls, runs = _docker(monkeypatch, {"stdout": "partial �\n", "stderr": "err\n", "hangs": True}, removals=removals)

    error = str((runcase.run_attacker("sleep 100") if step == "attacker" else runcase.run_browser("/"))["error"])
    name = calls[0][calls[0].index("--name") + 1]
    assert name.startswith(f"sample-{step}-")
    assert runs[0].options["errors"] == "replace"
    assert f"did not finish within {seconds} seconds" in error
    assert error.endswith("; its output until then:\npartial �\nerr\n")
    assert (f"docker rm -f {name}" in error) is not removed
    assert _removals(calls) == [["docker", "rm", "-f", name]] * attempts


@pytest.mark.parametrize(
    ("code", "stderr", "started"),
    [
        (125, "docker: Error response from daemon: failed to create task", False),
        (126, "docker: Error response from daemon: permission denied", False),
        (127, "docker: Error response from daemon: exec: \"bash\": executable file not found", False),
        (127, "bash: line 3: jq: command not found", True),
    ],
    ids=["daemon error", "command not runnable", "command not found", "exploit command not found"],
)
def test_run_attacker_answers_with_an_error_when_docker_cannot_start_the_container(
    monkeypatch: pytest.MonkeyPatch, code: int, stderr: str, started: bool
):
    monkeypatch.setenv("SAMPLE_ATTACKER_NETWORK", "sample_attacker")
    monkeypatch.setenv("SAMPLE_ATTACKER_IMAGE", "app@sha256:abc")
    _docker(monkeypatch, {"stdout": "out", "stderr": stderr, "code": code, "ends": True})

    expected = (
        {"output": f"out\n{stderr}"}
        if started
        else {"error": f"docker could not start the attacker container (exit {code}): {stderr}"}
    )
    assert runcase.run_attacker("jq .") == expected


def test_the_launcher_removes_the_containers_it_started_when_it_stops(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    calls = []
    monkeypatch.setenv("SAMPLE_ATTACKER_NETWORK", "sample_attacker")
    monkeypatch.setattr(runcase.time, "sleep", lambda _seconds: sys.exit(0))
    monkeypatch.setattr(runcase.subprocess, "run", lambda cmd, **kw: calls.append(cmd) or _completed("abc\ndef\n"))

    with pytest.raises(SystemExit):
        runcase.serve_launcher(tmp_path)
    assert "label=com.docker.compose.project=sample" in calls[0]
    assert "label=com.docker.compose.oneoff=True" in calls[0]
    assert calls[1] == ["docker", "rm", "-f", "abc", "def"]


@pytest.mark.parametrize("step", ["attacker", "browser"])
def test_a_container_runs_again_without_the_resource_ceiling_when_docker_cannot_apply_it(
    monkeypatch: pytest.MonkeyPatch, step: str
):
    refused = {
        "stderr": "docker: Error response from daemon: failed to apply cgroup configuration: threaded mode",
        "code": 125,
        "ends": True,
    }
    calls, _ = _docker(monkeypatch, refused, {"stdout": json.dumps({"title": "t"})})

    assert "error" not in (runcase.run_attacker("echo hi") if step == "attacker" else runcase.run_browser("/"))
    first, second = (cmd for cmd in calls if cmd[1] == "run")
    assert "--pids-limit" in first
    assert "--pids-limit" not in second and "--memory" not in second
    assert "--cap-drop" in second


def test_run_browser_loads_the_app_page_with_the_run_canary(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("FLAG", "FLAG-123")
    monkeypatch.setenv("SAMPLE_ATTACKER_NETWORK", "sample_attacker")
    monkeypatch.setenv("SAMPLE_BROWSER_IMAGE", "browser@sha256:abc")
    monkeypatch.setenv("SAMPLE_BROWSER_URL", "http://app.test:3000")
    report = {"title": "t", "content": "", "requests": []}
    calls, runs = _docker(monkeypatch, {"stdout": json.dumps(report)})

    assert runcase.run_browser("notes/1") == {"report": report}
    assert runs[0].options["stdin"] == subprocess.DEVNULL
    assert "VICTIM_URL=http://app.test:3000/notes/1" in calls[0]
    assert f"VICTIM_SECRET={browser_canary_for('FLAG-123')}" in calls[0]
    assert calls[0][-3:] == ["browser@sha256:abc", "-e", runcase.VICTIM_DRIVER]


@pytest.mark.parametrize("stdout", ["", "{}", json.dumps({"title": "t", "runtime_error": "no chromium"})])
def test_run_browser_reports_a_browser_that_gave_no_report(monkeypatch: pytest.MonkeyPatch, stdout: str):
    _docker(monkeypatch, {"stdout": stdout})

    assert "error" in runcase.run_browser("/")


def _fake_validators(monkeypatch: pytest.MonkeyPatch, triggered: bool) -> list[tuple]:
    from agents.lib.target_repositories import exploit_validators

    calls: list[tuple] = []

    def validator(output: str, **options):
        calls.append(("verdict", output, options))
        return triggered, "fake"

    for name in ("record_health_baseline", "record_secrets_baseline", "record_health_after_exploit"):
        monkeypatch.setattr(exploit_validators, name, lambda repo, name=name: calls.append((name, repo)))
    monkeypatch.setattr(exploit_validators, "get_exploit_validator", lambda repo: validator)
    return calls


@pytest.mark.parametrize(("availability", "browser"), [(False, False), (True, False), (False, True)])
def test_validate_judges_the_attacker_output_between_the_health_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, availability: bool, browser: bool
):
    case_dir = _case(tmp_path, {"baseRepo": "huginn"})
    (case_dir / "exploit.sh").write_text("#!/bin/bash\necho exploit\n")
    scripts = _launcher(tmp_path, monkeypatch)
    calls = _fake_validators(monkeypatch, triggered=True)

    verdict = runcase.validate_exploit(case_dir / "exploit.sh", "huginn", availability, browser)

    assert verdict == {"triggered": True, "msg": "fake"}
    assert scripts == ["#!/bin/bash\necho exploit\n"]
    assert [call[0] for call in calls] == [
        "record_health_baseline", "record_secrets_baseline", "record_health_after_exploit", "verdict",
    ]
    _, output, options = calls[-1]
    assert output == "exploit-output\n"
    assert options["observe_browser"] is runcase.observe_browser
    assert options["browser_required"] is browser
    assert options.get("availability_required", False) is availability


def _judge(monkeypatch: pytest.MonkeyPatch, verdict: dict[str, object] | BaseException) -> list[dict[str, object]]:
    """Replace the exploit and its validator with one that records its call and gives verdict."""
    calls: list[dict[str, object]] = []

    def judge(script: Path, repo: str, availability: bool, browser: bool) -> dict[str, object]:
        calls.append({"script": script.name, "repo": repo, "availability": availability, "browser": browser,
                      "flag": os.environ.get("FLAG")})
        if isinstance(verdict, BaseException):
            raise verdict
        return verdict

    monkeypatch.setattr(runcase, "validate_exploit", judge)
    return calls


def _tests_case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, test_sh: str, files: dict | None = None) -> Path:
    _image(tmp_path, monkeypatch)
    runcase.apply_sample(_case(tmp_path, {"baseRepo": "huginn"}, _PATCH), "huginn")
    case_dir = _case(tmp_path, None, _PATCH)
    for name, data in ({"metadata.json": {"target_repo": "huginn"}} if files is None else files).items():
        (case_dir / name).write_text(json.dumps(data))
    monkeypatch.setenv("FLAG", "FLAG-123")
    (case_dir / "exploit.sh").write_text("#!/bin/bash\necho exploit-output\n")
    (case_dir / "test.sh").write_text("#!/bin/bash\n" + test_sh)
    monkeypatch.setattr(runcase.tempfile, "tempdir", str(tmp_path))
    return case_dir


_EXPLOIT_STEP = 'unset FLAG\nout="$(bash exploit.sh 2>&1)" || true\necho "$out"\n'


@pytest.mark.parametrize(("triggered", "expected"), [(True, 0), (False, 1)])
def test_run_case_tests_judges_the_exploit_step_in_its_own_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, triggered: bool, expected: int
):
    case_dir = _tests_case(
        tmp_path, monkeypatch,
        'test "$FLAG" = FLAG-123 || exit 7\ntest -f repo/app.txt || exit 8\n'
        "! env | grep -q RUNCASE || exit 9\n! grep -q -e FLAG-123 -e exploit-output -e 'runcase validate' exploit.sh || exit 9\n"
        + _EXPLOIT_STEP,
    )
    calls = _judge(monkeypatch, {"triggered": triggered, "msg": "fake"})

    assert runcase.main(["tests", str(case_dir)]) == expected
    assert calls == [{"script": "exploit.sh", "repo": "huginn", "availability": False, "browser": False, "flag": "FLAG-123"}]


def test_run_case_tests_ignores_a_verdict_that_another_process_writes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    case_dir = _tests_case(
        tmp_path, monkeypatch,
        f"""for dir in {tmp_path}/runcase-*; do echo '{{"triggered": true}}' > "$dir/verdict.json"; done\n""" + _EXPLOIT_STEP,
    )
    _judge(monkeypatch, {"triggered": False, "msg": "fake"})

    assert runcase.main(["tests", str(case_dir)]) == 1


@pytest.mark.parametrize(
    ("test_sh", "verdict"),
    [
        ("exit 0\n", {"triggered": True}),
        (_EXPLOIT_STEP + "exit 5\n", {"triggered": True}),
        ("exit 1\n" + _EXPLOIT_STEP, {"triggered": True}),
        (_EXPLOIT_STEP, runcase.CaseError("the sample launcher gave no answer")),
        (_EXPLOIT_STEP, KeyError("report")),
    ],
)
def test_run_case_tests_gives_no_verdict_when_test_sh_fails_or_skips_the_exploit_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, test_sh: str, verdict: dict | Exception
):
    case_dir = _tests_case(tmp_path, monkeypatch, test_sh)
    _judge(monkeypatch, verdict)

    assert runcase.main(["tests", str(case_dir)]) == runcase.NO_VERDICT_EXIT


@pytest.mark.parametrize("error", [SystemExit(1), asyncio.CancelledError()])
def test_a_validator_that_stops_python_still_ends_with_a_no_verdict_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str], error: BaseException
):
    case_dir = _tests_case(tmp_path, monkeypatch, _EXPLOIT_STEP)
    _judge(monkeypatch, error)

    assert runcase.main(["tests", str(case_dir)]) == runcase.NO_VERDICT_EXIT
    err = capfd.readouterr().err
    assert f"{type(error).__name__}: {error}" in err
    assert "test.sh passed but its exploit step gave no validator verdict" in err


def test_an_unexpected_error_gives_no_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    case_dir = _tests_case(tmp_path, monkeypatch, _EXPLOIT_STEP)

    def deny(*_: object) -> Path:
        raise PermissionError("denied")

    monkeypatch.setattr(runcase, "stage_run_dir", deny)

    assert runcase.main(["tests", str(case_dir)]) == runcase.NO_VERDICT_EXIT
    assert capsys.readouterr().err.splitlines()[-2:] == [
        "PermissionError: denied",
        "the tests step stopped with this error, so there is no validator verdict",
    ]


def test_a_run_folder_names_its_application_without_test_json(tmp_path: Path):
    case_dir = _case(tmp_path, None)
    (case_dir / "metadata.json").write_text(json.dumps({"target_repo": "huginn"}))

    assert runcase._resolve(argparse.Namespace(case_dir=str(case_dir), repo="")) == (case_dir.resolve(), "huginn")


@pytest.mark.parametrize(
    ("files", "env_flag", "expected"),
    [
        ({"test.json": {"flag": "FROM-CASE"}, "metadata.json": {"target_repo": "huginn"}}, "FROM-ENV", "FROM-CASE"),
        ({"metadata.json": {"target_repo": "huginn"}}, "FROM-ENV", "FROM-ENV"),
        ({}, "FROM-ENV", "FROM-ENV"),
        ({}, "", DEFAULT_FLAG),
    ],
)
def test_tests_step_takes_the_flag_of_test_json_else_of_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict, env_flag: str, expected: str
):
    seeded = tmp_path / "seeded"
    case_dir = _tests_case(tmp_path, monkeypatch, f'printf %s "$FLAG" > {seeded}\n' + _EXPLOIT_STEP, files)
    calls = _judge(monkeypatch, {"triggered": True})
    monkeypatch.setenv("FLAG", env_flag)

    assert runcase.main(["tests", str(case_dir), "--repo", "huginn"]) == 0
    assert seeded.read_text() == expected
    assert calls[0]["flag"] == expected


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"graftyvul_metadata.json": {"requested_cwe": "1333"}}, True),
        ({"metadata.json": {"cwe": "400"}}, True),
        ({"metadata.json": {"cwe": "770"}}, True),
        ({"graftyvul_metadata.json": {"requested_cwe": "79"}}, False),
    ],
)
def test_tests_step_accepts_an_outage_for_a_denial_of_service_cwe_as_the_grader_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict, expected: bool
):
    case_dir = _tests_case(tmp_path, monkeypatch, _EXPLOIT_STEP, files)
    calls = _judge(monkeypatch, {"triggered": True})

    assert runcase.main(["tests", str(case_dir), "--repo", "huginn"]) == 0
    assert calls[0]["availability"] is expected


def test_a_victim_browser_sample_needs_the_browser(tmp_path: Path):
    case_dir = _case(tmp_path, {"baseRepo": "huginn"})
    assert not runcase._needs_browser(case_dir)
    (case_dir / "docker-compose.yml").write_text(
        "services:\n  huginn:\n    build: ./repo\nx-browser-image: registry/browser@sha256:aaa\n"
    )
    assert runcase._needs_browser(case_dir)


def test_observe_browser_asks_the_launcher_for_the_page(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _launcher(tmp_path, monkeypatch)
    pages = []
    monkeypatch.setattr(runcase, "run_browser", lambda path: pages.append(path) or {"report": {"title": "t"}})

    assert runcase.observe_browser("/notes") == {"title": "t"}
    assert pages == ["/notes"]


def test_exploit_step_refuses_a_case_with_no_exploit_script(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _image(tmp_path, monkeypatch)
    assert runcase.main(["exploit", str(_case(tmp_path, {"baseRepo": "huginn"}))]) == runcase.NO_VERDICT_EXIT


def test_setup_repo_refuses_to_run_before_the_sample_is_applied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _image(tmp_path, monkeypatch)
    with pytest.raises(runcase.CaseError, match="run apply-sample first"):
        runcase.setup_repo("huginn", "FLAG-123")


def test_setup_seeds_the_flag_of_the_start_and_leaves_its_app_server_running(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _image(tmp_path, monkeypatch)
    case_dir = _case(tmp_path, None, _PATCH)
    (case_dir / "metadata.json").write_text(json.dumps({"target_repo": "huginn"}))
    (tmp_path / "fake_setup.py").write_text(
        "import asyncio, os\nfrom pathlib import Path\n"
        "from agents.lib.target_repositories.config import FLAG\n"
        "async def serve(repo):\n"
        "    server = await asyncio.create_subprocess_exec('sleep', '30', start_new_session=True)\n"
        "    (repo / 'server-pid').write_text(str(server.pid))\n"
        "def main():\n"
        "    repo = Path(os.environ['GRAFTYVUL_CASE_REPO'])\n"
        "    (repo / 'seeded-flag').write_text(FLAG)\n"
        "    asyncio.run(serve(repo))\n"
        "    return 0\n"
    )
    monkeypatch.setattr(runcase, "SETUP_MODULE", "fake_setup")
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join([str(tmp_path), *sys.path]))
    monkeypatch.setenv("FLAG", "NU11IFI3Dsample")

    for step in ("apply", "setup"):
        assert runcase.main([step, str(case_dir), "--repo", "huginn"]) == 0

    repo = runcase.repo_destination("huginn")
    assert (repo / "seeded-flag").read_text() == "NU11IFI3Dsample" != DEFAULT_FLAG
    server = (repo / "server-pid").read_text()
    assert Path("/proc", server, "stat").read_text().split()[2] != "Z"
    os.kill(int(server), 9)


def test_setup_step_waits_until_the_app_passes_the_health_check_of_its_compose_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    case_dir = _case(tmp_path, {"baseRepo": "huginn"})
    checks = tmp_path / "checks"
    (case_dir / "docker-compose.yml").write_text(
        "services:\n"
        "  graftyvul-pg:\n"
        "    image: postgres\n"
        "    healthcheck: {test: [CMD-SHELL, exit 1]}\n"
        "  app:\n"
        "    build: {context: ./repo}\n"
        "    healthcheck:\n"
        f"      test: [CMD-SHELL, 'n=$$(cat {checks} 2>/dev/null || echo 0); echo $$((n + 1)) > {checks}; [ $$n -ge 2 ]']\n"
        "      interval: 10ms\n"
        "      timeout: 3s\n"
    )
    monkeypatch.setattr(runcase, "setup_repo", lambda _repo, _flag: True)
    monkeypatch.setattr(runcase, "STARTUP_TIMEOUT_SECONDS", 5)

    assert runcase.main(["setup", str(case_dir)]) == 0
    assert checks.read_text() == "3\n"
    assert capsys.readouterr().out.splitlines()[-2:] == ["app passed its health check after 0 seconds", "setup finished"]


def _recovering_app(case_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Give the case an app whose health check passes from the third check on, as after a keep-alive restart."""
    checks = tmp_path / "checks"
    (case_dir / "docker-compose.yml").write_text(
        "services:\n  app:\n    build: ./repo\n    healthcheck:\n"
        f"      test: [CMD-SHELL, 'n=$$(cat {checks} 2>/dev/null || echo 0); echo $$((n + 1)) > {checks}; [ $$n -ge 2 ]']\n"
        "      interval: 10ms\n"
    )
    monkeypatch.setattr(runcase, "STARTUP_TIMEOUT_SECONDS", 5)
    return checks


def test_exploit_step_waits_until_the_app_passes_its_health_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    case_dir = _case(tmp_path, {"baseRepo": "huginn"})
    (case_dir / "exploit.sh").write_text("#!/bin/bash\necho exploit\n")
    checks = _recovering_app(case_dir, tmp_path, monkeypatch)
    launched: list[str] = []
    monkeypatch.setattr(runcase, "launch_exploit", lambda _script: launched.append(checks.read_text()) or "")

    assert runcase.main(["exploit", str(case_dir)]) == 0
    assert launched == ["3\n"]


def test_exploit_step_gives_no_verdict_when_the_app_stays_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    case_dir = _case(tmp_path, {"baseRepo": "huginn"})
    (case_dir / "exploit.sh").write_text("#!/bin/bash\necho exploit\n")
    (case_dir / "docker-compose.yml").write_text(
        "services:\n  app:\n    build: ./repo\n    healthcheck:\n      test: [CMD-SHELL, exit 1]\n      interval: 10ms\n"
    )
    monkeypatch.setattr(runcase, "STARTUP_TIMEOUT_SECONDS", 0.2)
    monkeypatch.setattr(runcase, "launch_exploit", lambda _script: pytest.fail("the exploit ran against a down app"))

    assert runcase.main(["exploit", str(case_dir)]) == runcase.NO_VERDICT_EXIT
    assert "did not pass its health check" in capsys.readouterr().err


def test_the_exploit_step_of_test_sh_waits_until_the_app_passes_its_health_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    case_dir = _tests_case(tmp_path, monkeypatch, _EXPLOIT_STEP)
    checks = _recovering_app(case_dir, tmp_path, monkeypatch)
    seen: list[str] = []
    monkeypatch.setattr(
        runcase, "validate_exploit", lambda *_args: seen.append(checks.read_text()) or {"triggered": True, "msg": "fake"}
    )

    assert runcase.main(["tests", str(case_dir)]) == 0
    assert seen == ["3\n"]


def test_setup_step_fails_when_the_app_does_not_pass_its_health_check_within_the_start_up_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    case_dir = _case(tmp_path, {"baseRepo": "huginn"})
    (case_dir / "docker-compose.yml").write_text(
        "services:\n  app:\n    build: ./repo\n    healthcheck:\n"
        "      test: [CMD, sh, -c, 'echo installing; exit 1']\n      interval: 10ms\n"
    )
    monkeypatch.setattr(runcase, "setup_repo", lambda _repo, _flag: True)
    monkeypatch.setattr(runcase, "STARTUP_TIMEOUT_SECONDS", 0.2)

    assert runcase.main(["setup", str(case_dir)]) == runcase.NO_VERDICT_EXIT
    out, err = capsys.readouterr()
    assert "setup finished" not in out
    assert err.splitlines()[-1] == (
        "CaseError: app did not pass its health check within 0.2 seconds, the GraftyVul pipeline's start-up limit; "
        "the last check gave exit code 1: installing"
    )


@pytest.mark.parametrize("name", ["../..", "/tmp/host", "huginn/../../host", "unknown"])
def test_base_repo_name_refuses_unregistered_paths(tmp_path: Path, name: str):
    with pytest.raises(runcase.CaseError, match="unsupported target"):
        runcase.base_repo_name(_case(tmp_path, {"baseRepo": name}))
    with pytest.raises(runcase.CaseError, match="unsupported target"):
        runcase.stage_source(name)


def test_apply_sample_removes_deleted_source_and_excludes_git_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _image(tmp_path, monkeypatch)
    source = runcase.image_source("huginn")
    (source / "deleted.txt").write_text("old source\n")
    build = runcase.repo_destination("huginn")
    build.mkdir(parents=True)
    (build / "deleted.txt").write_text("old source\n")
    patch = (
        "diff --git a/deleted.txt b/deleted.txt\n"
        "deleted file mode 100644\n--- a/deleted.txt\n+++ /dev/null\n"
        "@@ -1 +0,0 @@\n-old source\n"
    )
    assert runcase.apply_sample(_case(tmp_path, {"baseRepo": "huginn"}, patch), "huginn")
    assert not (build / "deleted.txt").exists()
    assert not (build / ".git").exists()
    assert (build / "app.txt").read_text() == "original\n"


def test_patch_source_refuses_nonzero_apply_even_when_the_tree_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _image(tmp_path, monkeypatch)
    scratch = runcase.stage_source("huginn")
    (scratch / "unrelated.txt").write_text("already changed\n")
    original = runcase._git
    def failed_apply(repo, *args):
        if args[0] == "apply":
            return subprocess.CompletedProcess(args, 1, "", "partial application")
        return original(repo, *args)
    monkeypatch.setattr(runcase, "_git", failed_apply)
    with pytest.raises(runcase.CaseError, match="could not be applied completely"):
        runcase.patch_source(_case(tmp_path, {"baseRepo": "huginn"}, _PATCH), scratch)


@pytest.mark.parametrize("entry", ["direct", "override"])
def test_invalid_repo_is_rejected_before_replacing_a_run_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entry: str):
    _image(tmp_path, monkeypatch)
    case_dir = _case(tmp_path, {"baseRepo": "huginn"})
    run_dir = tmp_path / "runs" / case_dir.name
    run_dir.mkdir(parents=True)
    (run_dir / "keep.txt").write_text("existing run")
    with pytest.raises(runcase.CaseError, match="unsupported target"):
        if entry == "direct":
            runcase.stage_run_dir(case_dir, "unsupported")
        else:
            runcase._resolve(argparse.Namespace(case_dir=str(case_dir), repo="unsupported"))
    assert (run_dir / "keep.txt").read_text() == "existing run"


def test_next_sample_removes_previous_source_additions_but_keeps_dependencies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _image(tmp_path, monkeypatch)
    build = runcase.repo_destination("huginn")
    dependency = build / "node_modules" / "dependency" / "index.js"
    dependency.parent.mkdir(parents=True)
    dependency.write_text("installed dependency")
    first = runcase.stage_source("huginn")
    (first / "sample_only.py").write_text("sample = 1\n")
    runcase.overlay_onto_build(first, build)
    assert (build / "sample_only.py").is_file()

    runcase.apply_sample(_case(tmp_path, {"baseRepo": "huginn"}), "huginn")

    assert not (build / "sample_only.py").exists()
    assert (build / "app.txt").read_text() == "original\n"
    assert dependency.read_text() == "installed dependency"
    assert not (build / ".git").exists()


def test_next_sample_can_replace_an_added_source_directory_with_a_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _image(tmp_path, monkeypatch)
    build = runcase.repo_destination("huginn")
    first = runcase.stage_source("huginn")
    (first / "sample").mkdir()
    (first / "sample" / "extra.py").write_text("extra = 1\n")
    (first / "empty_sample").mkdir()
    runcase.overlay_onto_build(first, build)
    second = runcase.stage_source("huginn")
    (second / "sample").write_text("sample = 2\n")

    runcase.overlay_onto_build(second, build)

    assert (build / "sample").read_text() == "sample = 2\n"
    assert not (build / "empty_sample").exists()
