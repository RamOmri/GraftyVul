"""Unit tests for the topology app entrypoint (no Docker)."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest

from . import topology_entrypoint


@pytest.fixture
def marker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "setup-complete"
    monkeypatch.setattr(topology_entrypoint, "SETUP_DONE_MARKER", str(path))
    monkeypatch.setenv("TARGET_REPO", "express-ts-sqlite")
    monkeypatch.setenv("DEPLOYMENT_MODE", "cloud")
    monkeypatch.setenv("VULN_INJECTION_REPO_BASE", str(tmp_path))
    return path


def _setup_returning(success: bool):
    async def setup_fn(*_args, **_kwargs):
        return {"success": success, "message": "" if success else "npm install failed"}

    return lambda _repo: setup_fn


async def test_marker_is_written_once_setup_has_returned(marker, monkeypatch):
    monkeypatch.setattr(topology_entrypoint, "get_repo_setup", _setup_returning(True))

    started = await topology_entrypoint._setup()

    assert started is not None
    assert marker.exists()


async def test_marker_is_absent_when_setup_fails(marker, monkeypatch):
    monkeypatch.setattr(topology_entrypoint, "get_repo_setup", _setup_returning(False))

    assert await topology_entrypoint._setup() is None
    assert not marker.exists()


async def test_a_restarted_container_clears_the_previous_marker(marker, monkeypatch):
    marker.write_text("")
    monkeypatch.setattr(topology_entrypoint, "get_repo_setup", _setup_returning(False))

    assert await topology_entrypoint._setup() is None
    assert not marker.exists()


@pytest.mark.parametrize(
    ("load", "started", "printed"),
    [
        ((0, ""), True, ""),
        (
            (1, f"uninitialized constant ApplicationRecord (NameError)\n{'x' * 5000}"),
            False,
            "topology app setup failed: the app does not load: uninitialized constant ApplicationRecord (NameError)\nxxx",
        ),
    ],
)
async def test_huginn_reports_why_the_app_does_not_load(marker, monkeypatch, capsys, load, started, printed):
    async def run_bundled(_args, repo_path, _env, _timeout):
        assert repo_path == marker.parent / "huginn"
        return load

    monkeypatch.setenv("TARGET_REPO", "huginn")
    monkeypatch.setattr(topology_entrypoint.huginn, "run_bundled", run_bundled)
    monkeypatch.setattr(topology_entrypoint, "get_repo_setup", _setup_returning(True))

    assert (await topology_entrypoint._setup() is not None) is started
    assert marker.exists() is started
    assert capsys.readouterr().err.startswith(printed)


def _polling(results: list[bool], monkeypatch) -> list[str]:
    polled: list[str] = []
    answers = iter(results)

    async def healthy(url: str) -> bool:
        polled.append(url)
        return next(answers)

    monkeypatch.setattr(topology_entrypoint, "_HEALTH_POLL_SECONDS", 0)
    monkeypatch.setattr(topology_entrypoint, "_healthy", healthy)
    return polled


async def test_supervisor_exits_non_zero_once_the_app_stops_responding(monkeypatch):
    polled = _polling([False, False, False], monkeypatch)

    code = await topology_entrypoint._supervise("express-ts-sqlite", "http://app/health")

    assert code == 1
    assert len(polled) == topology_entrypoint._HEALTH_MAX_CONSECUTIVE_FAILURES


async def test_a_healthy_poll_resets_the_failure_count(monkeypatch):
    polled = _polling([False, False, True, False, False, False], monkeypatch)

    code = await topology_entrypoint._supervise("express-ts-sqlite", "http://app/health")

    assert code == 1
    assert len(polled) == 6


def _proc(tmp_path: Path, processes: dict[int, tuple[int, str]]) -> Path:
    tmp_path.mkdir(exist_ok=True)
    for pid, (parent, command) in processes.items():
        folder = tmp_path / str(pid)
        folder.mkdir()
        state = "Z" if command == "<defunct>" else "S"
        (folder / "stat").write_text(f"{pid} (a (b) c) {state} {parent} {pid} {pid} 0 -1 4194560\n")
        (folder / "cmdline").write_bytes(b"" if state == "Z" else command.replace(" ", "\0").encode() + b"\0")
    return tmp_path


_CONTAINER = {
    1: (0, "python -m agents.lib.target_repositories.setup.topology_entrypoint --supervise"),
    20: (1, "node dist/server.js"),
    21: (20, "node worker.js"),
    22: (1, "<defunct>"),
    30: (0, "bash"),
    31: (30, "python -m agents.lib.target_repositories.runcase tests"),
    32: (31, "bash test.sh"),
}
_SETUP = {33: (32, "python /tmp/graftyvul-run/case/run_setup.py express-ts-sqlite --reseed")}
_TESTS = {33: (32, "python /tmp/graftyvul-run/case/run_tests.py eshop-onweb")}


@pytest.mark.parametrize(
    ("cwe", "setup", "restarts"),
    [("CWE-400", {}, 2), ("CWE-1333", _SETUP, 0), ("CWE-770", _TESTS, 0), ("CWE-89", {}, 0)],
)
async def test_keep_alive_keeps_the_container_up_and_restarts_a_hung_denial_of_service_app_outside_setup(
    tmp_path, monkeypatch, cwe, setup, restarts
):
    from .. import runcase

    polled = _polling([False] * 7, monkeypatch)
    calls, setups = [], []
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    (case_dir / "metadata.json").write_text(f'{{"cwe": "{cwe}"}}')
    monkeypatch.setenv("FLAG", "FLAG-SAMPLE")
    monkeypatch.setattr(runcase, "DEFAULT_CASE_DIR", case_dir)
    monkeypatch.setattr(runcase, "setup_repo", lambda repo, flag: setups.append((repo, flag)) or True)
    monkeypatch.setattr(topology_entrypoint, "PROC", _proc(tmp_path / "proc", {**_CONTAINER, **setup}))
    monkeypatch.setattr(
        topology_entrypoint, "restart_app_as_a_container_restart_does", lambda *args: calls.append(args) or args[4]()
    )

    with pytest.raises(RuntimeError):
        await topology_entrypoint._supervise("express-ts-sqlite", "http://app/health", keep_alive=True)

    assert len(polled) == 8
    assert len(calls) == restarts
    assert all(call[0] == "express-ts-sqlite" and call[3] == topology_entrypoint.os.getpid() for call in calls)
    assert setups == [("express-ts-sqlite", "FLAG-SAMPLE")] * restarts


def test_a_keep_alive_restart_reseeds_with_the_flag_of_the_sample(marker, tmp_path, monkeypatch):
    from .. import runcase

    envs, setups = [], []
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    (case_dir / "metadata.json").write_text('{"cwe": "CWE-400", "flag": "FLAG-SAMPLE"}')
    monkeypatch.setenv("FLAG", "FLAG-CONTAINER")
    monkeypatch.setattr(topology_entrypoint, "get_repo_setup", _setup_returning(True))
    monkeypatch.setattr(topology_entrypoint.os, "execve", lambda path, argv, env: envs.append(env))
    topology_entrypoint.main(["topology_entrypoint", topology_entrypoint.KEEP_ALIVE_ARG])
    for name in set(os.environ) - set(envs[0]):
        monkeypatch.delenv(name)

    _polling([False] * topology_entrypoint._HEALTH_MAX_CONSECUTIVE_FAILURES, monkeypatch)
    monkeypatch.setattr(runcase, "DEFAULT_CASE_DIR", case_dir)
    monkeypatch.setattr(runcase, "setup_repo", lambda repo, flag: setups.append(flag) or True)
    monkeypatch.setattr(topology_entrypoint, "PROC", _proc(tmp_path / "proc", _CONTAINER))
    monkeypatch.setattr(topology_entrypoint, "restart_app_as_a_container_restart_does", lambda *args: args[4]())

    with pytest.raises(RuntimeError):
        asyncio.run(topology_entrypoint._supervise("express-ts-sqlite", "http://app/health", keep_alive=True))

    assert setups == ["FLAG-SAMPLE"]
    assert "FLAG" not in envs[0]


@pytest.mark.parametrize(("argv", "keep_alive"), [([], False), ([topology_entrypoint.KEEP_ALIVE_ARG], True)])
def test_keep_alive_reaches_the_supervisor_and_the_flag_never_does(marker, monkeypatch, argv, keep_alive):
    execs, supervised = [], []

    async def supervise(repo_name: str, health_url: str, keep_alive: bool) -> int:
        supervised.append((repo_name, health_url, keep_alive))
        return 0

    monkeypatch.setenv("FLAG", "FLAG-CONTAINER")
    monkeypatch.setattr(topology_entrypoint, "get_repo_setup", _setup_returning(True))
    monkeypatch.setattr(topology_entrypoint.os, "execve", lambda path, args, env: execs.append((args, env)))
    topology_entrypoint.main(["topology_entrypoint", *argv])
    args, env = execs[0]
    monkeypatch.setattr(topology_entrypoint, "_supervise", supervise)

    assert topology_entrypoint.main(args[2:]) == 0
    assert (supervised, env.get("FLAG")) == ([("express-ts-sqlite", "http://localhost:3000/", keep_alive)], None)


def test_the_restart_kills_the_app_that_pid_1_inherited_then_runs_setup(tmp_path, monkeypatch):
    events = []
    monkeypatch.setattr(topology_entrypoint.os, "kill", lambda pid, sig: events.append(("kill", pid, sig)))
    table = topology_entrypoint.processes(_proc(tmp_path, _CONTAINER))

    stopped = topology_entrypoint.restart_app_as_a_container_restart_does(
        "express-ts-sqlite", "http://app/", table, 1, lambda: events.append(("setup",)) or True
    )

    assert sorted(table) == [1, 20, 21, 30, 31, 32]
    assert stopped == [20, 21]
    assert events == [("kill", 20, topology_entrypoint.signal.SIGKILL), ("kill", 21, topology_entrypoint.signal.SIGKILL), ("setup",)]


def test_the_restart_runs_setup_when_the_app_has_already_died(tmp_path, monkeypatch):
    setups = []
    monkeypatch.setattr(topology_entrypoint.os, "kill", lambda pid, sig: pytest.fail("nothing to kill"))
    table = topology_entrypoint.processes(_proc(tmp_path, {pid: entry for pid, entry in _CONTAINER.items() if pid not in (20, 21)}))

    assert topology_entrypoint.restart_app_as_a_container_restart_does(
        "express-ts-sqlite", "http://app/", table, 1, lambda: setups.append(1) or True
    ) == []
    assert setups == [1]


def test_a_failing_setup_leaves_the_supervisor_running(tmp_path, monkeypatch):
    monkeypatch.setattr(topology_entrypoint.os, "kill", lambda pid, sig: None)
    table = topology_entrypoint.processes(_proc(tmp_path, _CONTAINER))

    def setup() -> bool:
        raise RuntimeError("apply-sample first")

    assert topology_entrypoint.restart_app_as_a_container_restart_does("express-ts-sqlite", "http://app/", table, 1, setup) == [20, 21]


def test_the_restart_leaves_a_running_setup_alone(tmp_path, monkeypatch):
    killed, setups = [], []
    monkeypatch.setattr(topology_entrypoint.os, "kill", lambda pid, sig: killed.append(pid))
    table = topology_entrypoint.processes(_proc(tmp_path, {**_CONTAINER, **_SETUP}))

    assert topology_entrypoint.restart_app_as_a_container_restart_does(
        "express-ts-sqlite", "http://app/", table, 1, lambda: setups.append(1) or True
    ) is None
    assert killed == [] and setups == []
