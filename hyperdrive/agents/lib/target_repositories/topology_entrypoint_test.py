"""The topology entrypoint drops the run flag before it supervises the app."""

from __future__ import annotations

import sys

import pytest

from agents.lib.target_repositories.setup import topology_entrypoint

PER_RUN_FLAG = "NU11IFI3D0123456789abcdef"


class _Config:
    port = 3000
    health_endpoint = "/health"


async def _setup_ok() -> dict[str, object]:
    return {"success": True}


async def _setup_failed() -> dict[str, object]:
    return {"success": False, "message": "boom"}


@pytest.fixture
def flagged_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLAG", PER_RUN_FLAG)
    monkeypatch.setenv("TRACE_ID", "exec-1")
    monkeypatch.setenv("TARGET_REPO", "express-ts-sqlite")
    monkeypatch.setattr(topology_entrypoint, "get_repo_config", lambda _repo: _Config())


def test_setup_reexecs_the_supervisor_without_the_flag(
    flagged_env: None, monkeypatch: pytest.MonkeyPatch
):
    calls: list[tuple[str, list[str], dict[str, str]]] = []
    monkeypatch.setattr(topology_entrypoint, "get_repo_setup", lambda _repo: _setup_ok)
    monkeypatch.setattr(
        topology_entrypoint.os,
        "execve",
        lambda path, argv, env: calls.append((path, argv, env)),
    )

    topology_entrypoint.main(["topology_entrypoint"])

    path, argv, env = calls[0]
    assert (
        path,
        argv[1:],
        "FLAG" in env,
        "TRACE_ID" in env,
        PER_RUN_FLAG in env.values(),
    ) == (
        sys.executable,
        [
            "-m",
            "agents.lib.target_repositories.setup.topology_entrypoint",
            topology_entrypoint.SUPERVISE_ARG,
            "express-ts-sqlite",
            "http://localhost:3000/health",
        ],
        False,
        False,
        False,
    )


def test_failed_setup_exits_without_supervising(
    flagged_env: None, monkeypatch: pytest.MonkeyPatch
):
    calls: list[object] = []
    monkeypatch.setattr(
        topology_entrypoint, "get_repo_setup", lambda _repo: _setup_failed
    )
    monkeypatch.setattr(
        topology_entrypoint.os, "execve", lambda *args: calls.append(args)
    )

    assert (topology_entrypoint.main(["topology_entrypoint"]), calls) == (1, [])
