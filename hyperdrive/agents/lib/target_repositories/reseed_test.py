"""The flag survives the upstream tests: run_setup.py --reseed runs the full setup again with FLAG."""

from __future__ import annotations

import asyncio
import importlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agents.lib.target_repositories.config import OFFLINE_ENV, TargetRepo
from agents.lib.target_repositories.setup import copy_setup_runner, run_setup

fastapi_setup = importlib.import_module("agents.lib.target_repositories.setup.fastapi_realworld_example_app")

PER_RUN_FLAG = "NU11IFI3D0123456789abcdef"


class _Proc:
    returncode = 0

    async def communicate(self) -> tuple[bytes, bytes]:
        return PER_RUN_FLAG.encode(), b""


@pytest.mark.parametrize("repo", list(TargetRepo))
def test_reseed_runs_the_full_setup_of_every_repo_with_the_flag(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, repo: TargetRepo
):
    runs: list[tuple[Path, str]] = []

    async def setup(repo_path: Path) -> dict[str, object]:
        runs.append((repo_path, os.environ["FLAG"]))
        return {"success": True}

    monkeypatch.setenv("FLAG", PER_RUN_FLAG)
    monkeypatch.setenv(run_setup.CASE_REPO_ENV, str(tmp_path))
    monkeypatch.setattr(run_setup, "get_repo_setup", lambda target: setup if target is repo else None)
    monkeypatch.setattr("sys.argv", ["run_setup.py", repo.value, "--reseed"])

    assert run_setup.main() == 0
    assert runs == [(tmp_path.resolve(), PER_RUN_FLAG)]


@pytest.mark.parametrize(
    ("offline", "sync", "pin"),
    [
        (
            "1",
            ("uv", "sync", "--offline"),
            ("uv", "pip", "install", "--offline", "--find-links", "/opt/graftyvul/wheels", "bcrypt==4.0.1"),
        ),
        ("0", ("uv", "sync"), ("uv", "pip", "install", "bcrypt==4.0.1")),
    ],
)
def test_fastapi_setup_syncs_the_image_venv_in_place(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, offline: str, sync: tuple[str, ...], pin: tuple[str, ...]
):
    venv = tmp_path / ".venv"
    venv.mkdir()
    calls: list[tuple[str, ...]] = []

    async def fake_exec(*args: str, **_: object) -> _Proc:
        calls.append(args)
        return _Proc()

    async def fake_shell(command: str, **_: object) -> _Proc:
        if command.startswith("pkill "):
            return _Proc()
        raise RuntimeError("stop after the dependency steps")

    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setenv(OFFLINE_ENV, offline)
    monkeypatch.setenv("DEPLOYMENT_MODE", "cloud")
    monkeypatch.setattr(fastapi_setup, "kill_process_on_port", lambda _port: None)
    monkeypatch.setattr(fastapi_setup.os, "kill", lambda *_: None)
    monkeypatch.setattr(fastapi_setup.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(fastapi_setup.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(fastapi_setup.asyncio, "create_subprocess_shell", fake_shell)

    ok, _ = asyncio.run(fastapi_setup.fastapi_realworld_example_app_setup(tmp_path))

    assert (ok, venv.is_dir()) == (False, True)
    assert calls == [("uv", "--version"), sync, pin]


@pytest.mark.parametrize("argv", [["run_setup.py"], ["run_setup.py", "express-ts-sqlite", "--bogus"]])
def test_run_setup_rejects_bad_arguments(monkeypatch: pytest.MonkeyPatch, argv: list[str]):
    monkeypatch.setattr("sys.argv", argv)

    assert run_setup.main() == 2


def test_vendored_runner_reseeds_with_the_full_copied_setup(tmp_path: Path):
    assert copy_setup_runner(tmp_path)
    (tmp_path / "setup.py").write_text(
        "import os, sys\n"
        "async def main(repo_path):\n"
        "    (repo_path / 'setup-args').write_text(' '.join(sys.argv[1:]) + ' ' + os.environ['FLAG'])\n"
        "    return {'success': True}\n"
    )
    (tmp_path / "repo").mkdir()

    done = subprocess.run(
        [sys.executable, "run_setup.py", "huginn", "--reseed"],
        cwd=tmp_path,
        env={"PATH": os.environ["PATH"], "FLAG": PER_RUN_FLAG},
        check=False,
    )

    assert done.returncode == 0
    assert (tmp_path / "repo" / "setup-args").read_text() == f"huginn --reseed {PER_RUN_FLAG}"
