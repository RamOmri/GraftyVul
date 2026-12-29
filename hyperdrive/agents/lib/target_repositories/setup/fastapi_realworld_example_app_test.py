import asyncio
import importlib
from pathlib import Path

import pytest

fastapi_setup = importlib.import_module("agents.lib.target_repositories.setup.fastapi_realworld_example_app")

TRACEBACK = (
    "Traceback (most recent call last):\n"
    + "".join(
        f'  File "/app/repo/fastapi-realworld-example-app/app/api/routes/module_{line}.py", line {line}, in <module>\n'
        for line in range(40)
    )
    + "ModuleNotFoundError: No module named 'app.api.routes.feature'"
)


class _Proc:
    def __init__(self, returncode: int | None) -> None:
        self.returncode = returncode

    async def communicate(self) -> tuple[bytes, bytes]:
        return b"", b""


@pytest.mark.parametrize(
    ("uvicorn_returncode", "error"),
    [
        pytest.param(1, "❌ Uvicorn failed to start", id="exited"),
        pytest.param(None, "❌ Server not ready after 10 seconds", id="not-ready"),
    ],
)
def test_setup_reports_the_end_of_the_uvicorn_stderr_when_the_server_does_not_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, uvicorn_returncode: int | None, error: str
) -> None:
    async def fake_shell(command: str, **kwargs: object) -> _Proc:
        if "uvicorn app.main:app" in command:
            kwargs["stderr"].write(TRACEBACK)
            kwargs["stderr"].flush()
            return _Proc(uvicorn_returncode)
        return _Proc(0)

    async def fake_exec(*_args: str, **_kwargs: object) -> _Proc:
        return _Proc(0)

    async def database_ready(_: Path) -> bool:
        return True

    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setenv("DEPLOYMENT_MODE", "cloud")
    monkeypatch.setattr(fastapi_setup, "kill_process_on_port", lambda _port: None)
    monkeypatch.setattr(fastapi_setup.os, "kill", lambda *_: None)
    monkeypatch.setattr(fastapi_setup, "wait_for_database", database_ready)
    monkeypatch.setattr(fastapi_setup, "write_repo_secret_files", lambda *_: None)
    monkeypatch.setattr(fastapi_setup.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(fastapi_setup.asyncio, "create_subprocess_shell", fake_shell)
    monkeypatch.setattr(fastapi_setup.asyncio, "create_subprocess_exec", fake_exec)

    result = asyncio.run(fastapi_setup.fastapi_realworld_example_app_setup(tmp_path))

    assert result == (False, f"Exception during setup: Exception: {error}: {TRACEBACK[-1500:]}")
