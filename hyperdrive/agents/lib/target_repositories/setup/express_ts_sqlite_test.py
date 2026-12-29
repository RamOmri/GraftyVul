import asyncio
import importlib
from pathlib import Path

import pytest

from agents.lib.target_repositories.config import OFFLINE_ENV

helpers = importlib.import_module("agents.lib.target_repositories.setup.helpers")
express = importlib.import_module("agents.lib.target_repositories.setup.express_ts_sqlite")

SQLITE_PROBE = ("node", "-e", "new (require('better-sqlite3'))(':memory:').close()")
BUILD = ("npm", "run", "build")


class _Proc:
    def __init__(self, returncode: int | None) -> None:
        self.returncode = returncode
        self.pid = 1

    async def communicate(self) -> tuple[bytes, bytes]:
        return b"", b""


@pytest.mark.parametrize(
    "destination",
    [
        Path("public/vendor/mermaid.min.js"),
        Path("src/main/resources/static/vendor/mermaid.min.js"),
        Path("src/Web/wwwroot/vendor/mermaid.min.js"),
    ],
)
def test_install_mermaid_bundle_serves_the_pinned_asset(tmp_path: Path, monkeypatch, destination: Path) -> None:
    bundle = tmp_path / "mermaid.min.js"
    bundle.write_text("window.mermaid = {};\n")
    repo = tmp_path / "repo"

    monkeypatch.setattr(helpers, "MERMAID_BUNDLE", bundle)

    helpers.install_mermaid_bundle(repo, destination)

    assert (repo / destination).read_text() == bundle.read_text()


@pytest.mark.parametrize(
    ("offline", "probe_returncode", "want"),
    [
        ("1", 0, [("npm", "install", "--no-audit", "--no-fund", "--offline"), SQLITE_PROBE, BUILD]),
        ("0", 0, [("npm", "install", "--no-audit", "--no-fund"), SQLITE_PROBE, BUILD]),
        (
            "1",
            1,
            [
                ("npm", "install", "--no-audit", "--no-fund", "--offline"),
                SQLITE_PROBE,
                ("npm", "rebuild", "better-sqlite3", "--offline"),
                BUILD,
            ],
        ),
        (
            "0",
            1,
            [("npm", "install", "--no-audit", "--no-fund"), SQLITE_PROBE, ("npm", "rebuild", "better-sqlite3"), BUILD],
        ),
    ],
)
def test_setup_rebuilds_better_sqlite3_only_when_its_addon_fails_to_load(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    offline: str,
    probe_returncode: int,
    want: list[tuple[str, ...]],
) -> None:
    calls: list[tuple[str, ...]] = []

    async def fake_exec(*args: str, **_: object) -> _Proc:
        calls.append(args)
        return _Proc(probe_returncode if args == SQLITE_PROBE else 0)

    async def no_kill(_: Path) -> None:
        return None

    def stop(*_: object) -> None:
        raise RuntimeError("stop after the dependency steps")

    monkeypatch.setenv(OFFLINE_ENV, offline)
    monkeypatch.setattr(express, "kill_process_on_port", lambda _port: None)
    monkeypatch.setattr(express, "kill_existing_node_app", no_kill)
    monkeypatch.setattr(express, "install_mermaid_bundle", stop)
    monkeypatch.setattr(express.asyncio, "create_subprocess_exec", fake_exec)

    ok, _ = asyncio.run(express.express_ts_sqlite_setup(tmp_path))

    assert ok is False
    assert calls == want


@pytest.mark.parametrize(
    "start_returncode",
    [pytest.param(1, id="exits-before-the-readiness-checks"), pytest.param(None, id="exits-during-the-readiness-checks")],
)
def test_setup_reports_the_end_of_the_server_stderr_when_the_server_exits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, start_returncode: int | None
) -> None:
    stderr = "\n".join(f"dist/routes/feature.js:{line} at handler{line}" for line in range(80))
    stderr += "\nSqliteError: no such table: feature_items"
    server = _Proc(start_returncode)

    async def fake_exec(*args: str, **kwargs: object) -> _Proc:
        if args == ("npm", "run", "start"):
            kwargs["stderr"].write(stderr)
            return server
        if args[0] == "curl":
            server.returncode = 1
            return _Proc(7)
        return _Proc(0)

    async def no_kill(_: Path) -> None:
        return None

    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setattr(express, "kill_process_on_port", lambda _port: None)
    monkeypatch.setattr(express, "kill_existing_node_app", no_kill)
    monkeypatch.setattr(express, "install_mermaid_bundle", lambda *_: None)
    monkeypatch.setattr(express, "write_repo_secret_files", lambda *_: None)
    monkeypatch.setattr(express.asyncio, "sleep", no_sleep)
    monkeypatch.setattr(express.asyncio, "create_subprocess_exec", fake_exec)

    result = asyncio.run(express.express_ts_sqlite_setup(tmp_path))

    assert result == (False, f"❌ Server failed to start: {stderr[-1500:]}")
