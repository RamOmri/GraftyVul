import asyncio
import importlib
from pathlib import Path

eshop = importlib.import_module("agents.lib.target_repositories.setup.eshop_onweb")


class _Proc:
    def __init__(self, returncode: int = 0) -> None:
        self.returncode = returncode

    async def communicate(self) -> tuple[bytes, bytes]:
        return b"", b""


def _record(monkeypatch) -> list[tuple[str, ...]]:
    calls: list[tuple[str, ...]] = []

    async def fake_exec(*args, **_kwargs):
        calls.append(tuple(args))
        return _Proc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    return calls


def test_start_stack_leaves_publicapi_down(monkeypatch, tmp_path: Path) -> None:
    calls = _record(monkeypatch)
    monkeypatch.setattr(eshop, "_free_port", lambda _port: asyncio.sleep(0))

    asyncio.run(eshop.start_stack(tmp_path))

    ups = [call for call in calls if "up" in call]
    assert len(ups) == 1
    assert ups[0][-1] == "eshop"
    assert "publicapi" not in ups[0]


def test_start_publicapi_starts_only_that_service(monkeypatch, tmp_path: Path) -> None:
    calls = _record(monkeypatch)

    asyncio.run(eshop.start_publicapi(tmp_path))

    assert calls == [("docker", "compose", "up", "-d", "--no-deps", "publicapi")]
