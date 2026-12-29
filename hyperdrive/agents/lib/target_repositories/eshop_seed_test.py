"""eshop setup fails when the identity token oracle seeds no row."""

from __future__ import annotations

import asyncio
import contextlib
import importlib
from typing import Any

import pytest

from agents.lib.target_repositories.setup.helpers import inserted_rows

eshop = importlib.import_module("agents.lib.target_repositories.setup.eshop_onweb")


@pytest.mark.parametrize(
    ("output", "want"),
    [
        pytest.param("INSERT 0 1\n", 1, id="one-row"),
        pytest.param("INSERT 0 0\n", 0, id="no-row"),
        pytest.param("INSERT 0 2\nINSERT 0 1\n", 3, id="several-statements"),
        pytest.param("UPDATE 1\n", 0, id="no-insert"),
        pytest.param("", 0, id="empty"),
    ],
)
def test_inserted_rows(output: str, want: int):
    assert inserted_rows(output) == want


class _Proc:
    returncode = 0

    def __init__(self, stdout: str) -> None:
        self._stdout = stdout

    async def communicate(self) -> tuple[bytes, bytes]:
        return self._stdout.encode(), b""


@pytest.mark.parametrize(
    ("oracle_output", "expectation"),
    [
        pytest.param("INSERT 0 1\n", contextlib.nullcontext(), id="seeded"),
        pytest.param("INSERT 0 0\n", pytest.raises(RuntimeError, match="inserted no row"), id="admin-missing"),
    ],
)
def test_cloud_seed_fails_when_the_oracle_inserts_no_row(
    monkeypatch: pytest.MonkeyPatch, oracle_output: str, expectation: Any
):
    outputs = iter(["INSERT 0 1\n", oracle_output])

    async def fake_exec(*_: str, **__: object) -> _Proc:
        return _Proc(next(outputs))

    monkeypatch.setattr(eshop.asyncio, "create_subprocess_exec", fake_exec)

    with expectation:
        asyncio.run(eshop._seed_cloud_flag())
