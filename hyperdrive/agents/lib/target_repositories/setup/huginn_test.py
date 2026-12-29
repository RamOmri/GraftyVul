"""Unit tests for Huginn setup."""

from __future__ import annotations

from importlib import import_module

huginn = import_module(f"{__package__}.huginn")


def test_plant_flag_seeds_the_harness_flag(monkeypatch):
    statements: list[tuple[str, bool]] = []

    def psql(_db, sql: str, quiet: bool = False):
        statements.append((sql, quiet))
        if quiet:
            return 0, huginn.FLAG
        return 0, ""

    monkeypatch.setattr(huginn, "psql", psql)

    huginn.plant_flag({})

    assert any(huginn.FLAG in sql for sql, _ in statements)
