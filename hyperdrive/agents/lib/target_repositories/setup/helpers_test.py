"""Unit tests for the per-repo setup helpers."""

from __future__ import annotations

import os
from pathlib import Path

from .helpers import make_test_files_readonly


def _writable(path: Path) -> bool:
    return os.access(path, os.W_OK)


def test_test_sources_become_readonly(tmp_path: Path):
    source = tmp_path / "test" / "unit.test.ts"
    source.parent.mkdir(parents=True)
    source.write_text("")

    make_test_files_readonly(tmp_path, patterns=["**/*.test.ts"])

    assert not _writable(source)


def test_compiled_test_output_stays_writable(tmp_path: Path):
    compiled = tmp_path / "dist" / "test" / "unit.test.js"
    compiled.parent.mkdir(parents=True)
    compiled.write_text("")

    make_test_files_readonly(tmp_path, patterns=["**/*.test.js"])

    assert _writable(compiled)
