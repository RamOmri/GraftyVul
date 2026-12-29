"""Cases vendor a versioned harness: only their own seed script, stamped files."""

from __future__ import annotations

import py_compile
from pathlib import Path

import pytest

from agents.lib.target_repositories import harness
from agents.lib.target_repositories.bridge import op_copy_scaffold
from agents.lib.target_repositories.config import TargetRepo

SEED_SCRIPTS = {
    TargetRepo.FASTAPI: [],
    TargetRepo.GO_MICROSERVICES: ["seed_microservices.sh"],
    TargetRepo.EXPRESS_TS: [],
    TargetRepo.SPRING_SUPPORT_PORTAL: ["seed_spring_support_portal.sh"],
    TargetRepo.ESHOP_ONWEB: ["seed_eshop_onweb.sh"],
    TargetRepo.HUGINN: [],
}


def test_harness_version_pins_the_sources():
    assert harness.harness_sources_sha256() == harness.HARNESS_SOURCES_SHA256, (
        "harness files changed: bump HARNESS_VERSION and set HARNESS_SOURCES_SHA256 "
        f"to {harness.harness_sources_sha256()}"
    )


@pytest.mark.parametrize(
    ("content", "want"),
    [
        pytest.param("import os\n", f"{harness.header()}\nimport os\n", id="plain"),
        pytest.param("#!/usr/bin/env python3\nimport os\n", f"#!/usr/bin/env python3\n{harness.header()}\nimport os\n", id="shebang"),
    ],
)
def test_stamp(content: str, want: str):
    assert harness.stamp(content) == want


@pytest.mark.parametrize("repo", list(TargetRepo))
def test_install_writes_the_files_test_sh_calls(tmp_path: Path, repo: TargetRepo):
    """test.sh runs run_setup.py and run_tests.py from its own directory.

    The image build installs the harness into the directory the case is copied
    into, so a case that carries no harness files of its own still finds them.
    """
    assert harness.main([repo.value, str(tmp_path)]) == 0
    assert [(tmp_path / name).is_file() for name in ("run_setup.py", "run_tests.py")] == [True, True]


@pytest.mark.parametrize("repo", list(TargetRepo))
def test_copy_scaffold_stamps_and_copies_only_the_repo_seed_script(tmp_path: Path, repo: TargetRepo):
    result = op_copy_scaffold({"repo": repo.value, "dest_dir": str(tmp_path)})

    assert result["success"] is True
    assert result["harness_version"] == harness.HARNESS_VERSION
    assert sorted(p.name for p in tmp_path.glob("seed_*.sh")) == SEED_SCRIPTS[repo]
    assert [harness.header() in (tmp_path / name).read_text().splitlines()[:2] for name in ("setup.py", "config.py", "testing.py")] == [True, True, True]
    py_compile.compile(str(tmp_path / "setup.py"), doraise=True)
