import subprocess
import sys
from pathlib import Path

import pytest

from agents.lib.target_repositories import harness
from agents.lib.target_repositories.config import TargetRepo
from agents.lib.target_repositories.testing import copy_test_scripts


@pytest.mark.parametrize("repo", list(TargetRepo))
def test_the_flat_testing_py_imports_with_no_package_context(tmp_path: Path, repo: TargetRepo):
    """Regression guard: spring generation crashed with "attempted relative import with no known parent package"."""
    assert harness.install(repo, tmp_path)["success"] is True

    imported = subprocess.run(
        [sys.executable, "-c", "import testing"], cwd=tmp_path, capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"}, check=False
    )

    assert imported.returncode == 0, imported.stderr


def test_copy_test_scripts_stages_output_and_rewrites_its_import(tmp_path: Path):
    """Same contract as the baseline module, for the shared output cap.

    Regression guard: moving cap_output into output.py left
    `from ..output import cap_output` in the staged flat testing.py, which has no
    package context. eshop-onweb's benchmark generation failed on the ImportError
    after the app had already come up healthy.
    """
    assert copy_test_scripts(TargetRepo.ESHOP_ONWEB, tmp_path) is True

    testing_py = (tmp_path / "testing.py").read_text()
    assert "from ..output import" not in testing_py, "relative output import must be rewritten for the flat scaffold"
    assert "from output import" in testing_py

    output_py = tmp_path / "output.py"
    assert output_py.exists(), "output.py must be staged next to the flat testing.py"
    assert "from ." not in output_py.read_text()
