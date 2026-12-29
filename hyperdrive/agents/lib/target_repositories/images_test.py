from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from agents.lib.target_repositories import image_index, images
from agents.lib.target_repositories.config import TargetRepo
from agents.lib.target_repositories.setup import _SEED_SCRIPT_NAMES


def test_seed_script_table_matches_the_copier():
    assert images.SEED_SCRIPTS == _SEED_SCRIPT_NAMES


@pytest.mark.parametrize("repo", list(TargetRepo))
def test_every_hashed_input_exists(repo: TargetRepo):
    entries = images.image_inputs(repo)

    assert entries, f"{repo.value} hashes nothing"
    assert all(path.is_file() for _, path in entries)
    assert [label for label, _ in entries] == sorted(label for label, _ in entries)


@pytest.mark.parametrize("repo", list(TargetRepo))
def test_version_is_stable_and_shaped(repo: TargetRepo):
    first = images.image_version(repo)

    assert first == images.image_version(repo)
    assert len(first) == images.VERSION_LENGTH
    assert all(c in "0123456789abcdef" for c in first)


def test_versions_differ_between_repos():
    versions = {repo: images.image_version(repo) for repo in TargetRepo}

    assert len(set(versions.values())) == len(versions)


@pytest.mark.parametrize("repo", list(TargetRepo))
def test_tag_carries_the_repo_and_version(repo: TargetRepo):
    tag = images.image_tag(repo)

    assert tag == f"targetrepo-{repo.value}-{images.image_version(repo)}"
    assert not tag.startswith("sha-")
    assert not tag.startswith("local-build-")


def test_ref_joins_registry_and_tag():
    ref = images.image_ref(TargetRepo.GO_MICROSERVICES, "example.invalid/target-repos")

    assert ref == f"example.invalid/target-repos:{images.image_tag(TargetRepo.GO_MICROSERVICES)}"


def test_registry_without_env_is_an_error(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(images.REGISTRY_ENV, raising=False)

    with pytest.raises(images.ImageError):
        images.registry()


def test_a_build_loads_the_image_into_the_local_store(monkeypatch: pytest.MonkeyPatch):
    seen: list[list[str]] = []

    class Result:
        returncode = 0
        stderr = ""

    monkeypatch.setattr(images, "image_version", lambda _repo: "abcdef012345")
    monkeypatch.setattr(images, "repo_source_sha256", lambda _repo: "a" * 64)
    monkeypatch.setattr(images, "_run", lambda cmd, **_kwargs: seen.append(cmd) or Result())

    result = images.build(TargetRepo.EXPRESS_TS, reg="example.invalid/target-repos")

    assert result == {"repo": "express-ts-sqlite", "tag": "targetrepo-express-ts-sqlite-abcdef012345", "version": "abcdef012345"}
    assert "--load" in seen[0]
    assert "--push" not in seen[0]
    assert seen[0][seen[0].index("-t") + 1] == "example.invalid/target-repos:targetrepo-express-ts-sqlite-abcdef012345"


def _stage_repos(tmp_path: Path, *repos: TargetRepo) -> list[Path]:
    staged = []
    for repo in repos:
        target = tmp_path / repo.value / "repo"
        shutil.copytree(images.repo_source_dir(repo), target)
        staged.append(target)

    for args in (["init"], ["add", "-A", "-f"]):
        subprocess.run(["git", "-C", str(tmp_path), *args], capture_output=True, check=True)
    return staged


def _stage_repo(tmp_path: Path, repo: TargetRepo) -> Path:
    return _stage_repos(tmp_path, repo)[0]


def test_the_hash_covers_exactly_the_harness_files_the_image_copies():
    labels = {name for name, _ in images.image_inputs(TargetRepo.GO_MICROSERVICES) if not name.startswith("repo/")}

    assert labels == {*images.image_files(), "pyproject.toml", images.DOCKERFILE_NAME}


@pytest.mark.parametrize(
    "label",
    [
        "agents/lib/target_repositories/bridge.py",
        "agents/lib/target_repositories/compose.py",
        "agents/lib/target_repositories/realizer.py",
        "agents/lib/target_repositories/topology.py",
        "agents/lib/target_repositories/images.py",
        "agents/lib/target_repositories/context/__init__.py",
    ],
)
def test_the_hash_leaves_out_files_the_image_does_not_copy(label: str):
    labels = [name for name, _ in images.image_inputs(TargetRepo.GO_MICROSERVICES)]

    assert label not in labels


def _stage_hyperdrive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    staged = tmp_path / "hyperdrive"
    for name in [*images.image_files(), images.PYPROJECT_NAME, "agents/lib/target_repositories/bridge.py"]:
        target = staged / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(images._HYPERDRIVE_DIR / name, target)
    monkeypatch.setattr(images, "_HYPERDRIVE_DIR", staged)
    return staged / "agents" / "lib" / "target_repositories"


def test_editing_a_file_the_image_does_not_copy_keeps_the_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    package = _stage_hyperdrive(tmp_path, monkeypatch)
    before = images.image_version(TargetRepo.EXPRESS_TS)

    (package / "bridge.py").write_text("changed = True\n")

    assert images.image_version(TargetRepo.EXPRESS_TS) == before


def test_editing_a_file_the_image_copies_changes_the_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    package = _stage_hyperdrive(tmp_path, monkeypatch)
    before = images.image_version(TargetRepo.EXPRESS_TS)

    (package / "config.py").write_text((package / "config.py").read_text() + "\nchanged = True\n")

    assert images.image_version(TargetRepo.EXPRESS_TS) != before


_APP_CONTAINER_MODULES = (
    "agents.lib.target_repositories.setup.topology_entrypoint",
    "agents.lib.target_repositories.setup.run_setup",
    "agents.lib.target_repositories.testing",
    "agents.lib.target_repositories.testing.run_tests",
    "agents.lib.target_repositories.runcase",
    "agents.lib.target_repositories.harness",
    "agents.lib.target_repositories.exploit_validators",
    "agents.lib.target_repositories.exploit_validators.__main__",
    "agents.lib.target_repositories.sidecars.servers",
)

_LIST_IMPORTED = """
import importlib, sys
from pathlib import Path
for name in sys.argv[1:]:
    importlib.import_module(name)
root = Path.cwd().resolve()
for module in list(sys.modules.values()):
    path = getattr(module, "__file__", None)
    if path and Path(path).resolve().is_relative_to(root):
        print(Path(path).resolve().relative_to(root).as_posix())
    elif module.__name__.startswith("agents"):
        print("OUTSIDE " + module.__name__)
"""


def test_the_image_files_are_what_the_app_container_imports(tmp_path: Path):
    for name in images.image_files():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(images._HYPERDRIVE_DIR / name, target)

    proc = subprocess.run(
        [sys.executable, "-c", _LIST_IMPORTED, *_APP_CONTAINER_MODULES],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(tmp_path), "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 0, proc.stderr[-2000:]
    imported = set(proc.stdout.split("\n")) - {""}
    seed_scripts = {f"agents/lib/target_repositories/setup/{name}" for name in images.SEED_SCRIPTS.values()}
    assert imported | seed_scripts == set(images.image_files())


def test_every_target_repo_stage_copies_only_the_image_files():
    dockerfile = images.dockerfile_path().read_text()

    assert "COPY hyperdrive/agents /hyperdrive/agents" not in dockerfile
    assert dockerfile.count("COPY --from=harness-files /harness/agents /hyperdrive/agents") == len(TargetRepo)
    assert f"xargs -a agents/lib/target_repositories/{images.IMAGE_FILES_NAME} cp --parents" in dockerfile


@pytest.mark.parametrize("repo", [TargetRepo.GO_MICROSERVICES])
def test_editing_the_base_repo_changes_the_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repo: TargetRepo
):
    _stage_repo(tmp_path, repo)
    monkeypatch.setenv(images.REPOS_DIR_ENV, str(tmp_path))
    before = images.image_version(repo)

    tracked = sorted(images.source_inputs(repo))[0]
    tracked.write_bytes(tracked.read_bytes() + b"\n# changed\n")

    assert images.image_version(repo) != before


@pytest.mark.parametrize("repo", [TargetRepo.GO_MICROSERVICES])
def test_an_untracked_file_does_not_change_the_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repo: TargetRepo
):
    staged = _stage_repo(tmp_path, repo)
    monkeypatch.setenv(images.REPOS_DIR_ENV, str(tmp_path))
    before = images.image_version(repo)

    (staged / "graftyvul_marker.txt").write_text("local only\n")

    assert images.image_version(repo) == before


def test_tracked_files_outside_a_git_work_tree_is_an_error(tmp_path: Path):
    with pytest.raises(images.ImageError, match="git index"):
        images.tracked_files(tmp_path)


def test_in_git_work_tree_separates_the_checkout_from_a_bare_directory(tmp_path: Path):
    assert images.in_git_work_tree(images._AGENTS_DIR)
    assert not images.in_git_work_tree(tmp_path)


@pytest.mark.parametrize(
    "root",
    [images.repo_source_dir(repo) for repo in TargetRepo],
    ids=lambda root: root.parent.name,
)
def test_the_build_time_walk_sees_every_tracked_file(root: Path):
    missed = set(images.tracked_files(root)) - set(images.copied_files(root))

    assert not missed, f"the walk would miss {len(missed)} hashed input(s): {sorted(missed)[:5]}"


def _untracked_listing(root: Path) -> str:
    status = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain", "--ignored", "--", str(root)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return "\n".join(
        line
        for line in status.splitlines()
        if line.startswith(("??", "!!"))
        and "__pycache__" not in line
        and not line.endswith((".pyc", ".pyo"))
    ).strip()


@pytest.mark.parametrize(
    "root",
    [images.repo_source_dir(repo) for repo in TargetRepo],
    ids=lambda root: root.parent.name,
)
def test_the_build_time_walk_matches_git_on_a_clean_checkout(root: Path):
    local = _untracked_listing(root)
    if local:
        pytest.skip(f"{root} holds files git does not track:\n{local[:400]}")

    assert images.copied_files(root) == images.tracked_files(root)


@pytest.mark.parametrize("repo", [TargetRepo.GO_MICROSERVICES])
def test_a_copy_without_a_git_index_reports_the_clean_checkout_local_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repo: TargetRepo
):
    _stage_repo(tmp_path, repo)
    monkeypatch.setenv(images.REPOS_DIR_ENV, str(tmp_path))
    from_git = images.local_image_version(repo)

    shutil.rmtree(tmp_path / ".git")

    assert not images.in_git_work_tree(images.repo_source_dir(repo))
    assert images.local_image_version(repo) == from_git


def test_the_walk_skips_the_bytecode_the_enumerating_interpreter_writes(tmp_path: Path):
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "images.cpython-313.pyc").write_bytes(b"\x00")
    (tmp_path / "stale.pyc").write_bytes(b"\x00")
    (tmp_path / "config.py").write_text("x = 1\n")

    assert images.copied_files(tmp_path) == [tmp_path / "config.py"]


def test_freeze_records_the_version_the_git_enumeration_produces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    _stage_repos(tmp_path, *TargetRepo)
    monkeypatch.setenv(images.REPOS_DIR_ENV, str(tmp_path))
    out = tmp_path / images.VERSIONS_FILE

    recorded = images.freeze(out)

    assert recorded == {repo.value: images.image_version(repo) for repo in TargetRepo}
    assert json.loads(out.read_text()) == recorded


@pytest.mark.parametrize("repo", [TargetRepo.GO_MICROSERVICES])
def test_a_container_without_a_git_index_reports_the_frozen_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repo: TargetRepo
):
    frozen = tmp_path / images.VERSIONS_FILE
    frozen.write_text(json.dumps({repo.value: "abcdef012345"}))
    monkeypatch.setattr(images, "versions_file", lambda: frozen)
    monkeypatch.setattr(images, "in_git_work_tree", lambda _root: False)

    assert images.image_version(repo) == "abcdef012345"
    assert images.image_tag(repo) == f"targetrepo-{repo.value}-abcdef012345"


@pytest.mark.parametrize("repo", [TargetRepo.GO_MICROSERVICES])
def test_the_git_enumeration_wins_over_a_stale_frozen_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repo: TargetRepo
):
    frozen = tmp_path / images.VERSIONS_FILE
    frozen.write_text(json.dumps({repo.value: "abcdef012345"}))
    monkeypatch.setattr(images, "versions_file", lambda: frozen)

    assert images.image_version(repo) != "abcdef012345"


@pytest.mark.parametrize("repo", [TargetRepo.GO_MICROSERVICES])
def test_no_git_index_and_no_frozen_version_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repo: TargetRepo
):
    monkeypatch.setattr(images, "versions_file", lambda: tmp_path / images.VERSIONS_FILE)
    monkeypatch.setattr(images, "in_git_work_tree", lambda _root: False)

    with pytest.raises(images.ImageError, match="freeze"):
        images.image_version(repo)


@pytest.mark.parametrize("repo", [TargetRepo.GO_MICROSERVICES])
def test_source_digest_ignores_the_scaffold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repo: TargetRepo
):
    _stage_repo(tmp_path, repo)
    monkeypatch.setenv(images.REPOS_DIR_ENV, str(tmp_path))

    assert images.repo_source_sha256(repo) != images.image_version(repo)
    assert len(images.repo_source_sha256(repo)) == 64


def test_missing_base_repo_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(images.REPOS_DIR_ENV, str(tmp_path))

    with pytest.raises(images.ImageError):
        images.image_version(TargetRepo.GO_MICROSERVICES)


def test_resolve_without_an_offline_index_names_the_local_build(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(images, "offline_image_index", lambda: None)

    with pytest.raises(images.ImageNotPublished, match="make target-repo-local repo=microservices-go"):
        images.resolve(TargetRepo.GO_MICROSERVICES, "example.invalid/targets")


def test_offline_target_image_resolves_from_the_index(monkeypatch):
    repo = TargetRepo.GO_MICROSERVICES
    registry = "example.invalid/targets"
    digest = "sha256:" + "b" * 64
    local = registry + ":roleless-" + "b" * 64
    target = {"repo": repo.value, "version": images.image_version(repo),
              "tag": images.image_tag(repo), "ref": images.image_ref(repo, registry),
              "image": registry + "@" + digest, "digest": digest, "local": local}
    monkeypatch.setattr(image_index, "offline_image_index", lambda: {
        "registry": registry, "target": target,
        "images": [{"source": target["image"], "portable": target["image"], "local": local, "manifest": digest}],
    })
    monkeypatch.setattr(images, "offline_image_index", lambda: image_index.offline_image_index())

    assert images.resolve(repo, registry) == target
    with pytest.raises(images.ImageError):
        images.resolve(TargetRepo.SPRING_SUPPORT_PORTAL, registry)

