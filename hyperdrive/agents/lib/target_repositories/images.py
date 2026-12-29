from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from .config import TargetRepo
from .image_index import offline_image, offline_image_index

REGISTRY_ENV = "GRAFTYVUL_TARGET_REPO_REGISTRY"
REPOS_DIR_ENV = "BENCHMARK_REPOS_DIR"

TAG_PREFIX = "targetrepo"
VERSION_LENGTH = 12

LABEL_TARGET_REPO = "org.graftyvul.target-repo"
LABEL_IMAGE_VERSION = "org.graftyvul.image-version"
LABEL_REPO_SOURCE = "org.graftyvul.repo-source-sha256"

DEFAULT_REPOS_DIR = "/benchmarks/repos"
DOCKERFILE_NAME = "Dockerfile.targetrepo"
PYPROJECT_NAME = "pyproject.toml"
IMAGE_FILES_NAME = "image_files.txt"
VERSIONS_FILE = "target-repo-versions.json"

_PACKAGE_DIR = Path(__file__).parent
_AGENTS_DIR = _PACKAGE_DIR.parents[1]
_HYPERDRIVE_DIR = _PACKAGE_DIR.parents[2]
_MONOREPO_ROOT = _PACKAGE_DIR.parents[3]

SEED_SCRIPTS: dict[TargetRepo, str] = {
    TargetRepo.GO_MICROSERVICES: "seed_microservices.sh",
    TargetRepo.SPRING_SUPPORT_PORTAL: "seed_spring_support_portal.sh",
    TargetRepo.ESHOP_ONWEB: "seed_eshop_onweb.sh",
}


class ImageError(RuntimeError):
    pass


class ImageNotPublished(ImageError):
    pass


def repo_stem(repo: TargetRepo) -> str:
    return repo.value.replace("-", "_")


def repos_dir() -> Path:
    configured = os.environ.get(REPOS_DIR_ENV, "").strip()
    if configured:
        return Path(configured)
    checkout = _MONOREPO_ROOT / "benchmarks" / "repos"
    if checkout.is_dir():
        return checkout
    return Path(DEFAULT_REPOS_DIR)


def repo_source_dir(repo: TargetRepo) -> Path:
    return repos_dir() / repo.value / "repo"


def dockerfile_path() -> Path:
    for candidate in (
        _MONOREPO_ROOT / DOCKERFILE_NAME,
        _HYPERDRIVE_DIR / DOCKERFILE_NAME,
    ):
        if candidate.is_file():
            return candidate
    raise ImageError(f"cannot locate {DOCKERFILE_NAME}; it is a hashed input and must be readable")


def in_git_work_tree(root: Path) -> bool:
    """Report whether git can list the files under ``root``.

    False inside a deployed container, which carries the copied files but no
    git index."""
    if not root.is_dir():
        return False
    proc = _run(["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"], timeout=60)
    return proc.stdout.strip() == "true"


def tracked_files(root: Path) -> list[Path]:
    """List the git-tracked files under ``root``.

    The hash of these files has to name one image per commit, on a laptop and on
    a CI runner alike, so the file set comes from the git index rather than from
    a directory walk: a walk also picks up build output, ``__pycache__`` and
    anything else the working copy happens to hold."""
    listing = _run(["git", "-C", str(root), "ls-files", "-z"], timeout=120)
    if listing.returncode != 0:
        raise ImageError(
            f"cannot list the git-tracked files under {root}; the hashed inputs must come "
            f"from the git index, not from the working copy: {listing.stderr.strip()[-400:]}"
        )

    paths = sorted(root / name for name in listing.stdout.split("\0") if name)
    missing = [str(p) for p in paths if not p.is_file()]
    if missing:
        raise ImageError(f"hashed input is tracked by git but not readable: {', '.join(missing[:5])}")
    return paths


def working_tree_files(root: Path) -> list[Path]:
    listing = _run(
        ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"], timeout=120
    )
    if listing.returncode != 0:
        raise ImageError(f"cannot list the working tree files under {root}: {listing.stderr.strip()[-400:]}")
    return sorted(p for p in (root / name for name in listing.stdout.split("\0") if name) if p.is_file())


def local_image_version(repo: TargetRepo) -> str:
    """The version that labels a locally built image of ``repo``.

    A copy of the tree with no git index, such as an unpacked archive, holds
    the vendored files and nothing else, so the walk lists them."""
    lister = working_tree_files if in_git_work_tree(repo_source_dir(repo)) else copied_files
    return _digest(image_inputs(repo, lister=lister))[:VERSION_LENGTH]


def copied_files(root: Path) -> list[Path]:
    """List the files under ``root`` as a docker build copied them.

    ``freeze`` uses this during an image build, and ``local_image_version`` in
    a copy of the tree with no git index. Neither place has a git index to
    read, and each holds the tracked files and nothing else, so the walk has
    to skip only the bytecode that the enumerating interpreter writes as it
    imports this module."""
    return sorted(
        p
        for p in root.rglob("*")
        if p.is_file() and p.suffix not in (".pyc", ".pyo") and "__pycache__" not in p.parts
    )


def image_files() -> list[str]:
    """The harness files the image copies, relative to ``hyperdrive``.

    ``Dockerfile.targetrepo`` copies exactly the paths ``IMAGE_FILES_NAME``
    lists, so the image hash and the image contents read the same list."""
    return (_PACKAGE_DIR / IMAGE_FILES_NAME).read_text().split()


def scaffold_inputs() -> list[Path]:
    """List the harness files the image bakes in: the ``image_files`` paths
    plus ``hyperdrive/pyproject.toml``, which pins the venv the image installs."""
    paths = [*(_HYPERDRIVE_DIR / name for name in image_files()), _HYPERDRIVE_DIR / PYPROJECT_NAME]
    missing = [str(p) for p in paths if not p.is_file()]
    if missing:
        raise ImageError(f"hashed input is missing: {', '.join(missing[:5])}")
    return paths


def source_inputs(
    repo: TargetRepo, lister: Callable[[Path], list[Path]] = tracked_files
) -> list[Path]:
    root = repo_source_dir(repo)
    if not root.is_dir():
        raise ImageError(f"base repo {repo.value} is not vendored at {root}")
    return lister(root)


def image_inputs(
    repo: TargetRepo, lister: Callable[[Path], list[Path]] = tracked_files
) -> list[tuple[str, Path]]:
    labelled: list[tuple[str, Path]] = [
        (p.relative_to(_HYPERDRIVE_DIR).as_posix(), p) for p in scaffold_inputs()
    ]
    labelled.append((DOCKERFILE_NAME, dockerfile_path()))
    root = repo_source_dir(repo)
    labelled.extend(
        (f"repo/{p.relative_to(root).as_posix()}", p) for p in source_inputs(repo, lister)
    )
    return sorted(labelled, key=lambda item: item[0])


def _digest(entries: list[tuple[str, Path]]) -> str:
    digest = hashlib.sha256()
    for label, path in entries:
        digest.update(label.encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def repo_source_sha256(repo: TargetRepo) -> str:
    root = repo_source_dir(repo)
    return _digest(
        sorted(
            ((p.relative_to(root).as_posix(), p) for p in source_inputs(repo)),
            key=lambda item: item[0],
        )
    )


def versions_file() -> Path:
    return _HYPERDRIVE_DIR / VERSIONS_FILE


def frozen_versions() -> dict[str, str]:
    """Read the repo-to-version map an image build recorded, or an empty map."""
    path = versions_file()
    if not path.is_file():
        return {}
    try:
        recorded = json.loads(path.read_text())
        return {str(name): str(version) for name, version in recorded.items()}
    except (ValueError, AttributeError) as exc:
        raise ImageError(f"{path} does not hold a repository-to-version object: {exc}") from exc


def freeze(out: Path) -> dict[str, str]:
    """Record one version per target repository, from the files as the image
    copied them, for a runtime that has no git index to enumerate.

    An image build runs this once, before anything can write into the copied
    tree. ``image_version`` then reports the recorded value instead of hashing
    a directory whose contents have since grown."""
    recorded = {
        repo.value: _digest(image_inputs(repo, lister=copied_files))[:VERSION_LENGTH]
        for repo in TargetRepo
    }
    out.write_text(json.dumps(recorded, indent=2, sort_keys=True) + "\n")
    return recorded


def image_version(repo: TargetRepo) -> str:
    """The content hash that names ``repo``'s image.

    Git is the enumerator wherever it can answer, so that an untracked or
    ignored file in a working copy cannot move the hash and two hosts agree at
    a commit. A deployed container has the copied files but no git index, so it
    reports what ``freeze`` recorded during the image build instead. It never
    falls back to walking a directory at runtime: the interpreter and the
    pipeline both write into those directories, so a walk would answer with a
    hash that matches no built image."""
    if in_git_work_tree(_AGENTS_DIR):
        return _digest(image_inputs(repo))[:VERSION_LENGTH]

    recorded = frozen_versions().get(repo.value)
    if not recorded:
        raise ImageError(
            f"cannot name {repo.value}'s image: there is no git index under {_AGENTS_DIR} "
            f"to enumerate the hashed inputs, and {versions_file()} records no version for it. "
            f"An image that resolves target-repository images must run "
            f"'python -m agents.lib.target_repositories.images freeze --out {versions_file()}' "
            f"at build time."
        )
    return recorded


def image_tag(repo: TargetRepo) -> str:
    return f"{TAG_PREFIX}-{repo.value}-{image_version(repo)}"


def registry() -> str:
    configured = os.environ.get(REGISTRY_ENV, "").strip()
    if not configured:
        raise ImageError(f"{REGISTRY_ENV} is not set; it must name the target-repo image repository")
    return configured.rstrip("/")


def image_ref(repo: TargetRepo, reg: str | None = None) -> str:
    return f"{reg or registry()}:{image_tag(repo)}"


def _run(
    cmd: list[str], timeout: int = 900, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False, env=env)


def resolve(repo: TargetRepo, reg: str | None = None) -> dict[str, str]:
    """The image the offline image index records for ``repo`` in ``reg``.

    Nothing is published, so the index is the only source of a registry image.
    Without one, ``make target-repo-local`` builds the image on this host."""
    reg = reg or registry()
    index = offline_image_index()
    if index is None:
        raise ImageNotPublished(
            f"{image_tag(repo)} is not published in {reg}: no offline image index lists it. "
            f"Build the image locally with: make target-repo-local repo={repo.value}"
        )
    target = index.get("target")
    if not isinstance(target, dict) or index.get("registry") != reg or target.get("repo") != repo.value or target.get("version") != image_version(repo) or target.get("tag") != image_tag(repo) or target.get("ref") != image_ref(repo, reg):
        raise ImageError("offline target image identity differs")
    digest = target.get("digest")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest) or target.get("image") != reg + "@" + digest:
        raise ImageError("offline target image digest differs")
    local = offline_image(target["image"], portable=False)
    if not local or target.get("local") != local:
        raise ImageError("offline target local image differs")
    return dict(target)


def build(repo: TargetRepo, reg: str | None = None) -> dict[str, object]:
    """Build ``repo``'s image into the local Docker image store."""
    reg = reg or registry()
    version = image_version(repo)
    tag = image_tag(repo)
    ref = image_ref(repo, reg)

    cmd = [
        "docker",
        "buildx",
        "build",
        "--target",
        repo.value,
        "--build-arg",
        f"TARGETREPO_VERSION={version}",
        "--build-arg",
        f"TARGETREPO_SOURCE_SHA256={repo_source_sha256(repo)}",
        "--file",
        str(dockerfile_path()),
        "-t",
        ref,
        "--load",
        str(_MONOREPO_ROOT),
    ]
    proc = _run(cmd, timeout=5400)
    if proc.returncode != 0:
        raise ImageError(f"building {tag} failed: {proc.stderr[-2000:]}")
    return {"repo": repo.value, "tag": tag, "version": version}


def _repos(selected: str | None) -> list[TargetRepo]:
    if not selected:
        return list(TargetRepo)
    return [TargetRepo(name) for name in selected.split(",")]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="target-repo-images")
    parser.add_argument("action", choices=["version", "local-version", "tag", "ref", "resolve", "build", "freeze"])
    parser.add_argument("--repo", default=None)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)

    if args.action == "freeze":
        try:
            recorded = freeze(Path(args.out) if args.out else versions_file())
        except ImageError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        json.dump(recorded, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0

    out: list[object] = []
    try:
        for repo in _repos(args.repo):
            if args.action == "version":
                out.append({"repo": repo.value, "version": image_version(repo)})
            elif args.action == "local-version":
                out.append({"repo": repo.value, "version": local_image_version(repo)})
            elif args.action == "tag":
                out.append({"repo": repo.value, "tag": image_tag(repo)})
            elif args.action == "ref":
                out.append({"repo": repo.value, "ref": image_ref(repo)})
            elif args.action == "resolve":
                out.append(resolve(repo))
            else:
                out.append(build(repo))
    except ImageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
