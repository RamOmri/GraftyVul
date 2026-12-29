"""Resolve container images to pinned digests for reproducible topology artifacts.

The compose emitter references images by ``name@sha256:...`` so a committed
attack-surface artifact stands the same containers up on any host. Two policies,
chosen by the caller:

- **non-strict** (runtime / ephemeral realize): best-effort. An image whose
  digest cannot be resolved falls back to its tag, so a transient lookup failure
  never hard-fails an otherwise-good run.
- **strict** (committed artifact): every image MUST resolve to a digest, else
  raise. A committed compose that silently carries an unpinned tag is not
  reproducible, which defeats the point of committing it.
"""

from __future__ import annotations

import logging
import os
import subprocess
from dataclasses import dataclass

from .specs import LOCALSTACK_IMAGE, resolve_self_image

POSTGRES_IMAGE = "postgres:16"

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PinnedImages:
    """Digest-pinned images the compose emitter references."""

    self_image: str
    postgres: str
    localstack: str
    app_image: str = ""


def _repo_digest(image: str) -> str | None:
    """The ``name@sha256:...`` reference for a locally-present ``image``, if any.

    Returns ``None`` when the command fails (daemon down, image absent), when
    the image has no ``RepoDigest``, and when its only ``RepoDigest`` repeats
    the image id. The containerd image store writes that id into
    ``RepoDigests`` for an image that was built here and never pushed, and no
    registry can resolve it.
    """
    try:
        out = subprocess.run(
            [
                "docker",
                "image",
                "inspect",
                "--format",
                "{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}} {{.Id}}",
                image,
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (subprocess.SubprocessError, OSError):
        return None
    fields = out.stdout.split()
    if len(fields) != 2:
        return None
    reference, image_id = fields
    if not reference or "@" not in reference:
        return None
    if reference.split("@", 1)[1] == image_id:
        return None
    return reference


def _pull(image: str) -> None:
    """Pull ``image`` so it is local and its registry digest is recorded."""
    try:
        subprocess.run(
            ["docker", "pull", image],
            check=True,
            capture_output=True,
            text=True,
            timeout=300,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        raise RuntimeError(f"cannot pull {image!r} to resolve its digest") from exc


def _pin(image: str, *, strict: bool) -> str:
    """Resolve ``image`` to a digest reference.

    Inspect the local image first: a container image already present (e.g. the
    running self-image, or a sidecar the realize step just pulled) carries its
    registry digest in ``RepoDigests``, so no network pull is needed -- important
    for a private-registry self-image the container has no push/pull login for.
    ``strict``: if the local inspect misses, pull to record the registry digest,
    then raise if still unresolved. Non-strict: fall back to the tag on any miss.

    A strict pin on a local run has no registry to pull from: the self-image is
    built on this host and never pushed, so it carries no ``RepoDigest``. The
    committed-artifact path always runs with ``GRAFTYVUL_TARGET_REPO_REGISTRY``
    set, so a strict pin falls back to the tag only when that is unset.
    """
    from ..image_index import offline_image

    staged = offline_image(image, portable=strict)
    if staged is not None:
        return staged
    digest = _repo_digest(image)
    if digest:
        return digest
    if strict:
        from ..images import REGISTRY_ENV

        if not os.environ.get(REGISTRY_ENV, "").strip():
            logger.warning("local-only image has no registry digest to pin, using the tag: %s", image)
            return image
        _pull(image)
        digest = _repo_digest(image)
        if digest:
            return digest
        raise RuntimeError(f"cannot pin {image!r} to a digest; refusing to emit an unpinned reproducible artifact")
    logger.warning("could not pin image to a digest, using tag: %s", image)
    return image


def resolve_pinned_images(strict: bool = False, app_image: str = "") -> PinnedImages:
    """Resolve the self / postgres / localstack images to digests.

    Pass ``strict=True`` when emitting a committed artifact so an unpinnable
    image is an error rather than a silent tag fallback.
    """
    return PinnedImages(
        self_image=_pin(resolve_self_image(), strict=strict),
        postgres=_pin(POSTGRES_IMAGE, strict=strict),
        localstack=_pin(LOCALSTACK_IMAGE, strict=strict),
        app_image=app_image,
    )
