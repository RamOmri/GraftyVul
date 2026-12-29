from __future__ import annotations

import json
import re
from pathlib import Path


class ImageIndexError(RuntimeError):
    """The fixed image index is invalid."""


def offline_image_index() -> dict[str, object] | None:
    """Read the bounded image index, if it exists."""
    path = Path("/work/graftyvul-images.json")
    try:
        with path.open("rb") as source:
            body = source.read(65537)
    except FileNotFoundError:
        return None
    if len(body) > 65536:
        raise ImageIndexError("offline image index exceeds its limit")
    try:
        value = json.loads(body)
    except (ValueError, UnicodeError) as exc:
        raise ImageIndexError("offline image index is invalid") from exc
    if not isinstance(value, dict) or not isinstance(value.get("images"), list) or len(value["images"]) > 16:
        raise ImageIndexError("offline image index is invalid")
    return value


def offline_image(image: str, *, portable: bool) -> str | None:
    """Resolve one fixed image to a portable digest or a local tag."""
    index = offline_image_index()
    if index is None:
        return None
    for entry in index["images"]:
        if not isinstance(entry, dict):
            raise ImageIndexError("offline image entry is invalid")
        origin, pinned, local = entry.get("source"), entry.get("portable"), entry.get("local")
        if image not in (origin, pinned, local):
            continue
        if not isinstance(pinned, str) or not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", pinned):
            raise ImageIndexError("offline portable image is invalid")
        repository = pinned.split("@sha256:")[0]
        manifest = entry.get("manifest")
        if not isinstance(manifest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", manifest):
            raise ImageIndexError("offline archive manifest is invalid")
        digest = manifest.removeprefix("sha256:")
        if local != repository + ":roleless-" + digest:
            raise ImageIndexError("offline local image identity differs")
        return pinned if portable else local
    return None

