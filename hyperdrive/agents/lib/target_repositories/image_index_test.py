import pytest

from agents.lib.target_repositories import image_index


def test_offline_image_uses_separate_portable_and_local_references(monkeypatch):
    digest = "a" * 64
    portable = "example.invalid/workers@sha256:" + digest
    local = "example.invalid/workers:roleless-" + digest
    monkeypatch.setattr(image_index, "offline_image_index", lambda: {
        "images": [{"source": "postgres:16", "portable": portable, "local": local, "manifest": "sha256:" + digest}],
    })

    assert image_index.offline_image("postgres:16", portable=True) == portable
    assert image_index.offline_image("postgres:16", portable=False) == local


def test_offline_local_alias_cannot_name_another_repository(monkeypatch):
    monkeypatch.setattr(image_index, "offline_image_index", lambda: {
        "images": [{"source": "example.invalid/source:release",
                    "portable": "example.invalid/source@sha256:" + "c" * 64,
                    "local": "example.invalid/other:roleless-" + "c" * 64, "manifest": "sha256:" + "c" * 64}],
    })
    with pytest.raises(image_index.ImageIndexError):
        image_index.offline_image("example.invalid/source:release", portable=False)


def test_offline_pin_preserves_index_digest_without_docker(monkeypatch):
    from agents.lib.target_repositories.sidecars import pinned_images

    repository = "example.invalid/worker"
    portable = repository + "@sha256:" + "d" * 64
    local = repository + ":roleless-" + "e" * 64
    monkeypatch.setattr(image_index, "offline_image_index", lambda: {
        "images": [{"source": repository + ":release", "portable": portable,
                    "local": local, "manifest": "sha256:" + "e" * 64}],
    })
    monkeypatch.setattr(pinned_images, "_repo_digest", lambda *_: pytest.fail("offline pin inspected Docker"))
    monkeypatch.setattr(pinned_images, "_pull", lambda *_: pytest.fail("offline pin pulled an image"))

    assert pinned_images._pin(repository + ":release", strict=True) == portable
    assert pinned_images._pin(repository + ":release", strict=False) == local


def test_absent_offline_index_keeps_existing_image_resolution(monkeypatch):
    monkeypatch.setattr(image_index, "offline_image_index", lambda: None)

    assert image_index.offline_image("example.invalid/worker:release", portable=True) is None
    assert image_index.offline_image("example.invalid/worker:release", portable=False) is None


def test_unknown_public_image_keeps_anonymous_resolution(monkeypatch):
    monkeypatch.setattr(image_index, "offline_image_index", lambda: {"images": []})

    assert image_index.offline_image("postgres:17", portable=False) is None
    assert image_index.offline_image("registry.example.invalid/worker:release", portable=True) is None
