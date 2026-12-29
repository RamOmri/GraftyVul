"""Unit tests for digest pinning policy (subprocess mocked; no Docker)."""

from __future__ import annotations

import subprocess

import pytest

from ..images import REGISTRY_ENV
from . import pinned_images
from .pinned_images import _pin


class _FakeRun:
    def __init__(
        self,
        digest: str = "",
        pull_ok: bool = True,
        digest_after_pull: str | None = None,
        image_id: str = "sha256:" + "f" * 64,
    ) -> None:
        self.digest = digest
        self.pull_ok = pull_ok
        self.digest_after_pull = digest_after_pull
        self.image_id = image_id
        self.pulled: list[str] = []

    def __call__(self, args: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        if args[:2] == ["docker", "pull"]:
            self.pulled.append(args[2])
            if not self.pull_ok:
                raise subprocess.CalledProcessError(1, args)
            if self.digest_after_pull is not None:
                self.digest = self.digest_after_pull
            return subprocess.CompletedProcess(args, 0, "", "")
        return subprocess.CompletedProcess(args, 0, f"{self.digest} {self.image_id}", "")


def test_pin_returns_digest_when_available(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pinned_images.subprocess, "run", _FakeRun(digest="postgres@sha256:abc"))
    assert _pin("postgres:16", strict=False) == "postgres@sha256:abc"


def test_pin_nonstrict_falls_back_to_tag_on_miss(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pinned_images.subprocess, "run", _FakeRun(digest=""))
    assert _pin("postgres:16", strict=False) == "postgres:16"


def test_pin_strict_raises_without_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(REGISTRY_ENV, "registry.example/repo")
    monkeypatch.setattr(pinned_images.subprocess, "run", _FakeRun(digest=""))
    with pytest.raises(RuntimeError, match="refusing to emit an unpinned"):
        _pin("postgres:16", strict=True)


def test_pin_strict_falls_back_to_tag_on_a_local_run(monkeypatch: pytest.MonkeyPatch) -> None:
    # No configured registry means a local run: the self-image is built on this
    # host and has no registry digest, so a strict pin uses the tag rather than
    # trying to pull an image that only exists locally.
    monkeypatch.delenv(REGISTRY_ENV, raising=False)
    fake = _FakeRun(digest="")
    monkeypatch.setattr(pinned_images.subprocess, "run", fake)
    assert _pin("graftyvul-targetrepo-local:huginn", strict=True) == "graftyvul-targetrepo-local:huginn"
    assert fake.pulled == []


def test_pin_strict_prefers_local_digest_without_pull(monkeypatch: pytest.MonkeyPatch) -> None:
    # An already-present image (e.g. the running private-ECR self-image) resolves
    # from local RepoDigests -- no pull, which would fail without an in-container
    # registry login.
    fake = _FakeRun(digest="self@sha256:xyz")
    monkeypatch.setattr(pinned_images.subprocess, "run", fake)
    assert _pin("registry/self:0.72.1-workflow-ec2topo", strict=True) == "self@sha256:xyz"
    assert fake.pulled == []


def test_pin_strict_pulls_when_absent_then_returns_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(REGISTRY_ENV, "registry.example/repo")
    fake = _FakeRun(digest="", digest_after_pull="postgres@sha256:abc")
    monkeypatch.setattr(pinned_images.subprocess, "run", fake)
    assert _pin("postgres:16", strict=True) == "postgres@sha256:abc"
    assert fake.pulled == ["postgres:16"]


def test_pin_strict_raises_when_pull_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(REGISTRY_ENV, "registry.example/repo")
    monkeypatch.setattr(pinned_images.subprocess, "run", _FakeRun(pull_ok=False))
    with pytest.raises(RuntimeError, match="cannot pull"):
        _pin("localstack/localstack:3", strict=True)


def test_pin_rejects_a_repo_digest_that_repeats_the_image_id(monkeypatch: pytest.MonkeyPatch) -> None:
    image_id = "sha256:" + "c" * 64
    fake = _FakeRun(digest="graftyvul-targetrepo-local@" + image_id, image_id=image_id)
    monkeypatch.setattr(pinned_images.subprocess, "run", fake)
    assert _pin("graftyvul-targetrepo-local:spring-support-portal", strict=False) == (
        "graftyvul-targetrepo-local:spring-support-portal"
    )
