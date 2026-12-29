from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from . import bridge, realizer
from .config import OFFLINE_ENV, REPO_CONFIGS, browser_canary_for
from .realizer import RealizedTopology
from .topology import implicit_topology

REPORT = {
    "title": "page",
    "content": "<html></html>",
    "requests": ["http://app:8080/page"],
    "navigation_url": "http://app:8080/page",
    "status": 200,
    "console_errors": [],
    "page_errors": [],
    "page_error": "",
}


@pytest.fixture(autouse=True)
def configured_browser_image(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(realizer, "BROWSER_IMAGE", "graftyvul-browser-test:latest")
    monkeypatch.delenv(realizer.BROWSER_BUILD_CONTEXT_ENV, raising=False)
    monkeypatch.delenv(OFFLINE_ENV, raising=False)


def _handle() -> RealizedTopology:
    return RealizedTopology(
        app_name="app",
        app_port=8080,
        attacker_network="fw_test_attacker",
        image="self@sha256:abc",
        project="fw_test",
        compose_file=Path("/tmp/browser-observation-compose.yml"),
        browser_canary="victim-secret",
    )


def _bridge_handle() -> dict[str, object]:
    return {
        "app_name": "app",
        "app_port": 8080,
        "attacker_network": "fw_test_attacker",
        "image": "self@sha256:abc",
        "project": "fw_test",
        "compose_file": "/tmp/browser-observation-compose.yml",
        "browser_canary": "victim-secret",
    }


class _Docker:
    def __init__(self, *, cached: bool = True, pull_error: str = "", run_code: int = 0, output: str | None = None):
        self.cached = cached
        self.pull_error = pull_error
        self.run_code = run_code
        self.output = json.dumps(REPORT) if output is None else output
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        self.calls.append(args)
        if args[:3] == ["docker", "image", "inspect"]:
            return subprocess.CompletedProcess(args, 0 if self.cached else 1, "", "No such image")
        if args[:2] == ["docker", "pull"]:
            if not self.pull_error:
                self.cached = True
            return subprocess.CompletedProcess(args, 1 if self.pull_error else 0, "", self.pull_error)
        if args[:2] == ["docker", "build"]:
            if not self.pull_error:
                self.cached = True
            return subprocess.CompletedProcess(args, 1 if self.pull_error else 0, "", self.pull_error)
        if args[:2] == ["docker", "run"]:
            return subprocess.CompletedProcess(args, self.run_code, self.output, "No such image" if self.run_code else "")
        raise AssertionError(args)

    def popen(self, args: list[str], **_: object) -> SimpleNamespace:
        done = self(args)
        return SimpleNamespace(
            args=args,
            returncode=done.returncode,
            poll=lambda: done.returncode,
            communicate=lambda *_args, **_kwargs: (done.stdout, done.stderr),
        )

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(realizer.subprocess, "run", self)
        monkeypatch.setattr(realizer.subprocess, "Popen", self.popen)


def test_browser_pulls_missing_image_before_starting_victim(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = _Docker(cached=False)
    docker.install(monkeypatch)

    assert _handle().observe_browser("page") == REPORT
    assert docker.calls[0][:3] == ["docker", "image", "inspect"]
    assert docker.calls[0][-1] == realizer.BROWSER_IMAGE
    assert docker.calls[1] == ["docker", "pull", realizer.BROWSER_IMAGE]
    assert docker.calls[2][:3] == ["docker", "image", "inspect"]
    assert docker.calls[3][:2] == ["docker", "run"]


def test_browser_uses_cached_image_without_pull(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = _Docker()
    docker.install(monkeypatch)

    handle = _handle()
    assert handle.base_url == "http://app:8080"
    assert handle.observe_browser("/page") == REPORT
    assert len(docker.calls) == 2
    assert docker.calls[0] == [
        "docker",
        "image",
        "inspect",
        "--format",
        realizer.BROWSER_IMAGE_DIGEST_FORMAT,
        realizer.BROWSER_IMAGE,
    ]
    command = docker.calls[-1]
    assert "VICTIM_URL=http://app.test:8080/page" in command
    assert "--init" not in command
    assert ["--cap-drop", "ALL"] == command[command.index("--cap-drop") : command.index("--cap-drop") + 2]
    assert ["--security-opt", "no-new-privileges"] == command[
        command.index("--security-opt") : command.index("--security-opt") + 2
    ]


def test_browser_uses_dotted_internal_app_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = _Docker()
    docker.install(monkeypatch)

    _handle().observe_browser("/page")

    assert "VICTIM_URL=http://app.test:8080/page" in docker.calls[-1]


def test_browser_builds_the_local_runtime_when_requested(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = _Docker(cached=False)
    docker.install(monkeypatch)
    monkeypatch.setenv(realizer.BROWSER_BUILD_CONTEXT_ENV, "/workspace/graftyvul")

    assert _handle().observe_browser("/page") == REPORT
    assert docker.calls[1] == [
        "docker",
        "build",
        "--target",
        "casepipeline-browser",
        "--tag",
        realizer.BROWSER_IMAGE,
        "--file",
        "/workspace/graftyvul/Dockerfile",
        "/workspace/graftyvul",
    ]


@pytest.mark.parametrize("build_context", ["", "/workspace/graftyvul"])
def test_offline_browser_check_never_builds_or_pulls_a_missing_image(
    monkeypatch: pytest.MonkeyPatch, build_context: str
) -> None:
    docker = _Docker(cached=False)
    docker.install(monkeypatch)
    monkeypatch.setenv(OFFLINE_ENV, "1")
    monkeypatch.setenv(realizer.BROWSER_BUILD_CONTEXT_ENV, build_context)

    with pytest.raises(realizer.BrowserRuntimeUnavailable) as raised:
        _handle().observe_browser("/page")

    assert realizer.BROWSER_IMAGE in str(raised.value)
    assert "make docker-case-pipeline-browser" in str(raised.value)
    assert [call[:3] for call in docker.calls] == [["docker", "image", "inspect"]]


def test_offline_browser_check_uses_a_local_image(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = _Docker()
    docker.install(monkeypatch)
    monkeypatch.setenv(OFFLINE_ENV, "1")

    assert _handle().observe_browser("/page") == REPORT
    assert [call[:2] for call in docker.calls] == [["docker", "image"], ["docker", "run"]]


def test_browser_requires_a_configured_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(realizer, "BROWSER_IMAGE", "")
    monkeypatch.delenv(realizer.BROWSER_IMAGE_ENV, raising=False)

    with pytest.raises(RuntimeError, match=realizer.BROWSER_IMAGE_ENV):
        _handle().observe_browser("/page")


def test_browser_pull_failure_is_visible(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = _Docker(cached=False, pull_error="manifest unknown")
    docker.install(monkeypatch)

    with pytest.raises(RuntimeError, match="victim browser.*manifest unknown"):
        _handle().observe_browser("/page")


def test_browser_container_failure_is_visible(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = _Docker(run_code=125)
    docker.install(monkeypatch)

    with pytest.raises(RuntimeError, match="victim browser.*No such image"):
        _handle().observe_browser("/page")


def test_bridge_observation_checks_the_app_before_loading_the_page(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(RealizedTopology, "rebuild_when_needed", lambda _: calls.append("rebuild_when_needed"))
    monkeypatch.setattr(RealizedTopology, "observe_browser", lambda _, path: calls.append(path) or REPORT)

    observed = bridge.op_observe_browser({"handle": _bridge_handle(), "path": "/preview"})

    assert calls == ["rebuild_when_needed", "/preview"]
    assert observed["outcome"] == "observed"


def test_bridge_exposes_the_browser_observation_operation() -> None:
    assert bridge._OPS["observe_browser"] is bridge.op_observe_browser


def test_bridge_observation_reports_an_app_rebuild_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_rebuild(_: RealizedTopology) -> None:
        raise RuntimeError("compile failed")

    monkeypatch.setattr(RealizedTopology, "rebuild_when_needed", fail_rebuild)

    observed = bridge.op_observe_browser({"handle": _bridge_handle(), "path": "/preview"})

    assert observed["outcome"] == "app_unavailable"
    assert observed["message"] == "compile failed"


def test_bridge_does_not_claim_execution_for_a_reflected_browser_marker() -> None:
    marker = browser_canary_for("run-secret")
    report = bridge._browser_observation_report(
        {"title": "Diagrams", "content": f"&lt;script&gt;document.title={marker}&lt;/script&gt;", "requests": []},
        marker,
    )

    assert report["executed"] is False


@pytest.mark.parametrize(
    ("bodies", "executed"),
    [
        (["session_secret=victim-secret"], True),
        (["c=c2Vzc2lvbl9zZWNyZXQ9dmljdGltLXNlY3JldA=="], False),
        ([], False),
    ],
)
def test_bridge_looks_for_the_browser_marker_in_request_bodies(bodies: list[str], executed: bool) -> None:
    report = bridge._browser_observation_report(
        {"title": "Diagrams", "content": "", "requests": ["http://attacker.test/c"], "request_bodies": bodies},
        "victim-secret",
    )

    assert report["executed"] is executed


def test_bridge_observation_exposes_secret_safe_browser_errors() -> None:
    secret = "browser-secret"

    report = bridge._browser_observation_report(
        {
            "title": "Diagrams",
            "content": "",
            "requests": [],
            "console_errors": [f"ReferenceError: {secret} is not defined"],
            "page_errors": ["SyntaxError: unexpected token"],
        },
        secret,
    )

    assert report["console_errors"] == ["ReferenceError: [redacted] is not defined"]
    assert report["page_errors"] == ["SyntaxError: unexpected token"]
    assert report["console_error_categories"] == ["javascript_runtime", "syntax"]


@pytest.mark.parametrize(
    "output",
    [
        "",
        "not json",
        "null",
        "{}",
        json.dumps({"error": "Chromium failed"}),
        json.dumps({**REPORT, "request_bodies": "c=1"}),
        json.dumps({**REPORT, "request_bodies": [{"c": 1}]}),
        json.dumps({**REPORT, "failed_requests": "http://attacker.test/c"}),
        json.dumps({**REPORT, "failed_requests": ["http://attacker.test/c"]}),
    ],
)
def test_browser_rejects_invalid_reports(monkeypatch: pytest.MonkeyPatch, output: str) -> None:
    _Docker(output=output).install(monkeypatch)

    with pytest.raises(RuntimeError, match="victim browser"):
        _handle().observe_browser("/page")


def test_browser_driver_uses_domcontentloaded() -> None:
    assert "waitUntil: 'domcontentloaded'" in realizer._VICTIM_DRIVER
    assert "waitUntil: 'networkidle2'" not in realizer._VICTIM_DRIVER


def test_browser_driver_normalizes_the_navigation_url() -> None:
    assert "const navigationUrl = new URL(url).href;" in realizer._VICTIM_DRIVER
    assert "page.goto(navigationUrl" in realizer._VICTIM_DRIVER


def test_browser_driver_bypasses_csp_for_the_disposable_victim() -> None:
    assert "await page.setBypassCSP(true);" in realizer._VICTIM_DRIVER


@pytest.mark.parametrize(
    "recorded",
    [
        "page.on('requestfailed'",
        "resource_type: r.resourceType()",
        "failure: failure ? failure.errorText : ''",
        "if (r.hasPostData()) bodies.push(r.fetchPostData()",
        "out.request_bodies = (await Promise.all(bodies))",
    ],
)
def test_browser_driver_reports_failed_requests_and_request_bodies(recorded: str) -> None:
    assert recorded in realizer._VICTIM_DRIVER


def test_browser_driver_ignores_only_the_initial_main_frame_navigation() -> None:
    assert (
        "r.isNavigationRequest() && r.frame() === page.mainFrame() && r.url() === navigationUrl"
        in realizer._VICTIM_DRIVER
    )
    assert "navigation_url" in realizer._VICTIM_DRIVER


def test_persistent_topology_keeps_the_browser_marker(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config = REPO_CONFIGS["express-ts-sqlite"]
    topology = implicit_topology(config)
    flag = "NU11IFI3D-browser-marker-test"

    monkeypatch.setattr(bridge, "case_app_image", lambda _: "")
    monkeypatch.setattr(bridge, "resolve_pinned_images", lambda **_: SimpleNamespace(self_image="app:latest"))
    monkeypatch.setattr(bridge, "render_dockerfile", lambda *_: "FROM scratch\n")
    monkeypatch.setattr(bridge, "topology_to_compose", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(bridge, "dump_compose", lambda _: "services: {}\n")
    monkeypatch.setattr(RealizedTopology, "build_inputs", lambda _: "")
    monkeypatch.setattr(
        bridge,
        "_compose",
        lambda *_args, **_kwargs: subprocess.CompletedProcess([], 0, "", ""),
    )
    monkeypatch.setattr(
        bridge.subprocess,
        "run",
        lambda args, **_kwargs: subprocess.CompletedProcess(args, 0, "", ""),
    )

    handle = bridge._realize_persistent(topology, str(tmp_path), "express-ts-sqlite", flag)

    assert handle.browser_canary == browser_canary_for(flag)
