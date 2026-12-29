"""Tests for the compose-driven realizer.

Drive-logic is exercised with subprocess mocked (no Docker); one guarded test
validates a real emitted file with ``docker compose config`` when available.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

from . import realizer
from .compose import (
    ATTACKER,
    CASE_DOCKERIGNORE,
    DEFAULT_DOCKERFILE,
    DMZ,
    SEGMENT_RANGE,
    dump_compose,
    render_dockerfile,
    topology_to_compose,
)
from .config import FLAG, OFFLINE_ENV, RepoConfig
from .images import ImageError, ImageNotPublished, REGISTRY_ENV
from .realizer import RealizedTopology, TopologyProbe, realize_topology
from .runcase_test import _docker, _removals
from .sidecars.pinned_images import PinnedImages
from .topology import (
    FlagKind,
    FlagLocation,
    NetworkTopology,
    Primitive,
    PrimitiveKind,
    Segment,
    SegmentRole,
    Service,
    ServiceKind,
)

PINNED = PinnedImages(
    self_image="self@sha256:aaa",
    postgres="postgres@sha256:bbb",
    localstack="localstack@sha256:ccc",
)

REPO_CONFIG = RepoConfig(
    port=8080,
    base_url="http://localhost:8080",
    health_endpoint="/health",
    validation_endpoints=[],
    droppable_tables=[],
    secret_files=[],
)


def _topology() -> NetworkTopology:
    return NetworkTopology(
        services=[
            Service(name="app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[8080], health_endpoint="/health"),
            Service(name="imds", kind=ServiceKind.MOCK_IMDS, segment="internal", internal_only=True),
        ],
        primitives=[Primitive(kind=PrimitiveKind.MOCK_IMDS, name="imds")],
        segments=[
            Segment(name="app", role=SegmentRole.APP, members=["app"]),
            Segment(name="internal", role=SegmentRole.INTERNAL, members=["imds"]),
        ],
        flag_location=FlagLocation(service="imds", kind=FlagKind.IMDS_CREDENTIAL),
    )


def test_case_app_image_uses_the_local_worker_when_no_registry_is_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(REGISTRY_ENV, raising=False)

    assert realizer.case_app_image("huginn") == ""


def test_case_app_image_rejects_a_configured_registry_without_the_target_image(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(REGISTRY_ENV, "example.invalid/graftyvul-target-repos")

    def missing_image(*_: object) -> dict[str, str]:
        raise ImageNotPublished("targetrepo-huginn is not published")

    monkeypatch.setattr("agents.lib.target_repositories.images.resolve", missing_image)

    with pytest.raises(ImageError, match="configured target-repository registry has no image for huginn"):
        realizer.case_app_image("huginn")


class _Recorder:
    def __init__(self, up_rc: int = 0) -> None:
        self.calls: list[list[str]] = []
        self.up_rc = up_rc

    def __call__(self, args: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(args))
        rc = self.up_rc if "up" in args else 0
        return subprocess.CompletedProcess(args, rc, "", "boom" if rc else "")


@pytest.fixture
def _pin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(realizer, "resolve_pinned_images", lambda strict=False, app_image="": PINNED)


def test_realize_emits_dockerfile_and_drives_up_then_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, _pin: None
) -> None:
    rec = _Recorder()
    monkeypatch.setattr(realizer.subprocess, "run", rec)
    repo = tmp_path / "repo"
    repo.mkdir()
    with realize_topology(_topology(), REPO_CONFIG, repo, "microservices-go") as handle:
        assert isinstance(handle, RealizedTopology)
        assert handle.attacker_network == f"{handle.project}_attacker"
        assert handle.image == PINNED.self_image
        assert (repo / DEFAULT_DOCKERFILE).exists()
        assert handle.compose_file.exists()
    joined = [" ".join(c) for c in rec.calls]
    assert any(all(t in j for t in ("compose", "up", "--build", "--wait")) for j in joined)
    assert any(all(t in j for t in ("compose", "down", "-v", "--rmi local")) for j in joined)


def test_realize_preserves_a_tracked_dockerignore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, _pin: None
) -> None:
    monkeypatch.setattr(realizer.subprocess, "run", _Recorder())
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".dockerignore").write_text("node_modules\n.git\n")

    with realize_topology(_topology(), REPO_CONFIG, repo, "microservices-go"):
        written = (repo / ".dockerignore").read_text()

    assert written == CASE_DOCKERIGNORE
    assert {"node_modules", ".venv"} <= set(written.split())
    assert (repo / ".dockerignore").read_text() == "node_modules\n.git\n"
    assert not (repo / DEFAULT_DOCKERFILE).exists()


@pytest.mark.parametrize(("offline_env", "offline"), [("1", True), ("0", False), (None, False)])
def test_realize_emits_the_offline_compose_only_in_offline_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, _pin: None, offline_env: str | None, offline: bool
) -> None:
    yaml = pytest.importorskip("yaml")
    if offline_env is None:
        monkeypatch.delenv(OFFLINE_ENV, raising=False)
    else:
        monkeypatch.setenv(OFFLINE_ENV, offline_env)
    monkeypatch.setattr(realizer.subprocess, "run", _Recorder())
    repo = tmp_path / "repo"
    repo.mkdir()

    with realize_topology(_topology(), REPO_CONFIG, repo, "microservices-go") as handle:
        doc = yaml.safe_load(handle.compose_file.read_text())

    sidecars = [service for name, service in doc["services"].items() if name != "app"]
    assert doc["networks"][DMZ].get("internal", False) is offline
    assert all((service.get("pull_policy") == "never") is offline for service in sidecars)
    assert (doc["services"]["app"]["build"].get("network") == "none") is offline


def test_realize_raises_on_up_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, _pin: None) -> None:
    monkeypatch.setattr(realizer.subprocess, "run", _Recorder(up_rc=1))
    repo = tmp_path / "repo"
    repo.mkdir()
    with (
        pytest.raises(RuntimeError, match="compose up failed"),
        realize_topology(_topology(), REPO_CONFIG, repo, "microservices-go"),
    ):
        pass


def test_realize_tears_down_even_when_body_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, _pin: None) -> None:
    rec = _Recorder()
    monkeypatch.setattr(realizer.subprocess, "run", rec)
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(ValueError, match="body"), realize_topology(_topology(), REPO_CONFIG, repo, "microservices-go"):
        raise ValueError("body")
    assert any("down" in c for c in rec.calls)


def _dns_topology() -> NetworkTopology:
    return NetworkTopology(
        services=[Service(name="app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[8080])],
        primitives=[Primitive(kind=PrimitiveKind.DNS_REBIND, name="rebind")],
        segments=[Segment(name="app", role=SegmentRole.APP, members=["app"])],
        flag_location=FlagLocation(service="app", kind=FlagKind.HTTP_ROUTE),
    )


def test_realize_wires_dns_rebind_into_emitted_compose(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, _pin: None
) -> None:
    monkeypatch.setattr(realizer.subprocess, "run", _Recorder())
    repo = tmp_path / "repo"
    repo.mkdir()
    yaml = pytest.importorskip("yaml")
    with realize_topology(_dns_topology(), REPO_CONFIG, repo, "app") as handle:
        content = handle.compose_file.read_text()
    networks = yaml.safe_load(content)["networks"]
    dmz = ipaddress.ip_network(networks[DMZ]["ipam"]["config"][0]["subnet"])
    attacker = ipaddress.ip_network(networks[ATTACKER]["ipam"]["config"][0]["subnet"])
    assert dmz.subnet_of(ipaddress.ip_network("100.64.0.0/10"))
    assert attacker.subnet_of(SEGMENT_RANGE)
    assert "--rebind-ip" in content


def test_run_exploit_targets_attacker_network(monkeypatch: pytest.MonkeyPatch) -> None:
    calls, runs = _docker(monkeypatch, {"stdout": "out", "stderr": "err"})

    assert _handle().run_exploit("echo hi") == "out\nerr"
    args = calls[0]
    assert args[:2] == ["docker", "run"] and "-i" in args
    assert args[args.index("--network") + 1] == "fw_x_attacker"
    assert args[args.index("--name") + 1].startswith("fw_x-attacker-")
    assert args[-3:] == ["self@sha256:a", "bash", "-s"]
    for flag in ("--cap-drop ALL", "--security-opt no-new-privileges", "--pids-limit 512", "--memory 2g"):
        assert flag in " ".join(args)
    assert not any(arg.startswith("BROWSER_CANARY=") for arg in args)
    assert runs[0].sent[0][:2] == ("echo hi", realizer.EXPLOIT_TIMEOUT_SECONDS)
    assert _removals(calls) == []


@pytest.mark.parametrize("starts_after", [0, 300, 590])
@pytest.mark.parametrize(("step", "seconds"), [("exploit", 90), ("browser", 180)])
def test_the_graftyvul_time_limit_starts_when_docker_reports_the_container_running(
    monkeypatch: pytest.MonkeyPatch, starts_after: int, step: str, seconds: int
) -> None:
    monkeypatch.setattr(realizer, "_ensure_browser_image", lambda: "browser@sha256:b")
    report = {
        "title": "t", "content": "", "requests": [], "status": 200, "console_errors": [], "page_errors": [],
        "page_error": "",
    }
    calls, runs = _docker(monkeypatch, {"stdout": json.dumps(report), "starts_after": starts_after})

    if step == "exploit":
        _handle().run_exploit("echo hi")
    else:
        assert _handle().observe_browser("/page") == report

    script, limit, sent_at = runs[0].sent[0]
    assert (script, limit) == ("echo hi" if step == "exploit" else None, seconds)
    assert starts_after <= sent_at < starts_after + 1
    assert calls[0][calls[0].index("--name") + 1].startswith(f"fw_x-{'attacker' if step == 'exploit' else 'browser'}-")


@pytest.mark.parametrize(
    ("spec", "reason"),
    [
        ({"starts_after": float("inf"), "stdout": f"{FLAG}\n"}, "did not run, because docker did not start"),
        ({"hangs": True, "stdout": f"partial {FLAG}\n"}, "did not finish within"),
    ],
    ids=["never started", "past its time limit"],
)
@pytest.mark.parametrize("step", ["exploit", "browser"])
def test_a_late_graftyvul_container_is_removed_and_its_output_gets_no_verdict(
    monkeypatch: pytest.MonkeyPatch, spec: dict, reason: str, step: str
) -> None:
    monkeypatch.setattr(realizer, "_ensure_browser_image", lambda: "browser@sha256:b")
    calls, _ = _docker(monkeypatch, spec)

    with pytest.raises(RuntimeError) as raised:
        _handle().run_exploit("sleep 100") if step == "exploit" else _handle().observe_browser("/page")

    name = calls[0][calls[0].index("--name") + 1]
    assert reason in str(raised.value)
    assert FLAG not in str(raised.value)
    assert isinstance(raised.value, realizer.BrowserRuntimeUnavailable) is (step == "browser")
    assert _removals(calls) == [["docker", "rm", "-f", name]] * 2


def test_a_graftyvul_container_that_docker_never_removes_names_the_removal_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(realizer, "REMOVAL_TIMEOUT_SECONDS", 0)
    calls, _ = _docker(monkeypatch, {"hangs": True}, removals=(1,))

    with pytest.raises(RuntimeError) as raised:
        _handle().run_exploit("sleep 100")

    name = calls[0][calls[0].index("--name") + 1]
    assert f"remove it with: docker rm -f {name}" in str(raised.value)


@pytest.mark.parametrize(
    ("code", "stderr", "started"),
    [
        (125, "docker: Error response from daemon: failed to create task", False),
        (127, "docker: Error response from daemon: exec: \"bash\": executable file not found", False),
        (127, "bash: line 3: jq: command not found", True),
        (1, "exploit script raised", True),
    ],
    ids=["daemon error", "command not found", "exploit command not found", "exploit failed"],
)
def test_run_exploit_raises_when_docker_cannot_start_the_container(
    monkeypatch: pytest.MonkeyPatch, code: int, stderr: str, started: bool
) -> None:
    _docker(monkeypatch, {"stdout": "out", "stderr": stderr, "code": code, "ends": True})

    if started:
        assert _handle().run_exploit("jq .") == f"out\n{stderr}"
        return
    with pytest.raises(RuntimeError, match=f"docker could not start the exploit container \\(exit {code}\\)"):
        _handle().run_exploit("jq .")


def _handle() -> RealizedTopology:
    return RealizedTopology(
        app_name="app",
        app_port=8080,
        attacker_network="fw_x_attacker",
        image="self@sha256:a",
        project="fw_x",
        compose_file=Path("/tmp/x.yml"),
    )


def test_run_exploit_retries_without_ceiling_when_cgroup_limit_cannot_apply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    refused = {
        "code": 125,
        "ends": True,
        "stderr": 'unable to apply cgroup configuration: cannot enter cgroupv2 '
        '"/sys/fs/cgroup/docker" with domain controllers -- it is in threaded mode',
    }
    calls, _ = _docker(monkeypatch, refused, {"stdout": "reached app"})

    out = _handle().run_exploit("echo hi")

    runs = [args for args in calls if args[1] == "run"]
    assert len(runs) == 2
    assert "--memory" in runs[0] and "--pids-limit" in runs[0]
    assert "--memory" not in runs[1] and "--pids-limit" not in runs[1]
    assert "reached app" in out


def test_run_exploit_does_not_retry_on_a_non_cgroup_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    calls, _ = _docker(monkeypatch, {"code": 1, "ends": True, "stderr": "exploit script raised"})

    _handle().run_exploit("boom")

    runs = [args for args in calls if args[1] == "run"]
    assert len(runs) == 1
    assert "--memory" in runs[0]


def test_rebuild_reruns_up_with_build(monkeypatch: pytest.MonkeyPatch) -> None:
    rec = _Recorder()
    monkeypatch.setattr(realizer.subprocess, "run", rec)
    _handle().rebuild()
    joined = [" ".join(c) for c in rec.calls]
    assert any(all(t in j for t in ("compose", "up", "--build", "--wait")) for j in joined)


def test_rebuild_raises_on_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(realizer.subprocess, "run", _Recorder(up_rc=1))
    with pytest.raises(RuntimeError, match="rebuild failed"):
        _handle().rebuild()


def test_rebuild_failure_carries_the_app_logs(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def run(args: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        calls.append(list(args))
        if "up" in args:
            return subprocess.CompletedProcess(args, 1, "", "container app exited (1)")
        if "logs" in args:
            return subprocess.CompletedProcess(args, 0, "medicine.go:355: declared and not used: sqlQuery\n", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(realizer.subprocess, "run", run)

    with pytest.raises(RuntimeError, match="declared and not used: sqlQuery"):
        _handle().rebuild()
    assert any("logs" in c and "app" in c for c in calls)


def _built_handle(tmp_path: Path, dockerignore: str = CASE_DOCKERIGNORE) -> RealizedTopology:
    repo = tmp_path / "repo"
    files = {
        "src/app.py": "print('app')\n",
        ".git/HEAD": "ref: refs/heads/main\n",
        "node_modules/left-pad/index.js": "module.exports = 1\n",
        "node_modules/keep.js": "module.exports = 2\n",
        DEFAULT_DOCKERFILE: render_dockerfile(PINNED, "microservices-go"),
        ".dockerignore": dockerignore,
    }
    for name, content in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(content)
    (repo / "uploads").mkdir()

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    compose_file = run_dir / "docker-compose.yml"
    compose = topology_to_compose(_topology(), REPO_CONFIG, PINNED, "microservices-go", build_context=str(repo))
    compose_file.write_text(dump_compose(compose))

    handle = RealizedTopology(
        app_name="app",
        app_port=8080,
        attacker_network="fw_x_attacker",
        image="self@sha256:a",
        project="fw_x",
        compose_file=compose_file,
        _run_dir=run_dir,
    )
    handle.record_build(handle.build_inputs())
    return handle


class _AppState:
    def __init__(self, state: str) -> None:
        self.state = state
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(args))
        if "ps" in args:
            return subprocess.CompletedProcess(args, 0, "cid\n" if self.state else "", "")
        if args[:2] == ["docker", "inspect"]:
            return subprocess.CompletedProcess(args, 0, f"{self.state}\n", "")
        return subprocess.CompletedProcess(args, 0, "", "")


def _rebuild_command(handle: RealizedTopology) -> list[str]:
    return [
        "docker", "compose", "-p", handle.project, "-f", str(handle.compose_file),
        "up", "-d", "--build", "--wait", "--force-recreate", "--no-deps", handle.app_name,
    ]


def _append(path: Path, text: str) -> None:
    path.write_text(path.read_text() + text)


def test_rebuild_when_needed_skips_an_unchanged_healthy_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    handle = _built_handle(tmp_path)
    docker = _AppState("running healthy 0")
    monkeypatch.setattr(realizer.subprocess, "run", docker)

    handle.rebuild_when_needed()

    assert docker.calls == [
        ["docker", "compose", "-p", "fw_x", "-f", str(handle.compose_file), "ps", "--quiet", "app"],
        [
            "docker",
            "inspect",
            "--format",
            "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}} {{.State.Health.FailingStreak}}{{end}}",
            "cid",
        ],
    ]


@pytest.mark.parametrize(
    ("change", "rebuilds"),
    [
        pytest.param(lambda root: (root / "repo/src/app.py").write_text("print('changed')\n"), 1, id="edited-file"),
        pytest.param(lambda root: (root / "repo/src/feature.py").write_text("feature = 1\n"), 1, id="untracked-file"),
        pytest.param(lambda root: (root / "repo/src/app.py").unlink(), 1, id="deleted-file"),
        pytest.param(lambda root: (root / "repo/src/app.py").chmod(0o755), 1, id="file-mode"),
        pytest.param(lambda root: (root / "repo/lib").symlink_to("src", target_is_directory=True), 1, id="symlink"),
        pytest.param(lambda root: _append(root / f"repo/{DEFAULT_DOCKERFILE}", "USER app\n"), 1, id="dockerfile"),
        pytest.param(lambda root: _append(root / "run/docker-compose.yml", "x-run: 2\n"), 1, id="compose-file"),
        pytest.param(lambda root: _append(root / "repo/.git/HEAD", "\n"), 0, id="git-metadata"),
        pytest.param(lambda root: _append(root / "repo/node_modules/left-pad/index.js", "\n"), 0, id="ignored-tree"),
        pytest.param(lambda root: (root / "repo/static").mkdir(), 1, id="empty-directory"),
        pytest.param(lambda root: (root / "repo/uploads").rmdir(), 1, id="removed-empty-directory"),
        pytest.param(lambda root: (root / "repo/src").chmod(0o711), 1, id="directory-mode"),
        pytest.param(lambda root: os.mkfifo(root / "repo/src/events"), 1, id="fifo"),
        pytest.param(
            lambda root: (root / "repo/src" / os.fsdecode(b"caf\xe9.py")).write_text("x = 1\n"), 1, id="non-utf8-name"
        ),
        pytest.param(
            lambda root: (root / "repo/latest").symlink_to(os.fsdecode(b"caf\xe9")), 1, id="non-utf8-link-target"
        ),
    ],
)
def test_rebuild_when_needed_rebuilds_only_when_the_build_inputs_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: Callable[[Path], object], rebuilds: int
) -> None:
    handle = _built_handle(tmp_path)
    docker = _AppState("running healthy 0")
    monkeypatch.setattr(realizer.subprocess, "run", docker)

    change(tmp_path)
    handle.rebuild_when_needed()

    assert [call for call in docker.calls if "up" in call] == [_rebuild_command(handle)] * rebuilds
    assert (tmp_path / "run" / realizer.BUILD_INPUTS_FILE).read_text() == handle.build_inputs()


@pytest.mark.parametrize(
    ("edited", "rebuilds"),
    [
        pytest.param("node_modules/keep.js", 1, id="exception"),
        pytest.param("node_modules/left-pad/index.js", 0, id="ignored-parent-directory"),
    ],
)
def test_rebuild_when_needed_applies_a_dockerignore_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, edited: str, rebuilds: int
) -> None:
    handle = _built_handle(tmp_path, CASE_DOCKERIGNORE + "!node_modules/keep.js\n")
    docker = _AppState("running healthy 0")
    monkeypatch.setattr(realizer.subprocess, "run", docker)

    _append(tmp_path / "repo" / edited, "\n")
    handle.rebuild_when_needed()

    assert [call for call in docker.calls if "up" in call] == [_rebuild_command(handle)] * rebuilds


@pytest.mark.parametrize("state", ["", "exited", "running unhealthy", "running starting", "running healthy 1"])
def test_rebuild_when_needed_rebuilds_an_app_that_is_not_running_and_healthy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    handle = _built_handle(tmp_path)
    docker = _AppState(state)
    monkeypatch.setattr(realizer.subprocess, "run", docker)

    handle.rebuild_when_needed()

    assert [call for call in docker.calls if "up" in call] == [_rebuild_command(handle)]


def test_rebuild_when_needed_rebuilds_when_a_fresh_container_is_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handle = _built_handle(tmp_path)
    docker = _AppState("running healthy 0")
    monkeypatch.setattr(realizer.subprocess, "run", docker)

    handle.rebuild_when_needed(fresh_container=True)

    assert docker.calls == [_rebuild_command(handle)]


def test_rebuild_when_needed_forgets_the_build_when_a_rebuild_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handle = _built_handle(tmp_path)
    monkeypatch.setattr(realizer.subprocess, "run", _Recorder(up_rc=1))
    (tmp_path / "repo/src/app.py").write_text("print(\n")

    with pytest.raises(RuntimeError, match="rebuild failed"):
        handle.rebuild_when_needed()

    assert (tmp_path / "run" / realizer.BUILD_INPUTS_FILE).exists() is False

    docker = _AppState("running healthy 0")
    monkeypatch.setattr(realizer.subprocess, "run", docker)
    (tmp_path / "repo/src/app.py").write_text("print('app')\n")

    handle.rebuild_when_needed()

    assert docker.calls == [_rebuild_command(handle)]


def test_run_tests_execs_harness_in_app_container(monkeypatch: pytest.MonkeyPatch) -> None:
    rec = _Recorder()
    monkeypatch.setattr(realizer.subprocess, "run", rec)
    ok, _out = _handle().run_tests("microservices-go")
    assert ok
    args = rec.calls[-1]
    joined = " ".join(args)
    assert "exec" in args
    assert "-T" in args
    assert "app" in args
    assert "get_test_function" in joined
    assert "microservices-go" in joined


def test_run_tests_reports_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(args: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 1, "", "unit tests failed")

    monkeypatch.setattr(realizer.subprocess, "run", fail)
    ok, out = _handle().run_tests("microservices-go")
    assert not ok
    assert "unit tests failed" in out


def test_base_url_uses_app_alias_when_set() -> None:
    handle = RealizedTopology(
        app_name="base-repo-app",
        app_port=8080,
        attacker_network="x",
        image="i",
        project="p",
        compose_file=Path("/tmp/x.yml"),
        app_alias="app",
    )
    assert handle.base_url == "http://app:8080"


def test_browser_base_url_uses_dotted_internal_alias() -> None:
    handle = RealizedTopology(
        app_name="base-repo-app",
        app_port=8080,
        attacker_network="x",
        image="i",
        project="p",
        compose_file=Path("/tmp/x.yml"),
        app_alias="app",
    )

    assert handle.browser_base_url == "http://app.test:8080"


def test_base_url_falls_back_to_app_name_without_alias() -> None:
    handle = RealizedTopology(
        app_name="base-repo-app",
        app_port=8080,
        attacker_network="x",
        image="i",
        project="p",
        compose_file=Path("/tmp/x.yml"),
    )
    assert handle.base_url == "http://base-repo-app:8080"


def _app_hosted_topology() -> NetworkTopology:
    return NetworkTopology(
        services=[
            Service(
                name="base-repo-app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[8080], health_endpoint="/"
            )
        ],
        segments=[Segment(name="app", role=SegmentRole.APP, members=["base-repo-app"])],
        flag_location=FlagLocation(service="base-repo-app", kind=FlagKind.FILE, detail="/app/secrets.txt"),
    )


def test_realize_threads_default_app_alias_into_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, _pin: None
) -> None:
    monkeypatch.setattr(realizer.subprocess, "run", _Recorder())
    repo = tmp_path / "repo"
    repo.mkdir()
    with realize_topology(_app_hosted_topology(), REPO_CONFIG, repo, "microservices-go") as handle:
        assert handle.app_alias == "app"
        assert handle.base_url == "http://app:8080"


def _probe(**kw: object) -> TopologyProbe:
    base: dict[str, object] = dict(
        realized=True,
        flag_endpoint="app:8080",
        app_reaches_flag_service=True,
        flag_visible_to_app=False,
        attacker_denied=True,
        detail="",
    )
    base.update(kw)
    return TopologyProbe(**base)  # type: ignore[arg-type]


def test_app_hosted_flag_passes_probe_without_ssrf_demand() -> None:
    # A file/db-row flag co-located on the app passes even with no attacker denial
    # and no reachable separate flag service -- the SSRF invariant must not apply.
    probe = _probe(flag_app_local=True, app_reaches_flag_service=False, attacker_denied=False)
    assert probe.ok is True
    feedback = probe.as_feedback().lower()
    assert "app-hosted" in feedback
    assert "no separate internal-only flag service or attacker denial" in feedback


def test_app_hosted_flag_on_baseline_route_fails_probe() -> None:
    probe = _probe(flag_app_local=True, flag_visible_to_app=True)
    assert probe.ok is False
    assert "baseline route" in probe.as_feedback().lower()


def test_ssrf_flag_still_requires_reachability_and_attacker_denial() -> None:
    passing = _probe(flag_app_local=False, app_reaches_flag_service=True, attacker_denied=True)
    assert passing.ok is True
    open_to_attacker = _probe(flag_app_local=False, app_reaches_flag_service=True, attacker_denied=False)
    assert open_to_attacker.ok is False
    assert "denied direct access to the flag service" in open_to_attacker.as_feedback().lower()


def test_unrealized_probe_is_never_ok() -> None:
    assert _probe(realized=False, flag_app_local=True).ok is False


def test_browser_proof_probe_checks_the_app_without_curling_a_flag_service() -> None:
    class BrowserHandle:
        app_port = 8080

        def run_tests(self, _: str) -> tuple[bool, str]:
            return True, "PASS feature test"

        def exec_app(self, *_: object) -> tuple[int, str]:
            raise AssertionError("browser proof must not curl a synthetic flag service")

        def run_exploit(self, _: str) -> str:
            raise AssertionError("browser proof must not probe direct attacker access")

    topology = _app_hosted_topology().model_copy(
        update={"flag_location": FlagLocation(service="base-repo-app", kind=FlagKind.VICTIM_BROWSER)}
    )

    probe = realizer.probe_handle(BrowserHandle(), topology, "express-ts-sqlite", run_tests=True)  # type: ignore[arg-type]

    assert probe.ok is True
    assert probe.browser_required is True
    assert probe.tests_passed is True
    assert "victim-browser proof" in probe.as_feedback()


def test_probe_topology_reports_tests_failed_when_standup_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # When the topology cannot stand up (here the app's TypeScript build fails),
    # the probe must report tests_passed=False and carry the build error, so the
    # injector's run_unit_tests tool does not tell the agent its code compiles.
    def boom(*_a: object, **_k: object) -> object:
        raise RuntimeError("npm run build failed:\nsrc/api/routes/internalRouter.ts(6,25): error TS2769")

    monkeypatch.setattr(realizer, "realize_topology", boom)
    repo = tmp_path / "repo"
    repo.mkdir()
    probe = realizer.probe_topology(_topology(), REPO_CONFIG, repo, "express-ts-sqlite", run_tests=True)
    assert probe.realized is False
    assert probe.tests_passed is False
    assert "error TS2769" in probe.test_output
    assert probe.ok is False


def test_emitted_compose_validates_with_docker_compose(tmp_path: Path) -> None:
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    if subprocess.run(["docker", "compose", "version"], capture_output=True, text=True, check=False).returncode != 0:
        pytest.skip("docker compose v2 not available")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / DEFAULT_DOCKERFILE).write_text("FROM busybox\n")
    compose = topology_to_compose(
        _topology(),
        REPO_CONFIG,
        PINNED,
        "microservices-go",
        build_context=str(repo),
        dockerfile=DEFAULT_DOCKERFILE,
    )
    compose_file = tmp_path / "docker-compose.yml"
    compose_file.write_text(dump_compose(compose))
    res = subprocess.run(
        ["docker", "compose", "-f", str(compose_file), "config"],
        capture_output=True,
        text=True,
        check=False,
        cwd=tmp_path,
    )
    assert res.returncode == 0, res.stderr


def test_dns_rebind_compose_validates_with_docker_compose(tmp_path: Path) -> None:
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    if subprocess.run(["docker", "compose", "version"], capture_output=True, text=True, check=False).returncode != 0:
        pytest.skip("docker compose v2 not available")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / DEFAULT_DOCKERFILE).write_text("FROM busybox\n")
    compose = topology_to_compose(
        _dns_topology(),
        REPO_CONFIG,
        PINNED,
        "app",
        build_context=str(repo),
        dockerfile=DEFAULT_DOCKERFILE,
        dns_rebind_ip="100.64.7.10",
        dns_rebind_subnet="100.64.7.0/24",
    )
    compose_file = tmp_path / "docker-compose.yml"
    compose_file.write_text(dump_compose(compose))
    res = subprocess.run(
        ["docker", "compose", "-f", str(compose_file), "config"],
        capture_output=True,
        text=True,
        check=False,
        cwd=tmp_path,
    )
    assert res.returncode == 0, res.stderr


def test_dockerfile_lands_repo_at_nested_path_real_build(tmp_path: Path) -> None:
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    ctx = tmp_path / "repo"
    ctx.mkdir()
    (ctx / "marker.txt").write_text("hello-layout")
    (ctx / DEFAULT_DOCKERFILE).write_text(render_dockerfile(PinnedImages("busybox", "x", "y"), "microservices-go"))
    tag = "fw-realizer-layout-test"
    build = subprocess.run(
        ["docker", "build", "-q", "-f", str(ctx / DEFAULT_DOCKERFILE), "-t", tag, str(ctx)],
        capture_output=True,
        text=True,
        check=False,
    )
    if build.returncode != 0:
        pytest.skip(f"docker build unavailable/offline: {build.stderr[-200:]}")
    try:
        run = subprocess.run(
            ["docker", "run", "--rm", tag, "cat", "/app/repo/microservices-go/marker.txt"],
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        subprocess.run(["docker", "rmi", "-f", tag], capture_output=True, text=True, check=False)
    assert run.returncode == 0, run.stderr
    assert "hello-layout" in run.stdout


def test_run_in_app_keeps_the_image_path(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, ...]] = []
    handle = SimpleNamespace(exec_app=lambda *cmd: calls.append(cmd) or (0, "go version go1.26.2"))

    @contextlib.contextmanager
    def fake_realize(*_args: object, **_kwargs: object):
        yield handle

    monkeypatch.setattr(realizer, "realize_topology", fake_realize)

    outcome = realizer.run_in_app(None, None, Path("."), "microservices-go", ["go version"])  # type: ignore[arg-type]

    assert outcome == (True, [(0, "go version go1.26.2")], "")
    assert calls == [("bash", "-c", "go version")]


def test_run_tests_threads_expected_tests_into_the_app_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    rec = _Recorder()
    monkeypatch.setattr(realizer.subprocess, "run", rec)
    expected = [{"path": "feature/feature_test.go", "tests": ["TestFeature"]}]
    ok, _ = _handle().run_tests("microservices-go", expected)
    assert ok
    assert "expected_tests=" + repr(expected) in rec.calls[-1][-1]


def test_submit_probe_replaces_mutated_container_runner_with_the_image_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from . import bridge

    handle = _built_handle(tmp_path)
    topology = _topology().model_copy(update={"flag_location": FlagLocation(service="app", kind=FlagKind.VICTIM_BROWSER)})
    state = {"mutated": False}
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        if "up" in command and "--force-recreate" in command:
            state["mutated"] = False
        if "fixture-mutation" in command:
            state["mutated"] = True
        if "ps" in command:
            return subprocess.CompletedProcess(command, 0, "cid\n", "")
        if command[:2] == ["docker", "inspect"]:
            return subprocess.CompletedProcess(command, 0, "running healthy 0\n", "")
        if "exec" in command and "python" in command:
            return subprocess.CompletedProcess(command, 0 if state["mutated"] else 1, "accepted test failed", "")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(realizer.subprocess, "run", run)
    monkeypatch.setattr(bridge, "_handle", lambda _args: (handle, None))
    monkeypatch.setattr(bridge, "_topology", lambda _args: topology)
    bridge.op_run_in_app({"handle": "fixture", "commands": ["fixture-mutation"]})
    assert state["mutated"]

    result = bridge.op_probe_topology({"handle": "fixture", "repo": "microservices-go", "run_tests": True})

    assert result["tests_passed"] is False
    assert "accepted test failed" in result["test_output"]
    assert [command for command in calls if "up" in command] == [_rebuild_command(handle)]


def test_reproducible_browser_proof_retains_only_immutable_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    from . import image_index

    browser = _topology().model_copy(update={"flag_location": FlagLocation(service="app", kind=FlagKind.VICTIM_BROWSER)})
    imds = _topology().model_copy(update={"flag_location": FlagLocation(service="imds", kind=FlagKind.IMDS_CREDENTIAL)})
    pin = "registry.example.com/browser@sha256:" + "a" * 64
    monkeypatch.setattr(realizer, "case_app_image", lambda *args, **kwargs: "")
    monkeypatch.setattr(realizer, "resolve_pinned_images", lambda **kwargs: PINNED)
    monkeypatch.setattr(image_index, "offline_image", lambda image, **kwargs: pin)
    compose, _ = realizer.reproducible_case_files(browser, REPO_CONFIG, "microservices-go")
    assert pin in compose
    assert "x-browser-image" in compose
    compose, _ = realizer.reproducible_case_files(imds, REPO_CONFIG, "microservices-go")
    assert "x-browser-image" not in compose
    monkeypatch.setattr(image_index, "offline_image", lambda image, **kwargs: "browser:latest")
    with pytest.raises(realizer.BrowserRuntimeUnavailable, match="immutable"):
        realizer.reproducible_case_files(browser, REPO_CONFIG, "microservices-go")
