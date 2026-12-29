from __future__ import annotations

import io
import ipaddress
import json
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from . import bridge, exploit_validators
from .compose import CASE_DOCKERIGNORE, DEFAULT_DOCKERFILE, DMZ, SEGMENT_NETWORKS, SEGMENT_RANGE, cache_mounts
from .config import OFFLINE_ENV, REPO_CONFIGS
from .realizer import BUILD_INPUTS_FILE
from .sidecars.pinned_images import PinnedImages
from .topology import implicit_topology

REPO = "express-ts-sqlite"
TOPOLOGY = implicit_topology(REPO_CONFIGS[REPO])
PINNED = PinnedImages(self_image="self@sha256:aaa", postgres="postgres@sha256:bbb", localstack="localstack@sha256:ccc")
DOWN = ("down", "-v", "--remove-orphans", "--rmi", "local")


def test_run_in_app_keeps_the_image_path(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, ...]] = []
    handle = SimpleNamespace(
        rebuild_when_needed=lambda: calls.append(("rebuild_when_needed",)),
        exec_app=lambda *cmd: calls.append(cmd) or (0, "go version go1.26.2"),
    )
    monkeypatch.setattr(bridge, "_handle", lambda _args: (handle, "handle"))

    result = bridge.op_run_in_app({"handle": "handle", "commands": ["go version"]})

    assert calls == [("rebuild_when_needed",), ("bash", "-c", "go version")]
    assert result["results"] == [{"command": "go version", "exit_code": 0, "output": "go version go1.26.2"}]


class _Compose:
    def __init__(self, up: int | BaseException = 0) -> None:
        self.up = up
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, _project: str, _file: Path, *args: str, timeout: int) -> subprocess.CompletedProcess[str]:
        self.calls.append(args)
        if args[0] == "up" and isinstance(self.up, BaseException):
            raise self.up
        code = self.up if args[0] == "up" and isinstance(self.up, int) else 0
        return subprocess.CompletedProcess(list(args), code, "", "up failed" if code else "")


@pytest.fixture
def run_dirs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    runs = tmp_path / "runs"
    runs.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(runs))
    monkeypatch.setattr(bridge, "case_app_image", lambda _: "")
    monkeypatch.setattr(bridge, "resolve_pinned_images", lambda **_: PINNED)
    monkeypatch.setattr(bridge.subprocess, "run", lambda args, **_: subprocess.CompletedProcess(args, 0, "", ""))
    monkeypatch.delenv(OFFLINE_ENV, raising=False)
    return runs


def _repo(tmp_path: Path, dockerignore: str | None) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    if dockerignore is not None:
        (repo / ".dockerignore").write_text(dockerignore)
    return repo


def _assert_restored(repo: Path, dockerignore: str | None, runs: Path) -> None:
    assert not (repo / DEFAULT_DOCKERFILE).exists()
    if dockerignore is None:
        assert not (repo / ".dockerignore").exists()
    else:
        assert (repo / ".dockerignore").read_text() == dockerignore
    assert list(runs.iterdir()) == []


@pytest.mark.parametrize("dockerignore", ["node_modules\n.git\n", None])
def test_persistent_topology_stays_up_then_cleanup_restores_the_repository(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, run_dirs: Path, dockerignore: str | None
) -> None:
    compose = _Compose()
    monkeypatch.setattr(bridge, "_compose", compose)
    repo = _repo(tmp_path, dockerignore)

    handle = bridge._realize_persistent(TOPOLOGY, str(repo), REPO, "NONCE123")

    assert [call[0] for call in compose.calls] == ["up"]
    assert (repo / ".dockerignore").read_text() == CASE_DOCKERIGNORE
    assert (repo / DEFAULT_DOCKERFILE).exists()
    assert handle.compose_file.exists()

    cleaned = bridge.op_cleanup_topology({"handle": bridge._handle_dict(handle, str(repo))})

    assert cleaned["cleaned"] is True
    assert compose.calls[-1] == DOWN
    _assert_restored(repo, dockerignore, run_dirs)


def test_persistent_topology_pins_its_segment_subnets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, run_dirs: Path
) -> None:
    yaml = pytest.importorskip("yaml")
    monkeypatch.setattr(bridge, "_compose", _Compose())
    repo = _repo(tmp_path, None)

    handle = bridge._realize_persistent(TOPOLOGY, str(repo), REPO, "NONCE123")
    networks = yaml.safe_load(handle.compose_file.read_text())["networks"]
    subnets = [networks[name]["ipam"]["config"][0]["subnet"] for name in SEGMENT_NETWORKS]

    assert len(set(subnets)) == len(SEGMENT_NETWORKS)
    for subnet in subnets:
        assert ipaddress.ip_network(subnet).subnet_of(SEGMENT_RANGE)

    bridge.op_cleanup_topology({"handle": bridge._handle_dict(handle, str(repo))})
    _assert_restored(repo, None, run_dirs)


def test_persistent_topology_records_the_build_inputs_it_started_from(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, run_dirs: Path
) -> None:
    monkeypatch.setattr(bridge, "_compose", _Compose())
    repo = _repo(tmp_path, None)

    handle = bridge._realize_persistent(TOPOLOGY, str(repo), REPO, "NONCE123")

    assert (handle.compose_file.parent / BUILD_INPUTS_FILE).read_text() == handle.build_inputs()


@pytest.mark.parametrize("dockerignore", ["node_modules\n.git\n", None])
@pytest.mark.parametrize(
    ("up", "raised"),
    [(1, RuntimeError), (subprocess.TimeoutExpired(["docker", "compose", "up"], 900), subprocess.TimeoutExpired)],
)
def test_persistent_topology_tears_down_when_up_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    run_dirs: Path,
    dockerignore: str | None,
    up: int | BaseException,
    raised: type[BaseException],
) -> None:
    compose = _Compose(up)
    monkeypatch.setattr(bridge, "_compose", compose)
    repo = _repo(tmp_path, dockerignore)

    with pytest.raises(raised):
        bridge._realize_persistent(TOPOLOGY, str(repo), REPO, "NONCE123")

    assert compose.calls[-1] == DOWN
    _assert_restored(repo, dockerignore, run_dirs)


def test_a_failed_start_ends_with_the_log_of_the_app(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, run_dirs: Path
) -> None:
    def compose(_project: str, _file: Path, *args: str, timeout: int) -> subprocess.CompletedProcess[str]:
        if args[0] == "logs":
            log = "app-1  | NameError\n" if args[-1] == TOPOLOGY.anchor.name else "postgres-1  | ready\n" * 200
            return subprocess.CompletedProcess(list(args), 0, log, "")
        return subprocess.CompletedProcess(list(args), 1 if args[0] == "up" else 0, "", "")

    monkeypatch.setattr(bridge, "_compose", compose)

    with pytest.raises(RuntimeError) as failed:
        bridge._realize_persistent(TOPOLOGY, str(_repo(tmp_path, None)), REPO, "NONCE123")

    assert str(failed.value).endswith("app-1  | NameError\n")


def test_sigterm_tears_the_starting_topology_down(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, run_dirs: Path
) -> None:
    calls: list[tuple[str, ...]] = []

    def compose(_project: str, _file: Path, *args: str, timeout: int) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        os.kill(os.getpid(), signal.SIGTERM)
        return subprocess.CompletedProcess(list(args), 0, "", "")

    monkeypatch.setattr(bridge, "_compose", compose)
    repo = _repo(tmp_path, "node_modules\n")
    request = {
        "op": "realize_topology",
        "args": {"topology": TOPOLOGY.model_dump(mode="json"), "repo": REPO, "repo_path": str(repo)},
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(request)))
    monkeypatch.setattr(sys, "stdout", sys.stdout)
    previous = signal.getsignal(signal.SIGTERM)
    try:
        with pytest.raises(SystemExit) as stopped:
            bridge.main()
    finally:
        signal.signal(signal.SIGTERM, previous)

    assert stopped.value.code == 128 + signal.SIGTERM
    assert [call[0] for call in calls] == ["up", "down"]
    _assert_restored(repo, "node_modules\n", run_dirs)


@pytest.mark.parametrize(
    "failure", [RuntimeError("exec failed"), subprocess.TimeoutExpired(["docker", "compose", "exec"], 60)]
)
def test_realize_tears_down_when_a_baseline_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, run_dirs: Path, failure: BaseException
) -> None:
    compose = _Compose()
    monkeypatch.setattr(bridge, "_compose", compose)

    def fail(*_: object) -> None:
        raise failure

    monkeypatch.setattr(exploit_validators, "record_health_baseline", fail)
    repo = _repo(tmp_path, "node_modules\n")

    with pytest.raises(type(failure)):
        bridge.op_realize_topology(
            {"topology": TOPOLOGY.model_dump(mode="json"), "repo": REPO, "repo_path": str(repo)}
        )

    assert compose.calls[-1] == DOWN
    _assert_restored(repo, "node_modules\n", run_dirs)


def test_a_realize_after_cleanup_shares_no_target_state_with_the_first(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, run_dirs: Path
) -> None:
    """The exploit writer resets the target between attempts with cleanup and a new realize.

    The new realize gets its own compose project and records its baselines in its own app container.
    The two realizes share no named volume except the toolchain caches.
    """
    yaml = pytest.importorskip("yaml")
    monkeypatch.setattr(bridge, "_compose", _Compose())
    baselines: list[tuple[str, str]] = []
    monkeypatch.setattr(exploit_validators, "exec_app_container", lambda handle: handle.project)
    monkeypatch.setattr(
        exploit_validators, "record_health_baseline", lambda _repo, project: baselines.append(("health", project))
    )
    monkeypatch.setattr(
        exploit_validators, "record_secrets_baseline", lambda _repo, project: baselines.append(("secrets", project))
    )
    args = {
        "topology": TOPOLOGY.model_dump(mode="json"),
        "repo": REPO,
        "repo_path": str(_repo(tmp_path, None)),
        "flag": "NONCE123",
    }

    first = bridge.op_realize_topology(args)
    first_services = yaml.safe_load(Path(str(first["compose_file"])).read_text())["services"]
    bridge.op_cleanup_topology({"handle": first})
    second = bridge.op_realize_topology(args)
    second_services = yaml.safe_load(Path(str(second["compose_file"])).read_text())["services"]

    assert first["project"] != second["project"]
    assert baselines == [
        ("health", first["project"]),
        ("secrets", first["project"]),
        ("health", second["project"]),
        ("secrets", second["project"]),
    ]
    volumes = {
        mount.split(":")[0]
        for services in (first_services, second_services)
        for service in services.values()
        for mount in service.get("volumes", [])
    }
    assert volumes == set(cache_mounts())


@pytest.mark.parametrize(("offline_env", "offline"), [("1", True), (None, False)])
def test_persistent_topology_emits_the_offline_compose_only_in_offline_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, run_dirs: Path, offline_env: str | None, offline: bool
) -> None:
    yaml = pytest.importorskip("yaml")
    if offline_env is not None:
        monkeypatch.setenv(OFFLINE_ENV, offline_env)
    monkeypatch.setattr(bridge, "_compose", _Compose())

    handle = bridge._realize_persistent(TOPOLOGY, str(_repo(tmp_path, None)), REPO, "NONCE123")

    doc = yaml.safe_load(handle.compose_file.read_text())
    assert doc["networks"][DMZ].get("internal", False) is offline
    assert (doc["services"]["graftyvul-pg"].get("pull_policy") == "never") is offline


@pytest.mark.parametrize(
    ("repo", "expected"),
    [
        ("microservices-go", [{"path": "feature/feature_test.go", "tests": ["TestFeature"]}]),
        ("spring-support-portal", [{"path": "src/test/java/com/example/supportportal/FeatureTest.java"}]),
    ],
)
def test_probe_threads_expected_tests_into_both_execution_paths(
    monkeypatch: pytest.MonkeyPatch, repo: str, expected: list[dict]
) -> None:
    seen = []
    handle = SimpleNamespace(rebuild_when_needed=lambda **_: None)
    monkeypatch.setattr(bridge, "_topology", lambda args: TOPOLOGY)
    monkeypatch.setattr(bridge, "_handle", lambda args: (handle, "handle"))
    monkeypatch.setattr(bridge, "_probe_dict", lambda probe: {})
    def probe(*args, **kwargs):
        seen.append(kwargs["expected_tests"])
    monkeypatch.setattr(bridge, "probe_handle", probe)
    monkeypatch.setattr(bridge, "_probe_oneshot", probe)
    request = {"repo": repo, "run_tests": True, "expected_tests": expected}
    bridge.op_probe_topology({**request, "handle": "handle"})
    bridge.op_probe_topology({**request, "repo_path": "/repo"})
    assert seen == [expected, expected]


@pytest.mark.parametrize("expected", ["feature_test.go", [{"tests": ["TestFeature"]}], [{"path": "a_test.go", "tests": [1]}]])
def test_probe_refuses_expected_tests_that_do_not_name_files(monkeypatch: pytest.MonkeyPatch, expected: object) -> None:
    monkeypatch.setattr(bridge, "_topology", lambda args: TOPOLOGY)
    with pytest.raises(bridge.BridgeError, match="expected_tests must name accepted test files"):
        bridge.op_probe_topology({"repo": "huginn", "run_tests": True, "expected_tests": expected, "repo_path": "/repo"})


@pytest.mark.parametrize(
    ("run_tests", "want"), [(True, [{"fresh_container": True}]), (False, [{"fresh_container": False}])]
)
def test_probe_asks_for_a_fresh_container_only_when_it_runs_tests(
    monkeypatch: pytest.MonkeyPatch, run_tests: bool, want: list[dict[str, bool]]
) -> None:
    rebuilds: list[dict[str, bool]] = []
    handle = SimpleNamespace(rebuild_when_needed=lambda **kwargs: rebuilds.append(kwargs))
    monkeypatch.setattr(bridge, "_handle", lambda _args: (handle, "handle"))
    monkeypatch.setattr(bridge, "probe_handle", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(bridge, "_probe_dict", lambda _probe: {})

    bridge.op_probe_topology(
        {"handle": "handle", "topology": TOPOLOGY.model_dump(mode="json"), "repo": REPO, "run_tests": run_tests}
    )

    assert rebuilds == want


def test_exploit_validation_threads_the_host_availability_context(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = []
    def validator(stdout, **kwargs):
        seen.append(kwargs["availability_required"])
        return False, "not reproduced"
    monkeypatch.setattr(exploit_validators, "get_exploit_validator", lambda repo: validator)
    for context in [{}, {"availability_required": True}]:
        bridge.op_validate_exploit({"repo": "huginn", "stdout": "no flag", "validation_context": context})
    assert seen == [False, True]
