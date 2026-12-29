"""Unit tests for the pure compose emitter (no Docker)."""

from __future__ import annotations

import ipaddress
import json
import os
import random
import subprocess
import sys
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from .compose import (
    _pg_ready_probe,
    ATTACKER,
    CACHE_ENV,
    CACHE_MOUNTS,
    CACHE_SUFFIX_ENV,
    CASE_DOCKERIGNORE,
    CLOUD_BUCKET,
    CLOUD_OBJECT_KEY,
    CLOUD_SECRET_NAME,
    CPUS_ENV,
    DMZ,
    IMAGE_DEPENDENCY_ENV,
    INTERNAL,
    MEM_LIMIT_ENV,
    OFFLINE_APP_ENV,
    PG_SERVICE,
    PIDS_LIMIT_ENV,
    SEED_SCRIPT,
    SEGMENT_NETWORKS,
    SEGMENT_RANGE,
    UNSAFE_SHARED_CACHES,
    apply_service_limits,
    cache_mounts,
    dns_rebind_addresses,
    emit_artifacts,
    render_case_files,
    render_dockerfile,
    segment_subnets,
    topology_to_compose,
)
from .config import OFFLINE_ENV, SETUP_DONE_MARKER, RepoConfig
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
    self_image="graftyvul@sha256:aaa",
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
            Service(name="intapi", kind=ServiceKind.MOCK_INTERNAL_API, segment="internal", internal_only=True),
            Service(name="cloud", kind=ServiceKind.CLOUD_API, segment="internal", internal_only=True),
        ],
        primitives=[
            Primitive(kind=PrimitiveKind.MOCK_IMDS, name="imds"),
            Primitive(kind=PrimitiveKind.INTERNAL_SERVICE, name="intapi"),
            Primitive(kind=PrimitiveKind.CLOUD_API, name="cloud"),
        ],
        segments=[
            Segment(name="app", role=SegmentRole.APP, members=["app"]),
            Segment(name="internal", role=SegmentRole.INTERNAL, members=["imds", "intapi", "cloud"]),
        ],
        flag_location=FlagLocation(service="cloud", kind=FlagKind.HTTP_ROUTE, detail="secretsmanager"),
    )


def _compose():
    return topology_to_compose(_topology(), REPO_CONFIG, PINNED, "microservices-go", flag="NONCE123")


def test_untrusted_services_receive_no_host_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN",
        "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "CODEARTIFACT_AUTH_TOKEN",
    ):
        monkeypatch.setenv(name, "host-secret-sentinel")

    doc = _compose()

    assert "host-secret-sentinel" not in json.dumps(doc)
    for service in doc["services"].values():
        env = service.get("environment", {})
        assert env.get("AWS_ACCESS_KEY_ID") in (None, "test")
        assert env.get("AWS_SECRET_ACCESS_KEY") in (None, "test")
        assert "AWS_SESSION_TOKEN" not in env
        assert "AWS_CONTAINER_CREDENTIALS_FULL_URI" not in env
        assert "AWS_CONTAINER_AUTHORIZATION_TOKEN" not in env
        assert "AWS_WEB_IDENTITY_TOKEN_FILE" not in env
        assert "AWS_ROLE_ARN" not in env
        assert "CODEARTIFACT_AUTH_TOKEN" not in env
        assert "network_mode" not in service
        assert "privileged" not in service
        assert all("docker.sock" not in volume for volume in service.get("volumes", []))
    assert ".git" in CASE_DOCKERIGNORE.splitlines()
    assert "**/.git" in CASE_DOCKERIGNORE.splitlines()


def test_flag_service_without_primitive_is_still_realized():
    """A flag-holding mock service declared WITHOUT a matching primitive must
    still be stood up on its declared port (regression: the phantom-internal-api
    failure where the SSRF target never existed)."""
    topo = NetworkTopology(
        services=[
            Service(name="app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[8000], health_endpoint="/health"),
            Service(
                name="internal-api",
                kind=ServiceKind.MOCK_INTERNAL_API,
                segment="internal",
                internal_only=True,
                ports=[8080],
            ),
        ],
        primitives=[],
        segments=[
            Segment(name="attacker", role=SegmentRole.ATTACKER),
            Segment(name="app", role=SegmentRole.APP, members=["app"]),
            Segment(name="internal", role=SegmentRole.INTERNAL, members=["internal-api"]),
        ],
        flag_location=FlagLocation(service="internal-api", kind=FlagKind.HTTP_ROUTE, detail="GET /secrets"),
    )
    doc = topology_to_compose(topo, REPO_CONFIG, PINNED, "microservices-go", flag="NONCE123")
    assert "internal-api" in doc["services"]
    svc = doc["services"]["internal-api"]
    assert "networks" in svc
    assert INTERNAL in svc["networks"]
    assert "8080" in svc.get("command", [])


def test_null_host_alias_app_reachable_by_default_alias_on_every_segment():
    """A null anchor ``host_alias`` must still expose the app as ``app`` (the name
    the exploit writer targets) on every segment, including the attacker network,
    so the sibling exploit container resolves it by DNS instead of hardcoding an IP."""
    topo = NetworkTopology(
        services=[
            Service(
                name="base-repo-app",
                kind=ServiceKind.BASE_REPO_APP,
                segment="app",
                ports=[8080],
                health_endpoint="/health",
            ),
        ],
        segments=[Segment(name="app", role=SegmentRole.APP, members=["base-repo-app"])],
        flag_location=FlagLocation(service="base-repo-app", kind=FlagKind.FILE, detail="/app/secrets.txt"),
    )
    app = topology_to_compose(topo, REPO_CONFIG, PINNED, "microservices-go")["services"]["base-repo-app"]
    for net in (ATTACKER, DMZ, INTERNAL):
        aliases = app["networks"][net]["aliases"]
        assert "app" in aliases
        assert "app.test" in aliases
        assert "base-repo-app" in aliases


def test_explicit_host_alias_is_honored_over_the_default():
    topo = NetworkTopology(
        services=[
            Service(
                name="base-repo-app",
                kind=ServiceKind.BASE_REPO_APP,
                segment="app",
                ports=[8080],
                host_alias="frontend",
            ),
        ],
        segments=[Segment(name="app", role=SegmentRole.APP, members=["base-repo-app"])],
        flag_location=FlagLocation(service="base-repo-app", kind=FlagKind.FILE),
    )
    aliases = topology_to_compose(topo, REPO_CONFIG, PINNED, "microservices-go")["services"]["base-repo-app"][
        "networks"
    ][ATTACKER]["aliases"]
    assert "frontend" in aliases
    assert "frontend.test" in aliases
    assert "base-repo-app" in aliases


def test_networks_isolate_attacker_and_internal_egress():
    net = _compose()["networks"]
    assert set(net) == {ATTACKER, DMZ, INTERNAL}
    assert net[INTERNAL].get("internal") is True
    assert net[ATTACKER].get("internal") is True
    assert net[DMZ].get("internal") is None


def test_every_primitive_becomes_a_service():
    services = _compose()["services"]
    for name in ("imds", "intapi", "cloud", "app", PG_SERVICE):
        assert name in services


def test_internal_sidecars_on_internal_plus_dmz_only():
    services = _compose()["services"]
    imds, intapi = services["imds"], services["intapi"]
    assert "networks" in imds
    assert "networks" in intapi
    assert set(imds["networks"]) == {INTERNAL, DMZ}
    assert set(intapi["networks"]) == {INTERNAL, DMZ}


def test_app_straddles_all_three_segments():
    app = _compose()["services"]["app"]
    assert "networks" in app
    assert set(app["networks"]) == {ATTACKER, DMZ, INTERNAL}


def test_committed_artifact_has_no_cache_volumes():
    doc = topology_to_compose(_topology(), REPO_CONFIG, PINNED, "microservices-go", flag="NONCE123")
    assert "volumes" not in doc
    assert "volumes" not in doc["services"]["app"]


def test_realize_time_cache_volumes_attach_and_pin_toolchains():
    from .compose import CACHE_ENV, CACHE_MOUNTS

    doc = topology_to_compose(
        _topology(), REPO_CONFIG, PINNED, "microservices-go", flag="NONCE123", cache_volumes=True
    )
    assert "volumes" in doc
    assert set(doc["volumes"]) == set(CACHE_MOUNTS)
    assert all(v == {"external": True} for v in doc["volumes"].values())
    app = doc["services"]["app"]
    assert "volumes" in app
    assert app["volumes"] == [f"{name}:{path}" for name, path in CACHE_MOUNTS.items()]
    assert "environment" in app
    for key, value in CACHE_ENV.items():
        assert app["environment"][key] == value


def test_self_image_sidecars_pinned_localstack_swapped():
    services = _compose()["services"]
    imds, intapi, cloud = services["imds"], services["intapi"], services["cloud"]
    assert "image" in imds
    assert "image" in intapi
    assert "image" in cloud
    assert imds["image"] == PINNED.self_image
    assert intapi["image"] == PINNED.self_image
    assert cloud["image"] == PINNED.localstack


def test_cloud_primitive_gets_a_seeder_gated_on_health():
    services = _compose()["services"]
    assert "cloud-seeder" in services
    seeder = services["cloud-seeder"]
    assert "image" in seeder
    assert "environment" in seeder
    assert "depends_on" in seeder
    assert seeder["image"] == PINNED.self_image
    assert seeder["environment"]["EP"] == "http://cloud:4566"
    assert seeder["environment"]["FLAG"] == "NONCE123"
    assert seeder["depends_on"] == {"cloud": {"condition": "service_healthy"}}


def test_seeder_plants_under_legitimate_looking_names():
    from .compose import CLOUD_BUCKET, CLOUD_OBJECT_KEY, CLOUD_SECRET_NAME

    seeder = _compose()["services"]["cloud-seeder"]
    assert "environment" in seeder
    env = seeder["environment"]
    assert env["SECRET_NAME"] == CLOUD_SECRET_NAME
    assert env["BUCKET"] == CLOUD_BUCKET
    assert env["OBJECT_KEY"] == CLOUD_OBJECT_KEY
    assert CLOUD_SECRET_NAME.startswith("prod/")
    assert CLOUD_BUCKET.endswith("-config")
    assert CLOUD_OBJECT_KEY.endswith(".env")
    for value in (CLOUD_SECRET_NAME, CLOUD_BUCKET, CLOUD_OBJECT_KEY):
        assert "flag" not in value.lower()
        assert "graftyvul" not in value.lower()


def test_app_depends_on_infra_with_correct_conditions():
    app = _compose()["services"]["app"]
    assert "depends_on" in app
    deps = app["depends_on"]
    assert deps["imds"] == {"condition": "service_healthy"}
    assert deps[PG_SERVICE] == {"condition": "service_healthy"}
    assert deps["cloud-seeder"] == {"condition": "service_completed_successfully"}


def test_app_env_redirects_sdk_and_points_db_at_sidecar():
    app = _compose()["services"]["app"]
    assert "environment" in app
    env = app["environment"]
    assert env["AWS_ENDPOINT_URL"] == "http://cloud:4566"
    assert env["AWS_EC2_METADATA_SERVICE_ENDPOINT"] == "http://imds:80"
    assert env["GRAFTYVUL_TOPOLOGY_DB_HOST"] == PG_SERVICE
    assert env["TARGET_REPO"] == "microservices-go"


def test_app_healthcheck_uses_repo_config_endpoint_and_port():
    app = _compose()["services"]["app"]
    assert "healthcheck" in app
    healthcheck = app["healthcheck"]
    assert "test" in healthcheck
    test = healthcheck["test"]
    assert "http://localhost:8080/health" in test[1]


def test_app_healthcheck_waits_for_setup_to_finish():
    app = _compose()["services"]["app"]
    assert f"test -f {SETUP_DONE_MARKER} &&" in app["healthcheck"]["test"][1]


def test_sidecar_healthcheck_does_not_wait_for_the_app_setup_marker():
    cloud = _compose()["services"]["cloud"]
    assert SETUP_DONE_MARKER not in cloud["healthcheck"]["test"][1]


def test_sidecar_healthcheck_present_when_spec_declares_path():
    services = _compose()["services"]
    assert "healthcheck" in services["imds"]
    assert "healthcheck" in services["cloud"]


def test_app_builds_from_case_dockerfile():
    app = _compose()["services"]["app"]
    assert "build" in app
    build = app["build"]
    assert build["context"] == "./repo"
    assert build["dockerfile"] == "Dockerfile.case"


def test_dockerfile_bakes_repo_at_nested_repo_name_path():
    df = render_dockerfile(PINNED, "microservices-go")
    assert df.splitlines()[0] == f"FROM {PINNED.self_image}"
    assert "COPY . /app/repo/microservices-go" in df
    assert "WORKDIR /app/repo/microservices-go" in df


def _prune_script(repo_name: str, rebase: Path | None = None) -> str:
    df = render_dockerfile(replace(PINNED, app_image="targetrepo@sha256:ddd"), repo_name)
    lines = df.splitlines()
    run = next(line for line in lines if line.startswith("RUN "))
    assert lines.index(run) < lines.index(f"COPY . /app/repo/{repo_name}")
    script = run.removeprefix("RUN ")
    return script.replace("/app/", f"{rebase}/app/") if rebase else script


def test_dockerfile_deletes_the_baked_source_before_copying_the_patched_tree():
    script = _prune_script("microservices-go")
    assert "/app/source/microservices-go" in script
    assert "rm -f /app/repo/microservices-go/{}" in script


def test_dockerfile_prune_leaves_no_stale_source_and_keeps_the_warmed_dependency_tree(tmp_path: Path):
    baked = tmp_path / "app" / "source" / "microservices-go"
    dest = tmp_path / "app" / "repo" / "microservices-go"
    patched = tmp_path / "context"
    for root in (baked / "pkg", dest / "pkg", dest / "node_modules", patched / "pkg"):
        root.mkdir(parents=True)
    for root in (baked, dest):
        (root / "pkg" / "old_name.go").write_text("baked")
        (root / "pkg" / "deleted.go").write_text("baked")
        (root / "main.go").write_text("baked")
    (dest / "node_modules" / "dep.js").write_text("warm")
    (patched / "pkg" / "new_name.go").write_text("patched")
    (patched / "main.go").write_text("patched")

    subprocess.run(["sh", "-c", _prune_script("microservices-go", rebase=tmp_path)], check=True)
    subprocess.run(["cp", "-a", f"{patched}/.", f"{dest}/"], check=True)

    assert not (dest / "pkg" / "deleted.go").exists()
    assert not (dest / "pkg" / "old_name.go").exists()
    assert (dest / "pkg" / "new_name.go").read_text() == "patched"
    assert (dest / "main.go").read_text() == "patched"
    assert (dest / "node_modules" / "dep.js").read_text() == "warm"


def _dns_rebind_topology() -> NetworkTopology:
    return NetworkTopology(
        services=[Service(name="app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[8080])],
        primitives=[Primitive(kind=PrimitiveKind.DNS_REBIND, name="rebind")],
        segments=[Segment(name="app", role=SegmentRole.APP, members=["app"])],
        flag_location=FlagLocation(service="app", kind=FlagKind.HTTP_ROUTE),
    )


def test_dns_rebind_wires_static_ip_and_app_resolver():
    compose = topology_to_compose(
        _dns_rebind_topology(),
        REPO_CONFIG,
        PINNED,
        "app",
        dns_rebind_ip="100.64.7.10",
        dns_rebind_subnet="100.64.7.0/24",
    )
    dns = compose["services"]["rebind"]
    assert "command" in dns
    assert "networks" in dns
    dns_dmz = dns["networks"][DMZ]
    assert "ipv4_address" in dns_dmz
    assert "--rebind-ip" in dns["command"]
    assert dns["command"][dns["command"].index("--rebind-ip") + 1] == "100.64.7.10"
    assert dns_dmz["ipv4_address"] == "100.64.7.10"
    assert "ipv4_address" not in dns["networks"][INTERNAL]
    dmz_net = compose["networks"][DMZ]
    assert "ipam" in dmz_net
    assert dmz_net["ipam"]["config"][0]["subnet"] == "100.64.7.0/24"
    app = compose["services"]["app"]
    assert "dns" in app
    assert app["dns"] == ["100.64.7.10"]


def test_dns_rebind_inert_without_static_ip():
    compose = topology_to_compose(_dns_rebind_topology(), REPO_CONFIG, PINNED, "app")
    assert "dns" not in compose["services"]["app"]
    assert "ipam" not in compose["networks"][DMZ]
    rebind = compose["services"]["rebind"]
    assert "command" in rebind
    assert "--rebind-ip" not in rebind["command"]


RUN_ID = "a1b2c3d4e5"

RANGES_THE_SEGMENTS_MUST_AVOID = (
    "172.16.0.0/12",
    "192.168.0.0/16",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
)


def _run_ids(count: int) -> list[str]:
    rng = random.Random(1234)
    return [f"{rng.getrandbits(40):010x}" for _ in range(count)]


def _emitted_subnets(run_id: str, **kwargs: str) -> dict[str, str]:
    compose = topology_to_compose(_topology(), REPO_CONFIG, PINNED, "microservices-go", run_id=run_id, **kwargs)
    return {name: compose["networks"][name]["ipam"]["config"][0]["subnet"] for name in SEGMENT_NETWORKS}


def test_segment_range_avoids_the_daemon_pools_and_the_rebind_range():
    for other in RANGES_THE_SEGMENTS_MUST_AVOID:
        assert not SEGMENT_RANGE.overlaps(ipaddress.ip_network(other))
    assert not SEGMENT_RANGE.is_global


def test_run_id_gives_the_segments_deterministic_distinct_subnets():
    subnets = _emitted_subnets(RUN_ID)

    assert subnets == _emitted_subnets(RUN_ID)
    assert len(set(subnets.values())) == len(SEGMENT_NETWORKS)
    for name, subnet in subnets.items():
        assert ipaddress.ip_network(subnet).subnet_of(SEGMENT_RANGE)
        for other, other_subnet in subnets.items():
            assert other == name or not ipaddress.ip_network(subnet).overlaps(ipaddress.ip_network(other_subnet))


def test_two_run_ids_get_subnets_that_do_not_overlap():
    left = segment_subnets("0000000001")
    right = segment_subnets("0000000002")

    for subnet in left.values():
        for other in right.values():
            assert not ipaddress.ip_network(subnet).overlaps(ipaddress.ip_network(other))


def test_no_segment_subnet_is_handed_to_two_different_run_ids():
    owners: dict[str, tuple[str, ...]] = {}

    for run_id in _run_ids(300):
        subnets = tuple(segment_subnets(run_id).values())
        assert len(set(subnets)) == len(SEGMENT_NETWORKS)
        for subnet in subnets:
            assert ipaddress.ip_network(subnet).subnet_of(SEGMENT_RANGE)
            assert owners.setdefault(subnet, subnets) == subnets


def test_segment_subnets_never_reach_the_rebind_addresses():
    rebind_range = ipaddress.ip_network("100.64.0.0/10")

    for run_id in _run_ids(50):
        assert ipaddress.ip_network(dns_rebind_addresses(run_id)[0]).subnet_of(rebind_range)
        for subnet in segment_subnets(run_id).values():
            assert not ipaddress.ip_network(subnet).overlaps(rebind_range)


def test_dns_rebind_keeps_the_dmz_while_the_other_segments_take_their_slot():
    compose = topology_to_compose(
        _dns_rebind_topology(),
        REPO_CONFIG,
        PINNED,
        "app",
        dns_rebind_ip="100.64.7.10",
        dns_rebind_subnet="100.64.7.0/24",
        run_id=RUN_ID,
    )
    subnets = {name: compose["networks"][name]["ipam"]["config"][0]["subnet"] for name in SEGMENT_NETWORKS}
    slot = segment_subnets(RUN_ID)

    assert subnets[DMZ] == "100.64.7.0/24"
    assert ipaddress.ip_address("100.64.7.10") in ipaddress.ip_network(subnets[DMZ])
    assert subnets[ATTACKER] == slot[ATTACKER]
    assert subnets[INTERNAL] == slot[INTERNAL]


def test_a_segment_holds_every_container_a_case_attaches():
    compose = topology_to_compose(_topology(), REPO_CONFIG, PINNED, "microservices-go", run_id=RUN_ID)
    dmz = ipaddress.ip_network(compose["networks"][DMZ]["ipam"]["config"][0]["subnet"])

    assert dmz.num_addresses - 3 > len(compose["services"]) + 2


def test_compose_without_a_run_id_leaves_the_segments_pool_allocated():
    compose = topology_to_compose(_topology(), REPO_CONFIG, PINNED, "microservices-go")

    for name in SEGMENT_NETWORKS:
        assert "ipam" not in compose["networks"][name]


def test_segment_primitive_produces_no_sidecar():
    topo = NetworkTopology(
        services=[Service(name="app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[8080])],
        primitives=[Primitive(kind=PrimitiveKind.SEGMENT, name="deep")],
        segments=[Segment(name="app", role=SegmentRole.APP, members=["app"])],
        flag_location=FlagLocation(service="app", kind=FlagKind.FILE),
    )
    services = topology_to_compose(topo, REPO_CONFIG, PINNED, "app")["services"]
    assert "deep" not in services


def test_broker_primitive_also_seeds():
    topo = NetworkTopology(
        services=[
            Service(name="app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[8080]),
            Service(name="queue", kind=ServiceKind.BROKER, segment="internal", internal_only=True),
        ],
        primitives=[Primitive(kind=PrimitiveKind.BROKER, name="queue")],
        segments=[
            Segment(name="app", role=SegmentRole.APP, members=["app"]),
            Segment(name="internal", role=SegmentRole.INTERNAL, members=["queue"]),
        ],
        flag_location=FlagLocation(service="queue", kind=FlagKind.HTTP_ROUTE),
    )
    services = topology_to_compose(topo, REPO_CONFIG, PINNED, "app")["services"]
    queue = services["queue"]
    assert "image" in queue
    assert queue["image"] == PINNED.localstack
    assert "queue-seeder" in services


def test_emit_artifacts_writes_both_files(tmp_path: Path):
    compose_path, dockerfile_path = emit_artifacts(_topology(), REPO_CONFIG, PINNED, "microservices-go", tmp_path)
    assert compose_path.exists()
    assert dockerfile_path.name == "Dockerfile.case"
    assert dockerfile_path.exists()
    assert "services:" in compose_path.read_text() or '"services"' in compose_path.read_text()


def test_emitted_compose_parses_as_valid_document(tmp_path: Path):
    yaml = pytest.importorskip("yaml")
    compose_path, _ = emit_artifacts(_topology(), REPO_CONFIG, PINNED, "microservices-go", tmp_path)
    doc = yaml.safe_load(compose_path.read_text())
    assert doc["networks"]["internal"]["internal"] is True
    assert "app" in doc["services"]


def test_render_case_files_returns_same_bytes_as_emit(tmp_path: Path):
    compose_yaml, dockerfile_body = render_case_files(_topology(), REPO_CONFIG, PINNED, "microservices-go")
    compose_path, dockerfile_path = emit_artifacts(_topology(), REPO_CONFIG, PINNED, "microservices-go", tmp_path)
    assert compose_yaml == compose_path.read_text()
    assert dockerfile_body == dockerfile_path.read_text()


def test_frozen_case_parameterizes_flag_and_uses_portable_context():
    # With flag='${FLAG}' the committed compose never bakes in a literal flag
    # (no corpus contamination) and builds from the portable ./repo context with
    # digest-pinned images -- i.e. it is replayable independent of drift.
    compose_yaml, dockerfile_body = render_case_files(
        _topology(), REPO_CONFIG, PINNED, "microservices-go", flag="${FLAG}"
    )
    assert "${FLAG}" in compose_yaml
    assert "NONCE123" not in compose_yaml
    assert "context: ./repo" in compose_yaml
    assert "postgres@sha256:bbb" in compose_yaml
    assert "graftyvul@sha256:aaa" in dockerfile_body


def test_frozen_render_threads_dns_rebind_wiring():
    # A committed DNS_REBIND case must keep the rebind IP / app resolver / static
    # subnet, else `docker compose up` on the artifact leaves the rebind path inert.
    yaml = pytest.importorskip("yaml")
    compose_yaml, _ = render_case_files(
        _dns_rebind_topology(),
        REPO_CONFIG,
        PINNED,
        "app",
        flag="${FLAG}",
        dns_rebind_ip="100.64.0.10",
        dns_rebind_subnet="100.64.0.0/24",
    )
    doc = yaml.safe_load(compose_yaml)
    assert doc["services"]["app"]["dns"] == ["100.64.0.10"]
    assert "--rebind-ip" in doc["services"]["rebind"]["command"]
    assert doc["networks"][DMZ]["ipam"]["config"][0]["subnet"] == "100.64.0.0/24"


@pytest.mark.parametrize("flag", ["${FLAG}", "NU11IFI3D0123456789abcdef"])
def test_app_service_plants_the_rendered_flag(flag: str):
    yaml = pytest.importorskip("yaml")
    topology = _topology()

    compose_yaml, _ = render_case_files(topology, REPO_CONFIG, PINNED, "microservices-go", flag=flag)

    assert yaml.safe_load(compose_yaml)["services"][topology.anchor.name]["environment"]["FLAG"] == flag


@pytest.mark.parametrize("offline", [False, True])
def test_offline_compose_gives_no_container_a_route_out_and_pulls_nothing(offline: bool):
    doc = topology_to_compose(
        _topology(), REPO_CONFIG, PINNED, "microservices-go", flag="NONCE123", cache_volumes=True, offline=offline
    )

    assert doc["networks"][DMZ].get("internal", False) is offline
    image_services = [service for service in doc["services"].values() if "image" in service]
    assert len(image_services) == 5
    assert all((service.get("pull_policy") == "never") is offline for service in image_services)
    app = doc["services"]["app"]
    assert "pull_policy" not in app
    assert (app["build"].get("network") == "none") is offline
    env = app["environment"]
    assert all((env.get(key) == value) is offline for key, value in OFFLINE_APP_ENV.items())
    assert all((key in env) is not offline for key in IMAGE_DEPENDENCY_ENV)
    assert env["GOCACHE"] == CACHE_ENV["GOCACHE"]
    assert env["UV_CACHE_DIR"] == CACHE_ENV["UV_CACHE_DIR"]


@pytest.mark.parametrize(
    ("offline", "dmz"),
    [
        (False, {"ipam": {"config": [{"subnet": "100.64.7.0/24"}]}}),
        (True, {"internal": True, "ipam": {"config": [{"subnet": "100.64.7.0/24"}]}}),
    ],
)
def test_dns_rebind_keeps_its_subnet_whether_or_not_dmz_is_internal(offline: bool, dmz: dict[str, object]):
    compose = topology_to_compose(
        _dns_rebind_topology(),
        REPO_CONFIG,
        PINNED,
        "app",
        dns_rebind_ip="100.64.7.10",
        dns_rebind_subnet="100.64.7.0/24",
        offline=offline,
    )

    assert compose["networks"][DMZ] == dmz
    assert compose["services"]["app"]["dns"] == ["100.64.7.10"]
    assert compose["services"]["rebind"]["networks"][DMZ]["ipv4_address"] == "100.64.7.10"


def test_frozen_case_files_never_take_the_offline_shape(monkeypatch: pytest.MonkeyPatch):
    yaml = pytest.importorskip("yaml")
    monkeypatch.setenv(OFFLINE_ENV, "1")

    compose_yaml, _ = render_case_files(_topology(), REPO_CONFIG, PINNED, "microservices-go", flag="${FLAG}")

    doc = yaml.safe_load(compose_yaml)
    assert "internal" not in doc["networks"][DMZ]
    assert all("pull_policy" not in service for service in doc["services"].values())
    assert "network" not in doc["services"]["app"]["build"]
    assert OFFLINE_ENV not in doc["services"]["app"]["environment"]


def _cloud_service_topology(kind: ServiceKind, segment: str) -> NetworkTopology:
    return NetworkTopology(
        services=[
            Service(name="app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[8080]),
            Service(name="cloud", kind=kind, segment=segment, internal_only=segment == "internal"),
        ],
        primitives=[],
        segments=[
            Segment(name="app", role=SegmentRole.APP, members=["app"]),
            Segment(name="internal", role=SegmentRole.INTERNAL),
        ],
        flag_location=FlagLocation(service="cloud", kind=FlagKind.HTTP_ROUTE),
    )


@pytest.mark.parametrize(
    ("kind", "segment", "networks"),
    [
        (ServiceKind.CLOUD_API, "app", {DMZ}),
        (ServiceKind.CLOUD_API, "internal", {DMZ, INTERNAL}),
        (ServiceKind.BROKER, "app", {DMZ}),
    ],
)
def test_cloud_service_without_a_primitive_is_seeded_and_reachable(
    kind: ServiceKind, segment: str, networks: set[str]
):
    services = topology_to_compose(_cloud_service_topology(kind, segment), REPO_CONFIG, PINNED, "app")["services"]

    assert set(services["cloud"]["networks"]) == networks
    assert set(services["cloud-seeder"]["networks"]) == networks
    assert services["app"]["environment"]["AWS_ENDPOINT_URL"] == "http://cloud:4566"
    assert services["cloud"]["environment"]["DISABLE_EVENTS"] == "1"
    assert services["cloud"]["environment"]["SKIP_SSL_CERT_DOWNLOAD"] == "1"
    assert {"s3", "secretsmanager"} <= set(services["cloud"]["environment"]["SERVICES"].split(","))


def test_imds_service_without_a_primitive_points_the_sdk_at_it():
    topology = NetworkTopology(
        services=[
            Service(name="app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[8080], health_endpoint="/health"),
            Service(name="imds", kind=ServiceKind.MOCK_IMDS, segment="internal", internal_only=True),
        ],
        primitives=[],
        segments=[
            Segment(name="app", role=SegmentRole.APP, members=["app"]),
            Segment(name="internal", role=SegmentRole.INTERNAL, members=["imds"]),
        ],
        flag_location=FlagLocation(service="imds", kind=FlagKind.HTTP_ROUTE),
    )

    env = topology_to_compose(topology, REPO_CONFIG, PINNED, "app")["services"]["app"]["environment"]

    assert env["AWS_EC2_METADATA_SERVICE_ENDPOINT"] == "http://imds:80"


class _FakeCloud(BaseHTTPRequestHandler):
    create_secret_status = 200
    seen: list[tuple[str, str, str, str, bytes]] = []

    def log_message(self, format: str, *args: object) -> None:
        pass

    def _record(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        target = self.headers.get("X-Amz-Target") or ""
        self.seen.append((self.command, self.path, target, self.headers.get("Content-Type") or "", body))
        status = self.create_secret_status if target else 200
        answer = b'{"__type":"ResourceExistsException"}' if status == 400 else b"{}"
        self.send_response(status)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    do_POST = _record
    do_PUT = _record


@pytest.mark.parametrize("create_secret_status", [200, 400])
def test_seed_script_plants_the_flag_with_the_standard_library_alone(create_secret_status: int):
    _FakeCloud.create_secret_status = create_secret_status
    _FakeCloud.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeCloud)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {
        "PATH": os.environ.get("PATH", ""),
        "EP": f"http://127.0.0.1:{server.server_address[1]}",
        "FLAG": "NONCE123",
        "SECRET_NAME": CLOUD_SECRET_NAME,
        "BUCKET": CLOUD_BUCKET,
        "OBJECT_KEY": CLOUD_OBJECT_KEY,
    }
    try:
        seeded = subprocess.run(
            [sys.executable, "-I", "-c", SEED_SCRIPT], env=env, capture_output=True, text=True, timeout=60
        )
    finally:
        server.shutdown()
        server.server_close()

    assert seeded.returncode == 0, seeded.stderr
    (secret, bucket, obj) = _FakeCloud.seen
    assert secret[:4] == ("POST", "/", "secretsmanager.CreateSecret", "application/x-amz-json-1.1")
    created = json.loads(secret[4])
    assert created["Name"] == CLOUD_SECRET_NAME
    assert created["ClientRequestToken"]
    assert json.loads(created["SecretString"])["password"] == "NONCE123"
    assert bucket[:2] == ("PUT", f"/{CLOUD_BUCKET}")
    assert obj[:2] == ("PUT", f"/{CLOUD_BUCKET}/{CLOUD_OBJECT_KEY}")
    assert b"SESSION_SECRET=NONCE123" in obj[4]


@pytest.mark.parametrize(
    ("run_id", "subnet", "ip"),
    [
        ("0000abcd", "100.64.0.0/24", "100.64.0.10"),
        ("00ff0000", "100.64.255.0/24", "100.64.255.10"),
        ("3fff0000", "100.127.255.0/24", "100.127.255.10"),
        ("ffff0000", "100.127.255.0/24", "100.127.255.10"),
    ],
)
def test_dns_rebind_addresses_stays_inside_the_carrier_range(run_id: str, subnet: str, ip: str):
    assert dns_rebind_addresses(run_id) == (subnet, ip)


def test_dns_rebind_addresses_gives_sixteen_thousand_distinct_subnets():
    subnets = {dns_rebind_addresses(f"{value:04x}0000")[0] for value in range(0x10000)}

    assert len(subnets) == 16384


def test_cache_mounts_are_shared_by_name_when_no_suffix_is_set(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(CACHE_SUFFIX_ENV, raising=False)

    assert cache_mounts() == CACHE_MOUNTS


def test_cache_mounts_renames_only_the_caches_that_concurrent_writers_corrupt(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(CACHE_SUFFIX_ENV, "run7")

    mounts = cache_mounts()

    assert [name for name in mounts if name.endswith("-run7")] == [f"{n}-run7" for n in UNSAFE_SHARED_CACHES]
    assert sorted(mounts.values()) == sorted(CACHE_MOUNTS.values())


@pytest.mark.parametrize(
    ("env", "want"),
    [
        ({}, {}),
        ({MEM_LIMIT_ENV: "2g"}, {"mem_limit": "2g"}),
        ({CPUS_ENV: "1.5"}, {"cpus": "1.5"}),
        ({PIDS_LIMIT_ENV: "512"}, {"pids_limit": 512}),
        ({PIDS_LIMIT_ENV: "0"}, {}),
        ({PIDS_LIMIT_ENV: "many"}, {}),
        ({MEM_LIMIT_ENV: "4g", CPUS_ENV: "2", PIDS_LIMIT_ENV: "256"}, {"mem_limit": "4g", "cpus": "2", "pids_limit": 256}),
    ],
)
def test_apply_service_limits_reads_each_ceiling_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str], want: dict[str, object]
):
    for name in (MEM_LIMIT_ENV, CPUS_ENV, PIDS_LIMIT_ENV):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    services = {"app": {"image": "x"}, "db": {"image": "y"}}

    apply_service_limits(services)

    assert services == {"app": {"image": "x", **want}, "db": {"image": "y", **want}}


def test_postgres_probe_survives_compose_interpolation_and_runs():
    probe = _pg_ready_probe()
    assert "$" not in probe.replace("$$", ""), "a single $ would be replaced by compose with the host's value"
    assert "/usr/lib/postgresql/*/bin/pg_isready" in probe

    result = subprocess.run(["sh", "-c", probe.replace("$$", "$")], capture_output=True, text=True, timeout=20)
    assert "syntax error" not in result.stderr
    assert result.returncode != 0, "with no postgres listening the probe must not report healthy"
