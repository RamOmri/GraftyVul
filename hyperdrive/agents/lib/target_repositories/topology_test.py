"""Unit tests for the network-topology declaration layer.

The load-bearing guarantee is backward compatibility: an absent declaration
resolves to the implicit single-host/localhost topology, byte-identical to
today's behavior, so existing benchmark cases are unaffected.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agents.lib.target_repositories.config import RepoConfig, get_repo_config
from agents.lib.target_repositories.topology import (
    RUN_ID_ENV,
    TOPOLOGY_ENABLE_ENV,
    TOPOLOGY_METADATA_KEY,
    FlagKind,
    FlagLocation,
    NetworkTopology,
    Primitive,
    PrimitiveKind,
    Segment,
    SegmentRole,
    Service,
    ServiceKind,
    SingleHostTopology,
    implicit_topology,
    provision_topology,
    read_case_topology,
    resolve_topology,
)

REPO = "microservices-go"


def _cfg():
    return get_repo_config(REPO)


def test_absent_metadata_resolves_to_implicit():
    cfg = _cfg()
    assert resolve_topology(None, cfg) == implicit_topology(cfg)
    assert resolve_topology({}, cfg) == implicit_topology(cfg)
    assert resolve_topology({"unrelated": "x"}, cfg) == implicit_topology(cfg)


def test_implicit_topology_is_single_localhost_app():
    cfg = _cfg()
    topo = implicit_topology(cfg)
    assert topo.anchor.kind == ServiceKind.BASE_REPO_APP
    assert topo.anchor.ports == [cfg.port]
    assert topo.anchor.internal_only is False
    assert topo.flag_location.service == "app"
    assert len(topo.services) == 1


def test_implicit_topology_serialization_is_stable():
    cfg = _cfg()
    dumped = implicit_topology(cfg).model_dump()
    rebuilt = NetworkTopology.model_validate(dumped)
    assert rebuilt == implicit_topology(cfg)


def test_flag_service_endpoint_resolves_host_and_port():
    cfg = _cfg()
    topo = NetworkTopology(
        services=[
            Service(name="app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[cfg.port]),
            Service(name="imds", kind=ServiceKind.MOCK_IMDS, segment="internal", ports=[8080], internal_only=True),
        ],
        primitives=[Primitive(kind=PrimitiveKind.MOCK_IMDS, name="imds")],
        segments=[
            Segment(name="app", role=SegmentRole.APP, members=["app"]),
            Segment(name="internal", role=SegmentRole.INTERNAL, members=["imds"]),
        ],
        flag_location=FlagLocation(service="imds", kind=FlagKind.HTTP_ROUTE, detail="/secrets/flag"),
    )
    assert topo.flag_service.name == "imds"
    assert topo.flag_service_endpoint == "imds:8080"


def test_flag_service_endpoint_defaults_port_when_unspecified():
    cfg = _cfg()
    topo = NetworkTopology(
        services=[
            Service(name="app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[cfg.port]),
            Service(name="svc", kind=ServiceKind.MOCK_INTERNAL_API, segment="internal", internal_only=True),
        ],
        flag_location=FlagLocation(service="svc", kind=FlagKind.HTTP_ROUTE),
    )
    assert topo.flag_service_endpoint == "svc:80"


def test_app_alias_defaults_to_app_when_host_alias_null():
    cfg = _cfg()
    topo = NetworkTopology(
        services=[Service(name="base-repo-app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[cfg.port])],
        flag_location=FlagLocation(service="base-repo-app", kind=FlagKind.FILE),
    )
    assert topo.anchor.host_alias is None
    assert topo.app_alias == "app"


def test_app_alias_honors_explicit_host_alias():
    cfg = _cfg()
    topo = NetworkTopology(
        services=[
            Service(
                name="app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[cfg.port], host_alias="frontend"
            )
        ],
        flag_location=FlagLocation(service="app", kind=FlagKind.FILE),
    )
    assert topo.app_alias == "frontend"


def _app_hosted_topology(kind: FlagKind, flag_service: str = "app") -> NetworkTopology:
    return NetworkTopology(
        services=[
            Service(name="app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[8080]),
            Service(name="postgres", kind=ServiceKind.POSTGRES, segment="internal", internal_only=True),
        ],
        segments=[
            Segment(name="app", role=SegmentRole.APP, members=["app"]),
            Segment(name="internal", role=SegmentRole.INTERNAL, members=["postgres"]),
        ],
        flag_location=FlagLocation(service=flag_service, kind=kind),
    )


def test_flag_is_app_hosted_for_colocated_file_and_db_row():
    assert _app_hosted_topology(FlagKind.FILE).flag_is_app_hosted is True
    assert _app_hosted_topology(FlagKind.DB_ROW).flag_is_app_hosted is True


def test_flag_is_app_hosted_when_flag_service_is_the_app_regardless_of_kind():
    # A path-traversal flag co-located on the app but declared with a service-like
    # kind is still app-hosted -- the app IS the flag host, so there is no separate
    # service to isolate and the SSRF attacker-denial invariant must not apply.
    assert _app_hosted_topology(FlagKind.HTTP_ROUTE, flag_service="app").flag_is_app_hosted is True


def test_flag_is_app_hosted_for_db_row_on_separate_store():
    # SQLi-read: the row lives in the postgres sidecar but is reached THROUGH the
    # app's vuln, so it is app-hosted by kind.
    assert _app_hosted_topology(FlagKind.DB_ROW, flag_service="postgres").flag_is_app_hosted is True


def test_flag_is_not_app_hosted_for_separate_http_route_service():
    topo = NetworkTopology(
        services=[
            Service(name="app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[8080]),
            Service(name="internal-api", kind=ServiceKind.MOCK_INTERNAL_API, segment="internal", internal_only=True),
        ],
        primitives=[Primitive(kind=PrimitiveKind.INTERNAL_SERVICE, name="internal-api")],
        segments=[
            Segment(name="app", role=SegmentRole.APP, members=["app"]),
            Segment(name="internal", role=SegmentRole.INTERNAL, members=["internal-api"]),
        ],
        flag_location=FlagLocation(service="internal-api", kind=FlagKind.HTTP_ROUTE, detail="/flag"),
    )
    assert topo.flag_is_app_hosted is False


def test_declared_topology_in_metadata_wins():
    cfg = _cfg()
    declared = NetworkTopology(
        services=[
            Service(name="app", kind=ServiceKind.BASE_REPO_APP, segment="app", ports=[cfg.port]),
            Service(
                name="imds",
                kind=ServiceKind.MOCK_IMDS,
                segment="internal",
                ports=[80],
                internal_only=True,
            ),
        ],
        primitives=[Primitive(kind=PrimitiveKind.MOCK_IMDS, name="imds")],
        segments=[
            Segment(name="app", role=SegmentRole.APP, members=["app"]),
            Segment(name="internal", role=SegmentRole.INTERNAL, members=["imds"]),
        ],
        flag_location=FlagLocation(service="imds", kind=FlagKind.IMDS_CREDENTIAL),
    )
    metadata = {TOPOLOGY_METADATA_KEY: declared.model_dump()}
    assert resolve_topology(metadata, cfg) == declared


def test_missing_anchor_is_rejected():
    with pytest.raises(ValueError, match="base_repo_app"):
        NetworkTopology(
            services=[Service(name="imds", kind=ServiceKind.MOCK_IMDS)],
            flag_location=FlagLocation(service="imds"),
        )


def test_duplicate_anchor_is_rejected():
    with pytest.raises(ValueError, match="base_repo_app"):
        NetworkTopology(
            services=[
                Service(name="a", kind=ServiceKind.BASE_REPO_APP),
                Service(name="b", kind=ServiceKind.BASE_REPO_APP),
            ],
            flag_location=FlagLocation(service="a"),
        )


def test_flag_referencing_undeclared_service_is_rejected():
    with pytest.raises(ValueError, match="not a declared service"):
        NetworkTopology(
            services=[Service(name="app", kind=ServiceKind.BASE_REPO_APP)],
            flag_location=FlagLocation(service="ghost"),
        )


def test_service_referencing_undeclared_segment_is_rejected():
    with pytest.raises(ValueError, match="undeclared segment"):
        NetworkTopology(
            services=[Service(name="app", kind=ServiceKind.BASE_REPO_APP, segment="nope")],
            flag_location=FlagLocation(service="app"),
            segments=[Segment(name="app", role=SegmentRole.APP)],
        )


def test_single_host_sentinel_matches_today():
    cfg = _cfg()
    sentinel = SingleHostTopology(repo_config=cfg)
    assert sentinel.base_url == cfg.base_url


def test_read_case_topology_absent(tmp_path: Path):
    assert read_case_topology(tmp_path) is None
    (tmp_path / "graftyvul_metadata.json").write_text('{"vuln_signature": {}}')
    assert read_case_topology(tmp_path) is None


def test_read_case_topology_present(tmp_path: Path):
    cfg = _cfg()
    topo = implicit_topology(cfg)
    (tmp_path / "graftyvul_metadata.json").write_text(json.dumps({TOPOLOGY_METADATA_KEY: topo.model_dump()}))
    assert read_case_topology(tmp_path) == topo


def test_provision_topology_absent_yields_sentinel(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(TOPOLOGY_ENABLE_ENV, raising=False)
    with provision_topology(REPO, tmp_path) as handle:
        assert handle.base_url == _cfg().base_url


def test_provision_topology_flag_off_yields_sentinel_even_when_declared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.delenv(TOPOLOGY_ENABLE_ENV, raising=False)
    cfg = _cfg()
    (tmp_path / "graftyvul_metadata.json").write_text(
        json.dumps({TOPOLOGY_METADATA_KEY: implicit_topology(cfg).model_dump()})
    )
    with provision_topology(REPO, tmp_path) as handle:
        assert handle.base_url == cfg.base_url


def _write_declared(tmp_path: Path) -> None:
    cfg = _cfg()
    declared = NetworkTopology(
        services=[
            Service(name="app", kind=ServiceKind.BASE_REPO_APP, ports=[cfg.port]),
            Service(name="imds", kind=ServiceKind.MOCK_IMDS, internal_only=True),
        ],
        primitives=[Primitive(kind=PrimitiveKind.MOCK_IMDS, name="imds")],
        flag_location=FlagLocation(service="imds", kind=FlagKind.IMDS_CREDENTIAL),
    )
    (tmp_path / "graftyvul_metadata.json").write_text(json.dumps({TOPOLOGY_METADATA_KEY: declared.model_dump()}))


def test_provision_topology_declared_local_uses_realizer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from contextlib import contextmanager

    import agents.lib.target_repositories.realizer as realizer_mod

    monkeypatch.setenv(TOPOLOGY_ENABLE_ENV, "1")
    _write_declared(tmp_path)
    sentinel = object()

    @contextmanager
    def fake_realize(
        topology: NetworkTopology,
        repo_config: RepoConfig,
        repo_path: Path,
        repo_name: str,
        flag: str = "NU11IFI3D",
    ):
        yield sentinel

    monkeypatch.setattr(realizer_mod, "realize_topology", fake_realize)
    with provision_topology(REPO, tmp_path, "local") as handle:
        assert handle is sentinel


def test_provision_topology_declared_non_local_hard_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(TOPOLOGY_ENABLE_ENV, "1")
    _write_declared(tmp_path)
    with pytest.raises(NotImplementedError, match="no realizer"), provision_topology(REPO, tmp_path, "fargate"):
        pass


@pytest.mark.parametrize(
    ("declares_topology", "topology_on", "cause"),
    [
        (False, False, "this case declares no network topology"),
        (False, True, "this case declares no network topology"),
        (True, False, f"{TOPOLOGY_ENABLE_ENV} is unset"),
    ],
)
def test_single_host_setup_is_refused_while_other_executions_share_the_host(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, declares_topology: bool, topology_on: bool, cause: str
):
    monkeypatch.setenv(RUN_ID_ENV, "run7")
    if topology_on:
        monkeypatch.setenv(TOPOLOGY_ENABLE_ENV, "1")
    else:
        monkeypatch.delenv(TOPOLOGY_ENABLE_ENV, raising=False)
    if declares_topology:
        topo = implicit_topology(_cfg())
        (tmp_path / "graftyvul_metadata.json").write_text(json.dumps({TOPOLOGY_METADATA_KEY: topo.model_dump()}))

    with pytest.raises(RuntimeError, match=cause):
        with provision_topology(REPO, tmp_path):
            pass
