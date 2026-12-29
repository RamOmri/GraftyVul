"""The seam catalogue names real handlers and reaches Go through the bridge."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from agents.lib.target_repositories.bridge import op_get_repo_config
from agents.lib.target_repositories.config import REPO_CONFIGS, REPO_SEAMS, Seam, get_repo_seams

REPOS_DIR = Path(__file__).resolve().parents[4] / "benchmarks" / "repos"
CONTEXT_DIR = Path(__file__).resolve().parent / "context"

SINK_API_FAMILIES = {
    "raw-sql-string",
    "orm-raw-fragment",
    "orm-query-builder",
    "shell-exec",
    "template-render",
    "fs-path",
    "http-client",
    "deserializer",
    "xml-parser",
    "authz-decision",
    "redirect",
    "code-eval",
    "nosql-query",
    "ldap-query",
    "xpath-query",
    "log-write",
    "regex",
    "object-merge",
    "mass-assignment",
    "crypto-weak",
    "random-weak",
    "hardcoded-secret",
    "other",
}
FRAMEWORK_LAYERS = {
    "controller",
    "middleware",
    "service",
    "repository",
    "view",
    "config",
    "model",
    "util",
    "worker",
    "cli",
    "other",
}

ALL_SEAMS = [(repo, seam) for repo, seams in REPO_SEAMS.items() for seam in seams]


def seam_id(case: tuple[str, Seam]) -> str:
    repo, seam = case
    return f"{repo}:{seam.handler}@{seam.file}"


def test_every_seam_belongs_to_a_configured_repo() -> None:
    assert set(REPO_SEAMS) <= set(REPO_CONFIGS)


@pytest.mark.parametrize("case", ALL_SEAMS, ids=[seam_id(c) for c in ALL_SEAMS])
def test_seam_names_a_handler_defined_in_the_vendored_repo(case: tuple[str, Seam]) -> None:
    repo, seam = case
    source = (REPOS_DIR / repo / "repo" / seam.file).read_text()

    defined = re.search(rf"(def|func|function|const|async|public|private|protected)\b[^\n]*\b{re.escape(seam.handler)}\s*[(=]", source)

    assert defined, f"{seam.handler} is not defined in {seam.file}"


@pytest.mark.parametrize("case", ALL_SEAMS, ids=[seam_id(c) for c in ALL_SEAMS])
def test_seam_uses_the_closed_vocabularies(case: tuple[str, Seam]) -> None:
    _, seam = case

    assert seam.sink_api_families
    assert set(seam.sink_api_families) <= SINK_API_FAMILIES
    assert seam.framework_layer in FRAMEWORK_LAYERS
    assert re.fullmatch(r"(GET|POST|PUT|PATCH|DELETE) /\S*", seam.route)


@pytest.mark.parametrize("context", sorted(CONTEXT_DIR.glob("*.json")), ids=lambda p: p.name)
def test_seams_never_reach_the_context_jsons(context: Path) -> None:
    text = context.read_text()

    assert "sink_api_families" not in text
    assert '"seams"' not in text


def test_unknown_repo_has_no_seams() -> None:
    with pytest.raises(ValueError):
        get_repo_seams("no-such-repo")


def test_bridge_serialises_the_seams() -> None:
    result = op_get_repo_config({"repo": "express-ts-sqlite"})

    assert json.loads(json.dumps(result))["seams"][0] == {
        "file": "src/api/models/articleModel.ts",
        "handler": "getArticle",
        "route": "GET /api/v1/articles/:id",
        "sink_api_families": ["raw-sql-string"],
        "framework_layer": "repository",
        "requires_auth": False,
    }
    assert len(result["seams"]) == len(REPO_SEAMS["express-ts-sqlite"])


def test_auth_gated_seams_are_marked() -> None:
    authed = {
        (repo, seam.route) for repo, seams in REPO_SEAMS.items() for seam in seams if seam.requires_auth
    }

    assert authed == {
        ("microservices-go", "GET /v1/medicine/search"),
        ("microservices-go", "GET /v1/medicine/search-property"),
        ("microservices-go", "GET /v1/medicine/:id"),
        ("spring-support-portal", "GET /api/v1/tickets/search"),
        ("spring-support-portal", "POST /api/v1/admin/import/xml"),
        ("spring-support-portal", "GET /api/v1/attachments/{id}/download"),
    }
    assert all(not seam.requires_auth for seam in REPO_SEAMS["express-ts-sqlite"])
