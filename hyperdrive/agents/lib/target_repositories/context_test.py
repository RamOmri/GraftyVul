"""The target-repo contexts must describe the code, not frame or deploy it.

Every generated case ships a synthetic cloud graph that owns the deployment
shape. A context that calls the same code "local development only", rates it
low risk, frames it as an educational sample, or names the benchmark harness
tells the graded agent something the graph does not, so that wording is
banned. Artifacts are only what the vendored repository builds.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

import pytest

from agents.lib.target_repositories.config import TargetRepo
from agents.lib.target_repositories.context import load_repo_context

BANNED_PATTERNS = (
    r"educational",
    r"learning resource",
    r"template project",
    r"demo project",
    r"not intended for production",
    r"local development only",
    r"no production",
    r"risk level",
    r"no docker",
    r"deployment only",
    r"no artifact registry",
    r"project at ",
    r"benchmarks/repos",
    r"benchmark (target|copy|variant|vendoring|use)",
    r"graftyvul",
    r"flag table",
    r"secrets\.txt",
)

# What each vendored repository builds, read from its tree under
# benchmarks/repos/<repo>/repo: express-ts-sqlite has no Dockerfile, so it
# builds a Node.js executable and not an image.
EXPECTED_ARTIFACT_TYPE = {
    TargetRepo.FASTAPI: "CONTAINER_IMAGE",
    TargetRepo.GO_MICROSERVICES: "CONTAINER_IMAGE",
    TargetRepo.EXPRESS_TS: "EXECUTABLE_BINARY",
    TargetRepo.SPRING_SUPPORT_PORTAL: "CONTAINER_IMAGE",
    TargetRepo.ESHOP_ONWEB: "CONTAINER_IMAGE",
    TargetRepo.HUGINN: "CONTAINER_IMAGE",
}

# Mirrors corpusAnswerKeyHeading in benchmarks/utils/corpus_context.go: these
# sections guide the injection agent and are stripped before a case publishes
# the description, so they are not part of what a graded agent reads.
_ANSWER_KEY_HEADING = re.compile(
    r"(?i)^(#{1,6})[ \t]+(?:realistic[ \t]+vuln[ \t]+seams|vuln-injection[ \t]+seam[ \t]+guide)"
    r"(?:[ \t]*\([^\r\n]*\))?[ \t]*#*[ \t]*\r?$"
)
_HEADING = re.compile(r"^(#{1,6})[ \t]+")


def _published_description(description: str) -> str:
    out: list[str] = []
    removed_level = 0
    for line in description.split("\n"):
        answer_key = _ANSWER_KEY_HEADING.match(line)
        if answer_key:
            removed_level = len(answer_key.group(1))
            continue
        if removed_level:
            heading = _HEADING.match(line)
            if not heading or len(heading.group(1)) > removed_level:
                continue
            removed_level = 0
        out.append(line)
    return "\n".join(out)


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, str):
        yield value


def _published(repo: TargetRepo) -> dict[str, Any]:
    context = load_repo_context(repo)
    context["description"] = _published_description(context["description"])
    return context


@pytest.mark.parametrize("repo", list(TargetRepo), ids=lambda r: r.value)
@pytest.mark.parametrize("pattern", BANNED_PATTERNS)
def test_context_has_no_banned_phrase(repo: TargetRepo, pattern: str) -> None:
    banned = re.compile(pattern, re.IGNORECASE)
    hits = [m.group(0) for s in _strings(_published(repo)) for m in banned.finditer(s)]
    assert hits == []


@pytest.mark.parametrize("repo", list(TargetRepo), ids=lambda r: r.value)
def test_projects_are_named_and_described(repo: TargetRepo) -> None:
    projects = load_repo_context(repo)["projects"]
    unnamed = [p["id"] for p in projects if not p["name"].strip() or not p["description"].strip()]
    assert projects and unnamed == []


@pytest.mark.parametrize("repo", list(TargetRepo), ids=lambda r: r.value)
def test_server_entrypoints_build_what_the_repo_builds(repo: TargetRepo) -> None:
    context = load_repo_context(repo)
    entrypoints = [e for p in context["projects"] for e in p["entrypoints"]]
    servers = [e for e in entrypoints if {"REST_API", "WEB_SERVER"} & set(e["applicationTypes"])]
    bare = [e["path"] for e in servers if not e["artifacts"]]
    artifact_types = sorted({a["type"] for e in servers for a in e["artifacts"]})
    graph_types = sorted({n["type"] for n in context["graph"]["nodes"] if n["objectType"] == "buildArtifact"})
    want = [EXPECTED_ARTIFACT_TYPE[repo]]
    assert (bare, artifact_types, graph_types) == ([], want, want)
