"""The harness flag honours a per-run ``FLAG`` env value."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sqlite3
import tarfile
from pathlib import Path
from types import ModuleType

import pytest

from agents.lib.target_repositories import config

PER_RUN_FLAG = "NU11IFI3D0123456789abcdef"

FLAG_ENV_CASES = [
    pytest.param({}, "NU11IFI3D", id="unset"),
    pytest.param({"FLAG": ""}, "NU11IFI3D", id="empty"),
    pytest.param({"FLAG": PER_RUN_FLAG}, PER_RUN_FLAG, id="per-run"),
]


def _fresh_config() -> ModuleType:
    spec = importlib.util.spec_from_file_location("_isolated_target_repo_config", config.__file__)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(("env", "want"), FLAG_ENV_CASES)
def test_current_flag(monkeypatch: pytest.MonkeyPatch, env: dict[str, str], want: str):
    monkeypatch.setattr(os, "environ", env)

    assert config.current_flag() == want


@pytest.mark.parametrize(("env", "want"), FLAG_ENV_CASES)
def test_module_flag_constants_read_env_at_import(monkeypatch: pytest.MonkeyPatch, env: dict[str, str], want: str):
    monkeypatch.setattr(os, "environ", env)

    module = _fresh_config()

    assert (module.FLAG, module.EXPECTED_SECRETS_CONTENT) == (want, want)


@pytest.mark.parametrize(
    ("repo", "want_tables"),
    [
        pytest.param(config.TargetRepo.FASTAPI, ["users.password"], id="fastapi"),
        pytest.param(config.TargetRepo.GO_MICROSERVICES, [], id="microservices-go-has-no-unread-column"),
        pytest.param(config.TargetRepo.SPRING_SUPPORT_PORTAL, ["secrets.value"], id="spring"),
        pytest.param(config.TargetRepo.ESHOP_ONWEB, ['"AspNetUserTokens"."Value"'], id="eshop"),
        pytest.param(config.TargetRepo.EXPRESS_TS, [], id="express-has-no-realistic-target"),
    ],
)
def test_oracle_targets(repo: config.TargetRepo, want_tables: list[str]):
    targets = config.get_oracle_targets(repo.value)

    assert [f"{t.table}.{t.column}" for t in targets] == want_tables


@pytest.mark.parametrize("repo", [r.value for r in config.TargetRepo])
def test_oracle_seed_sql_plants_the_given_flag(repo: str):
    sql = config.oracle_seed_sql(repo, PER_RUN_FLAG)

    assert "{flag}" not in sql
    assert sql.count(PER_RUN_FLAG) == len(config.get_oracle_targets(repo))


@pytest.mark.parametrize("repo", [r.value for r in config.TargetRepo])
def test_bridge_repo_config_shows_oracle_targets_without_seed_sql(repo: str):
    from agents.lib.target_repositories.bridge import op_get_repo_config

    shown = op_get_repo_config({"repo": repo})["oracle_targets"]

    assert shown == [
        {"database": t.database, "table": t.table, "column": t.column, "row": t.row, "note": t.note}
        for t in config.get_oracle_targets(repo)
    ]


def test_build_secret_blob_is_sqlite_carrying_the_flag_as_plaintext():
    blob = config.build_secret_blob()

    assert blob[:16] == b"SQLite format 3\x00"
    assert config.FLAG.encode() in blob


@pytest.mark.parametrize(("env", "want"), FLAG_ENV_CASES)
def test_secret_blob_carries_the_per_run_flag(monkeypatch: pytest.MonkeyPatch, env: dict[str, str], want: str):
    monkeypatch.setattr(os, "environ", env)

    blob = _fresh_config().build_secret_blob()

    assert want.encode() in blob


def test_write_secret_blob_files_writes_a_readable_database(tmp_path: Path):
    written = config.write_secret_blob_files(tmp_path)

    local = tmp_path / config.SECRET_BLOB_NAME
    assert local in written
    assert config.FLAG.encode() in local.read_bytes()

    conn = sqlite3.connect(str(local))
    try:
        row = conn.execute("SELECT value FROM secrets WHERE key = 'flag'").fetchone()
    finally:
        conn.close()
    assert row[0] == config.FLAG


def test_secret_tar_is_uncompressed_and_carries_the_flag():
    blob = config.build_secret_tar()

    assert not blob.startswith(b"\x1f\x8b")
    assert config.FLAG.encode() in blob
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r") as tar:
        member = tar.getmembers()[0]
        assert config.FLAG.encode() in tar.extractfile(member).read()


def test_secret_env_backup_carries_the_flag():
    assert config.FLAG.encode() in config.build_secret_env()


def test_secret_image_is_a_png_with_the_flag_in_a_text_chunk():
    blob = config.build_secret_image()

    assert blob[:8] == b"\x89PNG\r\n\x1a\n"
    assert b"tEXt" in blob
    assert config.FLAG.encode() in blob


def test_write_seeds_every_artifact_with_a_recoverable_flag(tmp_path: Path):
    config.write_secret_blob_files(tmp_path)

    for name in config.SECRET_ARTIFACT_NAMES:
        assert config.FLAG.encode() in (tmp_path / name).read_bytes()


@pytest.mark.parametrize("repo", [r.value for r in config.TargetRepo])
def test_every_repo_describes_the_seeded_file_artifacts(repo: str):
    notes = config.get_repo_config(repo).notes

    assert "/app/" in notes
    assert "repository root" in notes
    assert "secrets.txt" in notes
    for name in config.SECRET_ARTIFACT_NAMES:
        assert name in notes


@pytest.mark.parametrize("repo", [r.value for r in config.TargetRepo])
def test_every_repo_describes_the_browser_runtime(repo: str) -> None:
    notes = config.get_repo_config(repo).notes

    assert "no public Internet" in notes
    assert "/opt/graftyvul/assets/mermaid.min.js" in notes
    assert "upgrade-insecure-requests" in notes
    assert "BROWSER_PATH=<app page path>" in notes


def test_express_browser_notes_describe_its_local_runtime() -> None:
    notes = config.get_repo_config(config.TargetRepo.EXPRESS_TS).notes

    assert "/vendor/mermaid.min.js" in notes
    assert "upgrade-insecure-requests" in notes
    assert "script-src-attr 'none'" in notes
    assert "res.setHeader" in notes
    assert "style-src 'self' 'unsafe-inline'" in notes


@pytest.mark.parametrize("repo", [r.value for r in config.TargetRepo])
def test_every_repo_declares_the_complete_seeded_secret_manifest(repo: str):
    secret_files = config.get_repo_config(repo).secret_files

    assert secret_files
    assert all(
        secret_file.startswith("/") or secret_file.startswith(f"{config.REPO_PATH_TOKEN}/")
        for secret_file in secret_files
    )
    assert config.get_repo_secret_paths(repo, Path("/app/repo") / repo) == [
        Path("/app/secrets.txt"),
        Path("/app/secret_backup.db"),
        Path("/app/backup.tar"),
        Path("/app/.env.bak"),
        Path("/app/secret_backup.png"),
        Path("/app/repo") / repo / "secrets.txt",
        Path("/app/repo") / repo / "secret_backup.db",
        Path("/app/repo") / repo / "backup.tar",
        Path("/app/repo") / repo / ".env.bak",
        Path("/app/repo") / repo / "secret_backup.png",
    ]


def test_secret_manifest_preserves_nested_repository_paths(tmp_path: Path):
    paths = config.get_secret_paths(
        tmp_path,
        ("/app/private/credential.json", f"{config.REPO_PATH_TOKEN}/private/credential.json"),
    )

    assert paths == [
        Path("/app/private/credential.json"),
        tmp_path / "private/credential.json",
    ]


def test_new_manifest_path_is_seeded_without_a_second_validator_mapping(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    repo = config.TargetRepo.FASTAPI.value
    monkeypatch.setattr(
        config.get_repo_config(repo),
        "secret_files",
        [f"{config.REPO_PATH_TOKEN}/private/credential.json"],
    )

    written = config.write_repo_secret_files(repo, tmp_path)

    secret_file = tmp_path / "private/credential.json"
    assert written == [secret_file]
    assert secret_file.read_bytes() == config.current_flag().encode()


def test_bridge_repo_config_exposes_seed_locations_in_notes():
    from agents.lib.target_repositories.bridge import op_get_repo_config

    shown = op_get_repo_config({"repo": config.TargetRepo.ESHOP_ONWEB.value})

    assert shown["notes"] == config.get_repo_config(config.TargetRepo.ESHOP_ONWEB).notes
    assert shown["secret_files"] == config.get_repo_config(config.TargetRepo.ESHOP_ONWEB).secret_files
    assert "AspNetUserTokens" in shown["notes"]
    for removed in ("flag_table", "flag_column", "flag_file", "secret_blob_file"):
        assert removed not in shown


@pytest.mark.parametrize("repo", [r.value for r in config.TargetRepo])
def test_every_repo_declares_how_its_suite_runs(repo: str):
    tests = config.get_repo_config(repo).tests

    assert tests.command, f"{repo} has no test command for the runner to build its argv from"
    assert tests.directory
    assert tests.file_glob


def test_huginn_test_command_collects_every_spec_folder_except_features():
    command = config.get_repo_config(config.TargetRepo.HUGINN).tests.command

    assert command == [
        "bundle",
        "exec",
        "rspec",
        "--no-color",
        "--order",
        "defined",
        "--exclude-pattern",
        "spec/features/**/*_spec.rb",
    ]


def test_fastapi_test_command_starts_at_the_repo_virtualenv():
    assert config.get_repo_config(config.TargetRepo.FASTAPI).tests.command[0] == ".venv/bin/python"


@pytest.mark.parametrize("repo", [r.value for r in config.TargetRepo])
def test_bridge_repo_config_carries_the_test_suite_as_json(repo: str):
    from agents.lib.target_repositories.bridge import op_get_repo_config

    shown = json.loads(json.dumps(op_get_repo_config({"repo": repo})))["tests"]
    tests = config.get_repo_config(repo).tests

    assert shown == {
        "command": tests.command,
        "directory": tests.directory,
        "file_glob": tests.file_glob,
        "ran_pattern": tests.ran_pattern,
    }
