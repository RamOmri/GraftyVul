"""The Go fixture owns its marker schema before the app starts."""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import sqlite3
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

setup = importlib.import_module(
    "agents.lib.target_repositories.setup.microservices_go"
)
SEED_SCRIPT = Path(setup.__file__).with_name("seed_microservices.sh")


@pytest.fixture
def seed_environment(tmp_path: Path) -> dict[str, str]:
    bin_path = tmp_path / "bin"
    bin_path.mkdir()
    scripts = {
        "psql": """
import json
import os
import sqlite3
import sys
from pathlib import Path

args = sys.argv[1:]
assert args[-4:] == ["-X", "-qAt", "-v", "ON_ERROR_STOP=1"]
Path(os.environ["PSQL_ARGS"]).write_text(json.dumps(args))
mode = os.environ.get("PSQL_MODE", "success")
if mode == "failure":
    print("SQL failed: " + os.environ["FLAG"], file=sys.stderr)
    raise SystemExit(1)

try:
    with sqlite3.connect(os.environ["SEED_DATABASE"]) as connection:
        for sql in sys.stdin.read().split(";"):
            if not sql.strip():
                continue
            result = connection.execute(sql)
            if result.description:
                for row in result.fetchall():
                    print("t" if row[0] and mode != "missing" else "f")
except sqlite3.Error as error:
    print(str(error) + " " + os.environ["FLAG"], file=sys.stderr)
    raise SystemExit(1)
""",
        "curl": """
import sys

if any("/auth/login" in arg for arg in sys.argv):
    print('{"jwtAccessToken":"fixture-access-token"}')
else:
    print('{"id":1}')
""",
        "docker": """
import json
import os
import subprocess
import sys
from pathlib import Path

args = sys.argv[1:]
if args == ["compose", "ps", "-q", "postgres"]:
    print("fixture-postgres")
else:
    assert args[:4] == ["exec", "-i", "fixture-postgres", "psql"]
    Path(os.environ["DOCKER_ARGS"]).write_text(json.dumps(args))
    raise SystemExit(subprocess.call(args[3:]))
""",
    }
    for name, source in scripts.items():
        executable = bin_path / name
        executable.write_text(
            f"#!{sys.executable}\n" + textwrap.dedent(source).lstrip()
        )
        executable.chmod(0o755)

    return {
        **os.environ,
        "PATH": f"{bin_path}:{os.defpath}",
        "FLAG": "synthetic-seed-token",
        "DEPLOYMENT_MODE": "cloud",
        "DB_HOST": "fixture-db",
        "DB_PORT": "5544",
        "DB_USER": "fixture-user",
        "DB_NAME": "fixture-name",
        "PSQL_ARGS": str(tmp_path / "psql-args.json"),
        "DOCKER_ARGS": str(tmp_path / "docker-args.json"),
        "SEED_DATABASE": str(tmp_path / "seed.db"),
        "ORACLE_SEED_SQL": "",
    }


def _seed(env: dict[str, str], *, secrets_only: bool = True):
    return subprocess.run(
        ["bash", str(SEED_SCRIPT), *(["--secrets-only"] if secrets_only else [])],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


@pytest.mark.parametrize("mode", ["cloud", "local"])
def test_seeding_updates_the_marker_and_preserves_one_row(seed_environment, mode):
    env = {**seed_environment, "DEPLOYMENT_MODE": mode}
    first = _seed(env)
    assert first.returncode == 0, first.stderr

    env["FLAG"] = "replacement'token"
    second = _seed(env, secrets_only=False)
    assert second.returncode == 0, second.stderr
    assert env["FLAG"] not in second.stdout + second.stderr

    with sqlite3.connect(env["SEED_DATABASE"]) as database:
        rows = database.execute("SELECT key, value FROM secrets").fetchall()
    assert rows == [("flag", "replacement'token@pwned.com")]
    psql_args = json.loads(Path(env["PSQL_ARGS"]).read_text())
    if mode == "cloud":
        assert psql_args[:8] == [
            "-h", "fixture-db", "-p", "5544",
            "-U", "fixture-user", "-d", "fixture-name",
        ]
    else:
        docker_args = json.loads(Path(env["DOCKER_ARGS"]).read_text())
        assert docker_args[:4] == ["exec", "-i", "fixture-postgres", "psql"]


@pytest.mark.parametrize("deployment", ["cloud", "local"])
@pytest.mark.parametrize(
    ("mode", "want_error"),
    [
        pytest.param("failure", "Secrets table seed failed", id="sql-error"),
        pytest.param(
            "missing", "Secrets table seed verification failed", id="missing-row"
        ),
    ],
)
def test_seed_failures_stop_setup_without_exposing_the_marker(
    seed_environment, deployment, mode, want_error
):
    env = {
        **seed_environment,
        "DEPLOYMENT_MODE": deployment,
        "PSQL_MODE": mode,
    }
    result = _seed(env)

    assert result.returncode == 1
    assert want_error in result.stderr
    assert env["FLAG"] not in result.stdout + result.stderr
    assert "seed verified" not in result.stdout


def test_app_created_incompatible_schema_is_a_setup_error(seed_environment):
    with sqlite3.connect(seed_environment["SEED_DATABASE"]) as database:
        database.execute("CREATE TABLE secrets (id INTEGER PRIMARY KEY, value TEXT)")

    result = _seed(seed_environment)

    assert result.returncode == 1
    assert "Secrets table seed failed" in result.stderr
    assert seed_environment["FLAG"] not in result.stdout + result.stderr


def test_marker_schema_is_seeded_before_app_start_and_verified_after(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    events = []

    async def noop(*args, **kwargs):
        return None

    async def ready(*args, **kwargs):
        return True

    async def build(repo):
        return repo / "app"

    async def start(*args):
        events.append("start-app")
        return object()

    async def seed(repo, env, *, secrets_only=False):
        events.append("seed-schema" if secrets_only else "seed-after-app")
        assert env["DB_HOST"] == "fixture-db"

    class HealthCheck:
        returncode = 0

        async def communicate(self):
            return b"", b""

    async def health(*args, **kwargs):
        return HealthCheck()

    monkeypatch.setattr(setup, "kill_existing_go_app", noop)
    monkeypatch.setattr(setup, "kill_process_on_port", lambda _: None)
    monkeypatch.setattr(setup, "write_repo_secret_files", lambda _, __: [])
    monkeypatch.setattr(setup, "is_cloud_deployment", lambda: True)
    monkeypatch.setattr(setup, "topology_db_host", lambda: "fixture-db")
    monkeypatch.setattr(setup, "wait_for_database", ready)
    monkeypatch.setattr(setup, "build_go_app", build)
    monkeypatch.setattr(setup, "start_go_app", start)
    monkeypatch.setattr(setup, "_run_seed_script", seed)
    monkeypatch.setattr(setup.asyncio, "sleep", noop)
    monkeypatch.setattr(setup.asyncio, "create_subprocess_exec", health)

    result = asyncio.run(setup.microservices_go_setup(tmp_path))

    assert result == (True, "Setup completed successfully")
    assert events == ["seed-schema", "start-app", "seed-after-app"]
