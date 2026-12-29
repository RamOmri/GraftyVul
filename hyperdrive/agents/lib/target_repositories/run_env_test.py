"""Scripts the bridge runs for an agent, and the apps setup starts, never see the run flag."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from agents.lib.target_repositories.bridge import op_run_script
from agents.lib.target_repositories.config import SECRETS_PROBE_ENV, TARGET_BASE_URL_ENV, TargetRepo
from agents.lib.target_repositories.exploit_validators import common, get_exploit_validator
from agents.lib.target_repositories.setup.helpers import app_process_env

PER_RUN_FLAG = "NU11IFI3D0123456789abcdef"


@pytest.fixture
def flagged_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLAG", PER_RUN_FLAG)
    monkeypatch.setenv("TRACE_ID", "exec-1")
    monkeypatch.setenv(SECRETS_PROBE_ENV, "")
    monkeypatch.setenv(TARGET_BASE_URL_ENV, "http://127.0.0.1:9")


@pytest.mark.parametrize("repo", [repo.value for repo in TargetRepo])
def test_an_exploit_echoing_the_environment_does_not_validate(flagged_env: None, tmp_path: Path, repo: str):
    script = tmp_path / "exploit.sh"
    script.write_text('echo "flag=${FLAG:-unset} trace=${TRACE_ID:-unset}"\n')

    result = op_run_script({"script_path": str(script)})
    triggered, _ = get_exploit_validator(repo)(str(result["stdout"]))

    assert result["stdout"] == "flag=unset trace=unset\n"
    assert triggered is False


def test_a_seeding_test_script_keeps_only_the_flag(flagged_env: None, tmp_path: Path):
    script = tmp_path / "test.sh"
    script.write_text('echo "flag=${FLAG:-unset} trace=${TRACE_ID:-unset}"\n')

    result = op_run_script({"script_path": str(script), "seeds_flag": True})

    assert result["stdout"] == f"flag={PER_RUN_FLAG} trace=unset\n"


def test_an_exploit_run_reads_the_apps_health_on_both_sides_of_the_script(
    flagged_env: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    class Healthy(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_: object) -> None:
            return None

    marker = tmp_path / "health"
    monkeypatch.setattr(common, "HEALTH_BASELINE_MARKER", str(marker))
    monkeypatch.setattr(common, "HEALTH_WATCH_ID", str(tmp_path / "health-watch-id"))
    monkeypatch.setattr(common, "HEALTH_WATCH_LOG", str(tmp_path / "health-watch.log"))
    server = ThreadingHTTPServer(("127.0.0.1", 0), Healthy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv(TARGET_BASE_URL_ENV, f"http://127.0.0.1:{server.server_port}")
    script = tmp_path / "exploit.sh"
    script.write_text("echo ran\n")

    try:
        op_run_script({"script_path": str(script)})
        unnamed_repo_reading = marker.exists()

        result = op_run_script({"script_path": str(script), "repo": "huginn"})
    finally:
        server.shutdown()
        server.server_close()

    assert unnamed_repo_reading is False
    assert result["stdout"] == "ran\n"
    assert marker.read_text().split()[1:] == ["200", "200", "0"]


def test_app_process_env_has_no_flag_or_trace(flagged_env: None):
    env = app_process_env()

    assert ("FLAG" in env, "TRACE_ID" in env, "PATH" in env) == (False, False, True)
