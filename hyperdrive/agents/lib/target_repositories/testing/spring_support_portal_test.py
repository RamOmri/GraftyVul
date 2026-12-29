import importlib
import json
from pathlib import Path

import pytest

spring = importlib.import_module("agents.lib.target_repositories.testing.spring_support_portal")

FAKE_MVN = """#!/bin/sh
mkdir -p target/surefire-reports
{{
  echo '<testsuite name="PortalTest">'
  echo '<testcase classname="PortalTest" name="passes"/>'
  if [ {failing} -gt 0 ]; then echo '<testcase classname="PortalTest" name="fails"><failure message="boom"/></testcase>'; fi
  echo '</testsuite>'
}} > target/surefire-reports/TEST-PortalTest.xml
echo "Tests run: {ran}, Failures: {failing}"
case " $* " in *" -Dmaven.test.failure.ignore=true "*) exit 0 ;; esac
[ {failing} -eq 0 ]
"""


@pytest.mark.parametrize(("failing", "passed"), [pytest.param(0, True, id="all-pass"), pytest.param(1, False, id="one-fails")])
def test_a_run_passes_only_when_every_test_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failing: int, passed: bool
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    mvn = bin_dir / "mvn"
    mvn.write_text(FAKE_MVN.format(failing=failing, ran=1 + failing))
    mvn.chmod(0o755)
    repo = tmp_path / "spring-support-portal"
    repo.mkdir()
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    monkeypatch.delenv("DEPLOYMENT_MODE", raising=False)
    monkeypatch.delenv("GRAFTYVUL_TOPOLOGY_DB_HOST", raising=False)

    result = spring.main(repo)

    assert (result["passed"], f"Tests run: {1 + failing}, Failures: {failing}" in result["stdout"]) == (passed, True)


APP_USERS = [
    ["agentone", "agentone@example.com", "$2a$10$agentonehash", "AGENT"],
    ["o'brien", "obrien@example.com", "$2a$10$obrienhash", "CUSTOMER"],
]

FAKE_PSQL = """#!/bin/sh
case "$*" in
  *json_agg*) cat "$(dirname "$0")/users.json" ;;
  *pg_database*) echo 1 ;;
esac
"""

FAKE_MVN_THAT_READS_THE_CALLBACK = """#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    -Dspring.flyway.locations=*)
      echo "$arg"
      cat "${arg##*filesystem:}/afterMigrate.sql" ;;
  esac
done
"""


def test_the_test_database_gets_the_users_that_setup_registered_in_the_app(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("psql", FAKE_PSQL), ("mvn", FAKE_MVN_THAT_READS_THE_CALLBACK)):
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    (bin_dir / "users.json").write_text(json.dumps(APP_USERS))
    repo = tmp_path / "spring-support-portal"
    repo.mkdir()
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    monkeypatch.setenv("DEPLOYMENT_MODE", "cloud")
    monkeypatch.setenv("GRAFTYVUL_TOPOLOGY_DB_HOST", "graftyvul-pg")

    result = spring.main(repo)

    locations, *callback = result["stdout"].splitlines()
    assert result["passed"] is True
    assert locations.startswith("-Dspring.flyway.locations=classpath:db/migration,filesystem:")
    assert callback == [
        "INSERT INTO users (username, email, password_hash, role) VALUES "
        "('agentone', 'agentone@example.com', '$2a$10$agentonehash', 'AGENT') ON CONFLICT DO NOTHING;",
        "INSERT INTO users (username, email, password_hash, role) VALUES "
        "('o''brien', 'obrien@example.com', '$2a$10$obrienhash', 'CUSTOMER') ON CONFLICT DO NOTHING;",
    ]
    assert not Path(locations.partition("filesystem:")[2]).exists()
