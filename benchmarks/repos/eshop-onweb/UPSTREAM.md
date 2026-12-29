# eShopOnWeb — vendored target repo

Source: https://github.com/dotnet-architecture/eShopOnWeb
Pinned commit: `4da8212117e87d808d4bbc7da6286fd2147ce606`
Target framework: net8.0 LTS

## Modifications vs upstream

- Dropped: `tests/FunctionalTests`, `tests/IntegrationTests`, `tests/PublicApiIntegrationTests`, `.github/`, `.devcontainer/`, `.vscode/`, `infra/`, `azure.yaml`, upstream `docker-compose*.yml`, `Everything.sln`.
- Kept: `tests/UnitTests/` (runs against `ApplicationCore` with in-memory doubles; used as the harness regression gate).
- Provider swap: SQLite -> Postgres via Npgsql.EntityFrameworkCore.PostgreSQL.
- Startup: added `/health` endpoint, removed `UseHttpsRedirection`/`UseHsts`, hardened migrate+seed ordering.
- New container artefacts: `Dockerfile` + `docker-compose.yml` at `repo/` (port 5000 + sibling postgres).
