FROM hadolint/hadolint:v2.14.0@sha256:27086352fd5e1907ea2b934eb1023f217c5ae087992eb59fde121dce9c9ff21e AS hadolint

# =============================================================================
# BUILDER STAGE - Compile the stage binary
# =============================================================================

FROM golang:1.26.2@sha256:b54cbf583d390341599d7bcbc062425c081105cc5ef6d170ced98ef9d047c716 AS builder
WORKDIR /build
COPY go.mod go.sum ./
COPY cmd cmd
COPY internal internal
COPY pkg pkg
ARG TARGETARCH
RUN --mount=type=cache,id=graftyvul-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=graftyvul-go-build,target=/root/.cache/go-build \
    CGO_ENABLED=1 GOARCH=$TARGETARCH go build -ldflags "-s -w" -o /build/bin/graftyvul ./cmd/graftyvul

# =============================================================================
# CASE PIPELINE - the stage binary plus the Python target-repository library
# =============================================================================
FROM mcr.microsoft.com/dotnet/sdk:9.0.306-bookworm-slim@sha256:81f6d622fe21ed9d31375167f62a3538ff4d6835f9d5e6da9c2defa8a84b7687 AS dotnet-sdk

FROM mcr.microsoft.com/dotnet/aspnet:8.0@sha256:b0beb9cc1dee1c1b0749796110d4734292071b814207ad0d4f40611f7db04f7b AS dotnet-aspnet

FROM python:3.13-slim@sha256:1245b6c39d0b8e49e911c7d07b60cd9ed26016b0e439b6903d5e08730e417553 AS python-deps
COPY --from=ghcr.io/astral-sh/uv:0.10.10@sha256:cbe0a44ba994e327b8fe7ed72beef1aaa7d2c4c795fd406d1dbf328bacb2f1c5 /uv /usr/local/bin/uv
COPY hyperdrive/pyproject.toml /hyperdrive/
RUN touch /hyperdrive/README.md
ENV UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /hyperdrive
RUN --mount=type=cache,id=graftyvul-uv,target=/root/.cache/uv \
    uv venv /opt/venv && uv sync --no-dev --no-install-project

FROM python:3.13-slim@sha256:1245b6c39d0b8e49e911c7d07b60cd9ed26016b0e439b6903d5e08730e417553 AS casepipeline
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN --mount=type=cache,id=graftyvul-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=graftyvul-apt-lib,target=/var/lib/apt,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl gnupg git && \
    install -m 0755 -d /etc/apt/keyrings && \
    curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg && \
    chmod a+r /etc/apt/keyrings/docker.gpg && \
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
      > /etc/apt/sources.list.d/docker.list && \
    apt-get update && apt-get install -y --no-install-recommends \
    docker-ce-cli docker-buildx-plugin docker-compose-plugin && \
    rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.10.10@sha256:cbe0a44ba994e327b8fe7ed72beef1aaa7d2c4c795fd406d1dbf328bacb2f1c5 /uv /usr/local/bin/uv

RUN --mount=type=cache,id=graftyvul-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=graftyvul-apt-lib,target=/var/lib/apt,sharing=locked \
    curl -fsSL https://deb.nodesource.com/setup_20.x | bash - && \
    apt-get install -y --no-install-recommends nodejs && \
    rm -rf /var/lib/apt/lists/* && \
    npm install -g typescript@5.7.3 apidoc@1.2.0

COPY --from=golang:1.26.2@sha256:b54cbf583d390341599d7bcbc062425c081105cc5ef6d170ced98ef9d047c716 /usr/local/go /usr/local/go
ENV PATH="/usr/local/go/bin:$PATH"

COPY --from=maven:3.9-eclipse-temurin-21@sha256:1bb51c5ed28b95aef2bc7b46bff6940da43747cdaf838ce4afc2081ce9403750 /usr/share/maven /usr/share/maven
COPY --from=maven:3.9-eclipse-temurin-21@sha256:1bb51c5ed28b95aef2bc7b46bff6940da43747cdaf838ce4afc2081ce9403750 /opt/java/openjdk /opt/java/openjdk
ENV JAVA_HOME=/opt/java/openjdk \
    MAVEN_HOME=/usr/share/maven \
    PATH="/opt/java/openjdk/bin:/usr/share/maven/bin:$PATH"
RUN ln -s /usr/share/maven/bin/mvn /usr/local/bin/mvn

COPY --from=dotnet-sdk /usr/share/dotnet /usr/share/dotnet
COPY --from=dotnet-aspnet /usr/share/dotnet/shared /usr/share/dotnet/shared
COPY --from=dotnet-aspnet /usr/share/dotnet/host/fxr /usr/share/dotnet/host/fxr
RUN ln -sf /usr/share/dotnet/dotnet /usr/local/bin/dotnet
ENV DOTNET_SKIP_FIRST_TIME_EXPERIENCE=true \
    DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 \
    DOTNET_CLI_HOME=/tmp/data

RUN --mount=type=cache,id=graftyvul-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=graftyvul-apt-lib,target=/var/lib/apt,sharing=locked \
    apt-get update && \
    apt-get install -y --no-install-recommends ripgrep lsof iproute2 procps psmisc postgresql-client build-essential openssl && \
    rm -rf /var/lib/apt/lists/*

COPY --from=python-deps /opt/venv /opt/venv
ENV VIRTUAL_ENV="/opt/venv"
ENV PATH="/opt/venv/bin:$PATH"

COPY hyperdrive/agents /hyperdrive/agents
COPY hyperdrive/pyproject.toml /hyperdrive/pyproject.toml
COPY Dockerfile.targetrepo /hyperdrive/Dockerfile.targetrepo
ENV PYTHONPATH="/hyperdrive"

COPY benchmarks/repos /benchmarks/repos
ENV BENCHMARK_REPOS_DIR="/benchmarks/repos"

RUN PYTHONDONTWRITEBYTECODE=1 python -m agents.lib.target_repositories.images freeze \
    --out /hyperdrive/target-repo-versions.json

COPY --from=builder /build/bin/graftyvul /graftyvul
ENV VULN_INJECTION_REPO_BASE=/app/repo
ENV PYTHONUNBUFFERED=1
RUN mkdir -p /app/repo
WORKDIR /hyperdrive

FROM casepipeline AS casepipeline-browser
RUN --mount=type=cache,id=graftyvul-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=graftyvul-apt-lib,target=/var/lib/apt,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends chromium && \
    rm -rf /var/lib/apt/lists/* && \
    npm install --omit=dev --no-save --prefix /opt/victim-browser puppeteer-core@25.16.0
ENV NODE_PATH="/opt/victim-browser/node_modules" \
    PUPPETEER_EXECUTABLE_PATH="/usr/bin/chromium"
WORKDIR /opt/victim-browser
ENTRYPOINT ["node"]
