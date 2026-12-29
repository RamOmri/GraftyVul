.PHONY: help build clean format format-go lint lint-go lint-docker test unit-go inttest docker-case-pipeline-browser case-pipeline-local case-pipeline-local-guard case-pipeline-batch case-pipeline-sweep target-repo-local

LOCAL_BROWSER_IMAGE ?= graftyvul-browser-local

# A command-line-provided variable is auto-exported into the environment of
# every child process Make spawns -- not just the ones that reference it --
# and computing that environment string fully expands the value, `$(shell)`
# calls included. `override ... := $(value ...)` rebinds each selector to its
# own literal text via simple (immediate) assignment -- inert once frozen, so
# no later reference can trigger $(shell).
override test := $(value test)
override stage := $(value stage)
override tests := $(value tests)

help: ## Show help message
	@awk '/^###/ {printf "\n\033[1m%s\033[0m\n", substr($$0, 5)} /^[a-zA-Z0-9._-]+:.*##/ {printf "  \033[36m%-40s\033[0m %s\n", substr($$1, 1, length($$1)-1), substr($$0, index($$0, "##") + 3)}' $(MAKEFILE_LIST)

REPO_ROOT := $(CURDIR)

GO_BUILD_LDFLAGS := -ldflags "-s -w"
GO_BUILD_CGO := CGO_ENABLED=1 go build $(GO_BUILD_LDFLAGS)

benchmark_shq = '$(subst ','"'"',$(1))'

## Build

build: ## Build the stage binary into bin/graftyvul
	$(GO_BUILD_CGO) -o bin/graftyvul ./cmd/graftyvul

## Docker

docker-case-pipeline-browser: ## Build the local victim-browser runtime used by browser-proof cases
	docker build --target casepipeline-browser -t $(LOCAL_BROWSER_IMAGE) --file Dockerfile .

# Runs the stage binary on this host. The stage prints its result to stdout
# unless GRAFTYVUL_RESULT_FILE names a file. DEPLOYMENT_MODE stays unset, so the
# host side starts no native database; the app container selects its own mode
# through the Docker realizer.
#
# The Docker realizer runs here, so the injector stands up the topology, runs the
# exploit against the app and validates it before it submits. This target builds
# the per-target-repository app image on the host and points
# GRAFTYVUL_SELF_IMAGE at the local tag, so GRAFTYVUL_ENABLE_TOPOLOGY can be set
# with no registry.
#
# Setup writes the configured secret artifacts below /app, and the validator
# checks the configured manifest. A host where /app is not writable gets a
# private bind mount over it through a user namespace. Nothing on the host
# changes and no sudo is needed. The artifacts then land in LOCAL_APP_DIR.
GRAFTYVUL_RUN_ID ?=
LOCAL_APP_DIR ?= $(CURDIR)/.local-app$(if $(GRAFTYVUL_RUN_ID),/$(GRAFTYVUL_RUN_ID))
LOCAL_REPO_DIR ?= $(CURDIR)/.local-repo$(if $(GRAFTYVUL_RUN_ID),/$(GRAFTYVUL_RUN_ID))
CASE_PIPELINE_LOCAL_OFFLINE = LLM_BACKEND=$${LLM_BACKEND:-compat} \
	UV_OFFLINE=1 \
	GRAFTYVUL_OFFLINE=1 \
	GOPROXY=off \
	GONOPROXY=none \
	GOSUMDB=off \
	GOMODCACHE=$$(go env GOMODCACHE) \
	AWS_CONFIG_FILE=/dev/null \
	AWS_SHARED_CREDENTIALS_FILE=/dev/null \
	AWS_EC2_METADATA_DISABLED=true \
	env -u AWS_PROFILE -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN \
	-u AWS_CONTAINER_CREDENTIALS_FULL_URI -u AWS_CONTAINER_CREDENTIALS_RELATIVE_URI -u AWS_WEB_IDENTITY_TOKEN_FILE
CASE_PIPELINE_LOCAL_OFFLINE_IMAGES = "$${GRAFTYVUL_SELF_IMAGE:-graftyvul-targetrepo-local:$(value repo)}" \
	"$${GRAFTYVUL_BROWSER_IMAGE:-$(LOCAL_BROWSER_IMAGE)}" postgres:16 localstack/localstack:3
case-pipeline-local: case-pipeline-local-guard ## Run one case-pipeline stage on this host (stage=<stage> repo=<target repo>, then context=<JSON code context file>, or prompt= cwe=). tests=<dir> replaces the code context's test suite with source repository tests, for stage=vuln-injection only. offline=1 runs vuln-injection on a local model with no network. Writes the artifacts to artifacts/ unless GRAFTYVUL_ARTIFACT_DIR names another folder
	set -eu; \
	export BUILDX_BUILDER=default; \
	repo=$(call benchmark_shq,$(value repo)); \
	self_image="$${GRAFTYVUL_SELF_IMAGE:-graftyvul-targetrepo-local:$$repo}"; \
	if [ -z "$${GRAFTYVUL_SELF_IMAGE:-}" ]; then \
		want=$$($(TARGET_REPO_LOCAL_VERSION)); \
		have=$$(docker image inspect --format '{{index .Config.Labels "org.graftyvul.image-version"}}' "$$self_image" 2>/dev/null || true); \
		if [ "$$have" != "$$want" ]; then \
			if [ -n "$(filter 1,$(offline))" ]; then \
				echo "offline=1 found $$self_image built from other source: its label is $${have:-missing} and the working tree is $$want. Rebuild it while online with: make target-repo-local repo=$$repo"; \
				exit 1; \
			fi; \
			if [ -n "$(GRAFTYVUL_RUN_ID)" ]; then \
				echo "GRAFTYVUL_RUN_ID is set, so other executions share this host, and $$self_image is built from other source: its label is $${have:-missing} and the working tree is $$want. Two executions building one tag repoint it under each other. Build it once first with: make target-repo-local repo=$$repo"; \
				exit 1; \
			fi; \
			$(MAKE) --no-print-directory target-repo-local repo="$$repo"; \
		fi; \
	else \
		docker image inspect "$$self_image" >/dev/null 2>&1 || \
			docker build -f $(CURDIR)/Dockerfile.targetrepo --target "$$repo" -t "$$self_image" $(REPO_ROOT); \
	fi; \
	if [ -z "$${GRAFTYVUL_BROWSER_IMAGE:-}" ]; then \
		browser_image="$(LOCAL_BROWSER_IMAGE)"; \
		export GRAFTYVUL_BROWSER_IMAGE="$$browser_image"; \
		$(if $(filter 1,$(offline)),,export GRAFTYVUL_BROWSER_BUILD_CONTEXT="$(REPO_ROOT)";) \
	fi; \
	if [ ! -w /app ] && [ -z "$${GRAFTYVUL_LOCAL_APP:-}" ] && command -v unshare >/dev/null 2>&1; then \
		mkdir -p $(LOCAL_APP_DIR); \
		GRAFTYVUL_LOCAL_APP=1 \
		GRAFTYVUL_SELF_IMAGE="$$self_image" \
		TRACE_ID=$${TRACE_ID:-local-$$(date -u +%Y%m%d-%H%M%S)$(if $(GRAFTYVUL_RUN_ID),-$$$$)} \
		VERSION=$${VERSION:-local} \
		exec unshare -Urm --map-root-user bash -c \
			'mount --bind $(LOCAL_APP_DIR) /app && exec $(MAKE) --no-print-directory case-pipeline-local'; \
	fi; \
	cwe=$(call benchmark_shq,$(value cwe)); \
	context=$(call benchmark_shq,$(value context)); \
	if [ -n "$$context" ]; then \
		FINDING_ID=$$(jq -r .finding_id "$$context"); \
		DEPLOYMENT_ID="$${DEPLOYMENT_ID:-local}"; \
		CODE_CONTEXT_FILE=$$(realpath "$$context"); \
		cwe="$${cwe:-$$(jq -r .cwe "$$context")}"; \
		unset CODE_CONTEXT_JSON; \
		export FINDING_ID DEPLOYMENT_ID CODE_CONTEXT_FILE; \
	fi; \
	CGO_ENABLED=1 \
	TRACE_ID=$${TRACE_ID:-local-$$(date -u +%Y%m%d-%H%M%S)$(if $(GRAFTYVUL_RUN_ID),-$$$$)} \
	VERSION=$${VERSION:-local} \
	GRAFTYVUL_ARTIFACT_DIR=$${GRAFTYVUL_ARTIFACT_DIR:-$(CURDIR)/artifacts} \
	VULN_INJECTION_REPO_BASE=$${VULN_INJECTION_REPO_BASE:-$(LOCAL_REPO_DIR)} \
	GRAFTYVUL_RUN_ID=$(GRAFTYVUL_RUN_ID) \
	GRAFTYVUL_RUN_LOG=$${GRAFTYVUL_RUN_LOG:-$(CURDIR)/.local-runs.jsonl} \
	GRAFTYVUL_CACHE_SUFFIX=$${GRAFTYVUL_CACHE_SUFFIX:-$(GRAFTYVUL_RUN_ID)} \
	BENCHMARK_REPOS_DIR=$(REPO_ROOT)/benchmarks/repos \
	HYPERDRIVE_PATH=$(REPO_ROOT)/hyperdrive \
	GRAFTYVUL_ENABLE_TOPOLOGY=1 \
	GRAFTYVUL_SELF_IMAGE="$$self_image" \
	TARGET_REPO=$(call benchmark_shq,$(value repo)) \
	CWE="$$cwe" \
	VULN_PROMPT=$(call benchmark_shq,$(value prompt)) \
	FINDING_ID=$${FINDING_ID:-$(call benchmark_shq,$(value finding))} \
	DEPLOYMENT_ID=$${DEPLOYMENT_ID:-$(call benchmark_shq,$(value deployment))} \
	GRAFTYVUL_SOURCE_TESTS_DIR=$(call benchmark_shq,$(value tests)) \
	$(if $(filter 1,$(offline)),$(CASE_PIPELINE_LOCAL_OFFLINE)) \
	go run ./cmd/graftyvul --workflow $(stage)

case-pipeline-local-guard:
	@test -n "$(stage)" || { echo "stage= is required, e.g. stage=vuln-injection"; exit 1; }
	@test -z "$(filter 1,$(offline))" || test "$(stage)" = vuln-injection || { echo "offline=1 runs only stage=vuln-injection"; exit 1; }
	@test -z "$(filter 1,$(offline))" || { set_vars=$$(env | grep -oE '^(GRAFTYVUL_TARGET_REPO_REGISTRY|OTEL_EXPORTER_OTLP_ENDPOINT|[A-Z0-9_]+_PARAM(ETER)?_NAME)=.' | cut -d= -f1 | tr '\n' ' '); \
		test -z "$$set_vars" || { echo "offline=1 refuses to start while these are set, because each one makes the run reach the network: $$set_vars"; exit 1; }; }
	@test -z "$(filter 1,$(offline))" || for image in $(CASE_PIPELINE_LOCAL_OFFLINE_IMAGES); do \
		case "$$image" in */*) case "$${image%%/*}" in *.*|*:*) echo "offline=1 needs local images, but $$image names a registry"; exit 1;; esac;; esac; \
		docker image inspect "$$image" >/dev/null 2>&1 || { echo "offline=1 needs the image $$image on this host. Build it while online with make target-repo-local and make docker-case-pipeline-browser, or docker load it."; exit 1; }; done
	@test -n "$(value repo)" || { echo "repo= is required, e.g. repo=express-ts-sqlite"; exit 1; }
	@test -z "$(GRAFTYVUL_RUN_ID)" || printf '%s' "$(GRAFTYVUL_RUN_ID)" | grep -qE '^[A-Za-z0-9_-]+$$' || { echo "GRAFTYVUL_RUN_ID must match [A-Za-z0-9_-]+, because it becomes a directory name and a docker volume name"; exit 1; }
	@test -d /app || { echo "/app has to exist: setup writes configured secret artifacts there. Create it once with: sudo mkdir -p /app"; exit 1; }
	@test -z "$(value context)" || jq -e '.finding_id | strings | length > 0' $(call benchmark_shq,$(value context)) >/dev/null || { echo "context= must be a readable JSON code context file with a finding_id"; exit 1; }
	@test -z $(call benchmark_shq,$(value tests)) || test "$(stage)" = vuln-injection || { echo "tests= works only with stage=vuln-injection"; exit 1; }
	@test -z $(call benchmark_shq,$(value tests)) || test -d $(call benchmark_shq,$(value tests)) || { echo "tests= must name a folder of source repository tests"; exit 1; }
	@test -z $(call benchmark_shq,$(value tests)) || test -n $(call benchmark_shq,$(value context)$(value finding))"$${CODE_CONTEXT_JSON:-}$${CODE_CONTEXT_FILE:-}$${FINDING_ID:-}" || { echo "tests= needs context=, because prompt= has no code context"; exit 1; }
	@test -z "$(value prompt)" || test -n "$(value cwe)" || { echo "cwe= is required with prompt=, e.g. cwe=CWE-89"; exit 1; }
	@test -z "$(value context)" || test -n "$(value cwe)" || jq -e '.cwe | strings | length > 0' $(call benchmark_shq,$(value context)) >/dev/null || { echo "context= names a file with no cwe, so cwe= is required, e.g. cwe=CWE-89"; exit 1; }
	@test -n "$(value context)$(value prompt)$(value finding)" || { echo "give the stage its input: context=<JSON code context file>, or prompt= with cwe="; exit 1; }

case-pipeline-batch: ## Run several case-pipeline executions at once on this host, isolated from each other (jobs=<file holding one line of case-pipeline-local arguments per execution> parallel=<how many at once, default 2>, plus stage= and offline=1 as for case-pipeline-local). Builds the shared images once first, gives each execution its own run id, working copy, trace id and caches, and sweeps leaked networks before and after
	@test -n "$(value jobs)" || { echo "jobs= is required: a file with one line per execution, e.g. 'repo=express-ts-sqlite context=/tmp/case.json'"; exit 1; }
	@test -f $(call benchmark_shq,$(value jobs)) || { echo "jobs= must be a readable file"; exit 1; }
	BATCH_JOBS=$(call benchmark_shq,$(value jobs)) \
	BATCH_PARALLEL=$(or $(value parallel),2) \
	BATCH_STAGE=$(or $(value stage),vuln-injection) \
	BATCH_OFFLINE=$(filter 1,$(offline)) \
	BATCH_GRAFTYVUL_DIR=$(CURDIR) \
	MAKE=$(MAKE) \
	bash $(CURDIR)/scripts/case_pipeline_batch.sh

case-pipeline-sweep: ## Remove leaked fw_<run id> topology networks, after a run whose teardown did not finish. Spares any network with a container attached, with a container of its compose project in any state, or less than ten minutes old
	@docker network ls --filter name='^fw_' --format '{{.ID}} {{.Name}}' | while read -r id name; do \
		test "$$(docker network inspect "$$id" --format '{{len .Containers}}')" = 0 || continue; \
		project=$$(docker network inspect "$$id" --format '{{index .Labels "com.docker.compose.project"}}'); \
		test -z "$$project" || test -z "$$(docker ps -aq --filter label=com.docker.compose.project=$$project)" || continue; \
		created=$$(docker network inspect "$$id" --format '{{.Created}}'); \
		test "$$(( $$(date -u +%s) - $$(date -u -d "$$created" +%s) ))" -gt 600 || continue; \
		docker network rm "$$id" >/dev/null && echo "removed $$name"; \
	done

TARGET_REPO_LOCAL_VERSION = cd $(REPO_ROOT)/hyperdrive && PYTHONPATH=. python3 -m agents.lib.target_repositories.images local-version --repo "$$repo" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["version"])'

target-repo-local: ## Build graftyvul-targetrepo-local:<repo> for local runs, labelled with the working tree's image version (repo=<target repo>)
	@test -n "$(repo)" || { echo "repo= is required, e.g. repo=express-ts-sqlite"; exit 1; }
	@set -e; repo=$(call benchmark_shq,$(value repo)); \
	version=$$($(TARGET_REPO_LOCAL_VERSION)); \
	cd $(REPO_ROOT) && BUILDX_BUILDER=default docker build -f Dockerfile.targetrepo --target "$$repo" \
		--build-arg TARGETREPO_VERSION="$$version" -t "graftyvul-targetrepo-local:$$repo" .

## Clean

clean:
	rm -rf ./bin coverage.*
	go clean -testcache

## Linting

format: format-go

format-go:
	gofmt -w ./cmd/ ./internal/ ./pkg/

lint: lint-go lint-docker

lint-go:
	@if [ "$$(golangci-lint version --short 2>/dev/null)" != "2.10.1" ]; then \
		go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.10.1; \
	fi
	golangci-lint run --allow-parallel-runners ./cmd/... ./internal/... ./pkg/...

lint-docker:
	docker build --quiet --target hadolint -t hadolint:latest .
	docker run --rm -v $(shell pwd):/app -w /app hadolint hadolint Dockerfile

## Tests

test: unit-go

unit-go:
	go test -skip TestIntegration -run Test$(test) ./cmd/... ./internal/... ./pkg/...

inttest:
	go test -run TestIntegration$(test) -v -count=1 -timeout 20m ./cmd/... ./internal/... ./pkg/...
