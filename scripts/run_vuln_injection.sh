#!/usr/bin/env bash
# Builds the images and runs the vuln-injection stage in a container.
# It needs Docker with Compose and, for the default backend, FIREWORKS_API_KEY.
set -euo pipefail

repository=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

if [ $# -ne 2 ]; then
	echo "usage: scripts/run_vuln_injection.sh <target program> <code context file>" >&2
	exit 1
fi

if [ ! -d "$repository/benchmarks/repos/$1/repo" ]; then
	echo "unknown target program '$1'. The target programs are:" >&2
	ls "$repository/benchmarks/repos" >&2
	exit 1
fi

if [ ! -r "$2" ]; then
	echo "cannot read the code context file '$2'" >&2
	exit 1
fi

if [ "${LLM_BACKEND:-fireworks}" = fireworks ] && [ -z "${FIREWORKS_API_KEY:-}" ]; then
	echo "FIREWORKS_API_KEY is not set. Set it to a Fireworks API key: https://fireworks.ai" >&2
	exit 1
fi
if [ "${LLM_BACKEND:-}" = openrouter ] && [ -z "${OPENROUTER_API_KEY:-}" ]; then
	echo "OPENROUTER_API_KEY is not set. Set it to an OpenRouter API key: https://openrouter.ai/settings/keys" >&2
	exit 1
fi

export TARGET_REPO=$1
CODE_CONTEXT_FILE=$(realpath "$2")
export CODE_CONTEXT_FILE

cd "$repository"
mkdir -p artifacts
docker compose build vuln-injection target-program
exec docker compose run --rm vuln-injection
