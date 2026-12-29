#!/usr/bin/env bash
set -euo pipefail

: "${BATCH_JOBS:?BATCH_JOBS must name a file with one line of case-pipeline-local arguments per execution}"

graftyvul_dir=${BATCH_GRAFTYVUL_DIR:-$PWD}
stage=${BATCH_STAGE:-vuln-injection}
want=${BATCH_PARALLEL:-2}
offline=${BATCH_OFFLINE:-}
make_cmd=${MAKE:-make}
browser_image=${GRAFTYVUL_BROWSER_IMAGE:-graftyvul-browser-local}

run_make() {
	env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL -u jobs -u parallel -u stage -u offline \
		"$make_cmd" --no-print-directory -C "$graftyvul_dir" "$@"
}

run_id_of() {
	printf '%s-%02d' "$batch" "$(($1 + 1))"
}

if ! printf '%s' "$want" | grep -qE '^[1-9][0-9]*$'; then
	echo "parallel= must be a positive whole number, not '$want'" >&2
	exit 1
fi

allowed_keys="repo context prompt cwe finding deployment tests context_json"

executions=()
execution_words=()
execution_repos=()
line_number=0
while IFS= read -r line || [ -n "$line" ]; do
	line_number=$((line_number + 1))
	case "$line" in
	'' | \#*) continue ;;
	esac

	if ! words=$(printf '%s\n' "$line" | xargs printf '%s\n' 2>/dev/null); then
		echo "$BATCH_JOBS line $line_number does not parse as quoted words: $line" >&2
		exit 1
	fi
	tokens=()
	while IFS= read -r token; do
		tokens+=("$token")
	done <<<"$words"

	repo=
	for token in "${tokens[@]}"; do
		key=${token%%=*}
		if [ "$key" = "$token" ]; then
			echo "$BATCH_JOBS line $line_number: '$token' is not name=value" >&2
			exit 1
		fi
		case " $allowed_keys " in
		*" $key "*) ;;
		*)
			echo "$BATCH_JOBS line $line_number: '$key' is not one of: $allowed_keys" >&2
			exit 1
			;;
		esac
		if [ "$key" = repo ]; then
			repo=${token#*=}
		fi
		if [ "$key" = context_json ] && [ ! -r "${token#*=}" ]; then
			echo "$BATCH_JOBS line $line_number: context_json names no readable file: ${token#*=}" >&2
			exit 1
		fi
	done

	if [ -z "$repo" ]; then
		echo "$BATCH_JOBS line $line_number has no repo=" >&2
		exit 1
	fi

	executions+=("$line")
	execution_words+=("$words")
	execution_repos+=("$repo")
done <"$BATCH_JOBS"

if [ ${#executions[@]} -eq 0 ]; then
	echo "$BATCH_JOBS holds no executions" >&2
	exit 1
fi

if [ "$want" -gt ${#executions[@]} ]; then
	want=${#executions[@]}
fi

# Each execution takes three networks and the daemon's built-in pool holds
# about 31, so the eleventh fails with "all predefined address pools have been
# fully subnetted".
pool_config=
for candidate in "${XDG_CONFIG_HOME:-$HOME/.config}/docker/daemon.json" /etc/docker/daemon.json; do
	if [ -r "$candidate" ] && grep -q default-address-pools "$candidate"; then
		pool_config=$candidate
		break
	fi
done
if [ "$want" -gt 10 ] && [ -z "$pool_config" ]; then
	echo "parallel=$want needs default-address-pools on the docker daemon. Add this to the daemon" >&2
	echo "config and restart it: {\"default-address-pools\":[{\"base\":\"10.200.0.0/14\",\"size\":24}]}" >&2
	exit 1
fi

batch=${BATCH_ID:-b$(date -u +%Y%m%d%H%M%S)}
out_dir=${BATCH_DIR:-$graftyvul_dir/.local-batches/$batch}
mkdir -p "$out_dir"

echo "batch $batch: ${#executions[@]} executions, $want at a time, stage=$stage${offline:+ offline=1}"
echo "logs and run records: $out_dir"

if [ -n "$offline" ]; then
	for image in postgres:16 localstack/localstack:3; do
		docker image inspect "$image" >/dev/null 2>&1 || {
			echo "offline=1 needs $image on this host. Load it from a tarball, or pull it while online." >&2
			exit 1
		}
	done
fi

# The images and the compiled stage binary are shared, so they are prepared
# once here. Two executions that build one tag repoint it under each other,
# which is why both the make target and the Python realizer refuse to build
# while GRAFTYVUL_RUN_ID is set. An offline host builds nothing: its images
# were built elsewhere and loaded from archives.
distinct_repos=()
while IFS= read -r repo; do
	distinct_repos+=("$repo")
done < <(printf '%s\n' "${execution_repos[@]}" | sort -u)
for repo in "${distinct_repos[@]}"; do
	image=${GRAFTYVUL_SELF_IMAGE:-graftyvul-targetrepo-local:$repo}
	if [ -n "$offline" ]; then
		docker image inspect "$image" >/dev/null 2>&1 || {
			echo "offline=1 needs $image on this host, and an offline host cannot build it." >&2
			echo "Build it where there is internet with 'make target-repo-local repo=$repo'," >&2
			echo "then docker save it and docker load it here." >&2
			exit 1
		}
		continue
	fi
	echo "building the target repository image for $repo"
	run_make target-repo-local repo="$repo" || {
		echo "the image build for $repo failed, so no execution started" >&2
		exit 1
	}
done

if ! docker image inspect "$browser_image" >/dev/null 2>&1; then
	if [ -n "$offline" ]; then
		echo "offline=1 needs $browser_image on this host, and an offline host cannot build it." >&2
		echo "Build it where there is internet with 'make docker-case-pipeline-browser'," >&2
		echo "then docker save it and docker load it here." >&2
		exit 1
	fi
	echo "building $browser_image"
	run_make docker-case-pipeline-browser || {
		echo "the $browser_image build failed, so no execution started" >&2
		exit 1
	}
fi

echo "compiling the stage binary"
(cd "$graftyvul_dir" && env CGO_ENABLED=1 ${offline:+GOPROXY=off} go build -o /dev/null ./cmd/graftyvul) || {
	echo "the stage binary does not compile, so no execution started" >&2
	exit 1
}

if [ -z "$offline" ] && [ "$want" -gt 4 ] && [ -r /proc/sys/fs/inotify/max_user_instances ]; then
	echo "note: fs.inotify.max_user_instances is $(cat /proc/sys/fs/inotify/max_user_instances), and an"
	echo "online execution starts language servers that each take one. Raise it if a run fails with an"
	echo "inotify error."
fi

run_make case-pipeline-sweep

for index in "${!executions[@]}"; do
	while [ "$(jobs -pr | wc -l)" -ge "$want" ]; do
		sleep 1
	done

	run_id=$(run_id_of "$index")
	(
		set +e
		args=()
		while IFS= read -r arg; do
			args+=("$arg")
		done <<<"${execution_words[index]}"

		# context_json names the code context artifact the stage reads, so it
		# rides as a variable rather than a make argument.
		make_args=()
		for arg in "${args[@]}"; do
			if [ "${arg%%=*}" = context_json ]; then
				CODE_CONTEXT_FILE=$(realpath "${arg#*=}")
				export CODE_CONTEXT_FILE
				unset CODE_CONTEXT_JSON
				continue
			fi
			make_args+=("$arg")
		done

		GRAFTYVUL_RUN_ID=$run_id \
			GRAFTYVUL_RUN_LOG=$out_dir/$run_id.jsonl \
			GRAFTYVUL_RESULT_FILE=$out_dir/$run_id.result.json \
			run_make case-pipeline-local stage="$stage" ${offline:+offline=1} ${make_args[@]+"${make_args[@]}"} \
			>"$out_dir/$run_id.log" 2>&1
		echo "$?" >"$out_dir/$run_id.status"
	) &
	echo "started $run_id: ${executions[index]}"
done

wait

echo
failed=0
for index in "${!executions[@]}"; do
	run_id=$(run_id_of "$index")
	status=$(cat "$out_dir/$run_id.status" 2>/dev/null || echo "none")
	if [ "$status" = 0 ]; then
		echo "ok     $run_id  ${executions[index]}"
	else
		failed=$((failed + 1))
		echo "FAILED $run_id  exit $status  ${executions[index]}"
		echo "       $out_dir/$run_id.log"
	fi
done

run_make case-pipeline-sweep

echo
echo "$((${#executions[@]} - failed)) of ${#executions[@]} executions succeeded"
echo "each execution kept its working copy at $graftyvul_dir/.local-repo/<run id>"

if [ "$failed" -gt 0 ]; then
	exit 1
fi
