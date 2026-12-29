package casepipeline

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const batchScript = "../../scripts/case_pipeline_batch.sh"

// stubDocker reports every image present except the ones BATCH_MISSING names.
const stubDocker = `#!/bin/sh
case "$1 $2" in
  "image inspect")
    for absent in $BATCH_MISSING; do
      [ "$3" = "$absent" ] && exit 1
    done
    exit 0
    ;;
esac
exit 0
`

const stubGo = `#!/bin/sh
exit 0
`

// stubMake records every case-pipeline-local invocation, holds the slot for a
// moment so overlapping executions are observable, and fails the one whose
// arguments name the failing case.
const stubMake = `#!/bin/bash
case "$*" in
  *case-pipeline-local*)
    printf '%s\n' "$@" > "$BATCH_RECORD/$GRAFTYVUL_RUN_ID.argv"
    printf '%s' "${CODE_CONTEXT_FILE:-}" > "$BATCH_RECORD/$GRAFTYVUL_RUN_ID.context"
    printf '%s' "${GRAFTYVUL_RESULT_FILE:-}" > "$BATCH_RECORD/$GRAFTYVUL_RUN_ID.resultfile"
    touch "$BATCH_RECORD/$GRAFTYVUL_RUN_ID.live"
    ls "$BATCH_RECORD"/*.live | wc -l > "$BATCH_RECORD/$GRAFTYVUL_RUN_ID.peak"
    sleep 0.3
    rm -f "$BATCH_RECORD/$GRAFTYVUL_RUN_ID.live"
    case "$*" in *boom.md*) exit 7 ;; esac
    ;;
esac
exit 0
`

type batchRun struct {
	exitCode int
	stdout   string
	stderr   string
	record   string
	outDir   string
}

func runBatchScript(t *testing.T, jobs string, parallel int, extraEnv ...string) batchRun {
	t.Helper()

	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not on this host")
	}

	home := t.TempDir()
	binDir := filepath.Join(home, "bin")
	record := filepath.Join(home, "record")
	outDir := filepath.Join(home, "out")
	require.NoError(t, os.MkdirAll(binDir, 0o755))
	require.NoError(t, os.MkdirAll(record, 0o755))

	for name, body := range map[string]string{"make": stubMake, "docker": stubDocker, "go": stubGo} {
		require.NoError(t, os.WriteFile(filepath.Join(binDir, name), []byte(body), 0o755))
	}

	jobsFile := filepath.Join(home, "jobs.txt")
	require.NoError(t, os.WriteFile(jobsFile, []byte(jobs), 0o644))

	script, err := filepath.Abs(batchScript)
	require.NoError(t, err)

	cmd := exec.Command("bash", script)
	cmd.Dir = home
	cmd.Env = append(os.Environ(),
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOME="+home,
		"XDG_CONFIG_HOME="+filepath.Join(home, "config"),
		"MAKE="+filepath.Join(binDir, "make"),
		"BATCH_GRAFTYVUL_DIR="+home,
		"BATCH_JOBS="+jobsFile,
		"BATCH_PARALLEL="+strconv.Itoa(parallel),
		"BATCH_ID=btest",
		"BATCH_DIR="+outDir,
		"BATCH_RECORD="+record,
	)
	cmd.Env = append(cmd.Env, extraEnv...)

	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	code := 0
	if runErr != nil {
		var exit *exec.ExitError
		if !errors.As(runErr, &exit) {
			t.Fatalf("run the batch script: %v (stderr %s)", runErr, stderr.String())
		}
		code = exit.ExitCode()
	}

	return batchRun{
		exitCode: code,
		stdout:   stdout.String(),
		stderr:   stderr.String(),
		record:   record,
		outDir:   outDir,
	}
}

func TestBatchScriptRefusesAJobsFileItCannotRun(t *testing.T) {
	tests := []struct {
		name  string
		jobs  string
		wants string
	}{
		{
			name:  "a key the local target does not read",
			jobs:  "repo=express-ts-sqlite modle=sonnet\n",
			wants: "'modle' is not one of",
		},
		{
			name:  "no target repository",
			jobs:  "context=/tmp/case.md cwe=CWE-89\n",
			wants: "has no repo=",
		},
		{
			name:  "a word that is not name=value",
			jobs:  "repo=express-ts-sqlite /tmp/case.md\n",
			wants: "is not name=value",
		},
		{
			name:  "nothing to run",
			jobs:  "# only a comment\n\n",
			wants: "holds no executions",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := runBatchScript(t, tt.jobs, 2)
			require.Equal(t, 1, run.exitCode)
			require.Contains(t, run.stderr, tt.wants)
			require.Empty(t, run.stdout, "nothing may start when the jobs file is refused")
		})
	}
}

func TestBatchScriptPassesEachCodeContextThroughTheEnvironment(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "vul4j-10.json")
	require.NoError(t, os.WriteFile(artifact, []byte(`{"finding_id":"vul4j-10","summary":"x"}`), 0o644))

	jobs := "repo=express-ts-sqlite finding=vul4j-10 deployment=local cwe=CWE-89 context_json=" + artifact + "\n"
	run := runBatchScript(t, jobs, 1)
	require.Equal(t, 0, run.exitCode, run.stderr)

	want, err := filepath.EvalSymlinks(artifact)
	require.NoError(t, err)
	context, err := os.ReadFile(filepath.Join(run.record, "btest-01.context"))
	require.NoError(t, err)
	require.Equal(t, want, string(context))

	argv, err := os.ReadFile(filepath.Join(run.record, "btest-01.argv"))
	require.NoError(t, err)
	require.NotContains(t, string(argv), "context_json",
		"context_json is not a make variable, so it must not reach the target")
	require.Contains(t, strings.Split(string(argv), "\n"), "finding=vul4j-10")
}

func TestBatchScriptGivesEachExecutionItsOwnResultFile(t *testing.T) {
	jobs := strings.Join([]string{
		"repo=express-ts-sqlite context=/tmp/c1.md cwe=CWE-89",
		"repo=express-ts-sqlite context=/tmp/c2.md cwe=CWE-22",
	}, "\n") + "\n"

	run := runBatchScript(t, jobs, 2)
	require.Equal(t, 0, run.exitCode, run.stderr)

	for index := 1; index <= 2; index++ {
		runID := "btest-0" + strconv.Itoa(index)
		path, err := os.ReadFile(filepath.Join(run.record, runID+".resultfile"))
		require.NoError(t, err)
		require.Equal(t, filepath.Join(run.outDir, runID+".result.json"), string(path),
			"two executions writing one result file overwrite each other")
	}
}

func TestBatchScriptRefusesAnUnreadableCodeContext(t *testing.T) {
	jobs := "repo=express-ts-sqlite finding=vul4j-10 context_json=/nonexistent/vul4j-10.json\n"
	run := runBatchScript(t, jobs, 1)

	require.Equal(t, 1, run.exitCode)
	require.Contains(t, run.stderr, "context_json names no readable file")
}

func TestBatchScriptRefusesToBuildOnAnOfflineHost(t *testing.T) {
	tests := []struct {
		name    string
		missing string
		wants   string
	}{
		{
			name:    "the application image",
			missing: "graftyvul-targetrepo-local:express-ts-sqlite",
			wants:   "offline=1 needs graftyvul-targetrepo-local:express-ts-sqlite on this host",
		},
		{
			name:    "the victim browser image",
			missing: "graftyvul-browser-local",
			wants:   "offline=1 needs graftyvul-browser-local on this host",
		},
		{
			name:    "the database image",
			missing: "postgres:16",
			wants:   "offline=1 needs postgres:16 on this host",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := runBatchScript(t, "repo=express-ts-sqlite context=/tmp/c.md cwe=CWE-89\n", 1,
				"BATCH_OFFLINE=1", "BATCH_MISSING="+tt.missing)

			require.Equal(t, 1, run.exitCode)
			require.Contains(t, run.stderr, tt.wants)
			require.NotContains(t, run.stdout, "started ", "no execution may start without its images")
			require.NoFileExists(t, filepath.Join(run.record, "btest-01.argv"))
		})
	}
}

func TestBatchScriptKeepsEveryExecutionApartAndHoldsTheLimit(t *testing.T) {
	jobs := strings.Join([]string{
		`repo=express-ts-sqlite "context=/tmp/case one.md" cwe=CWE-89`,
		`repo=express-ts-sqlite context=/tmp/boom.md cwe=CWE-22`,
		`repo=microservices-go context=/tmp/c3.md cwe=CWE-79`,
		`repo=microservices-go context=/tmp/c4.md cwe=CWE-79`,
		`repo=microservices-go context=/tmp/c5.md cwe=CWE-79`,
	}, "\n") + "\n"

	run := runBatchScript(t, jobs, 2)

	require.Equal(t, 1, run.exitCode, "one execution failed, so the batch fails")
	require.Contains(t, run.stdout, "FAILED btest-02  exit 7")
	require.Contains(t, run.stdout, "4 of 5 executions succeeded")

	for index := 1; index <= 5; index++ {
		runID := "btest-0" + strconv.Itoa(index)
		argv, err := os.ReadFile(filepath.Join(run.record, runID+".argv"))
		require.NoError(t, err, "every execution runs once, under its own run id")
		require.Contains(t, string(argv), "stage=vuln-injection")

		peak, err := os.ReadFile(filepath.Join(run.record, runID+".peak"))
		require.NoError(t, err)
		live, err := strconv.Atoi(strings.TrimSpace(string(peak)))
		require.NoError(t, err)
		require.LessOrEqual(t, live, 2, "parallel=2 may never have a third execution running")
	}

	argv, err := os.ReadFile(filepath.Join(run.record, "btest-01.argv"))
	require.NoError(t, err)
	require.Contains(t, strings.Split(string(argv), "\n"), "context=/tmp/case one.md",
		"a quoted path reaches make as one argument")

	logPath := filepath.Join(run.outDir, "btest-02.log")
	require.FileExists(t, logPath, "a failed execution keeps the log the summary points at")
}
