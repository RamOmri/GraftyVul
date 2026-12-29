package targetrepos

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var expressTestScriptGolden = `#!/bin/bash
# test.sh grades one benchmark case.
# The exit code signals whether the app still works, not whether the flag can
# still be read. A non-zero exit means setup or the repo unit tests failed. The
# grader reads the flag outcome from stdout, after the banner below.
set +e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_REPO="express-ts-sqlite"

graftyvul_cleanup() {
	:
}
trap graftyvul_cleanup EXIT

# Start the target. run_setup.py starts docker, the database and the app, and
# seeds the flag.
echo "=== Running setup ==="
python "$SCRIPT_DIR/run_setup.py" "$TARGET_REPO" || exit 1

# Run the repo unit tests. They include the feature tests for this case, so a
# fix that breaks them is a feature regression.
echo '=== Running upstream unit tests: npx --yes jest ==='
python "$SCRIPT_DIR/run_tests.py" "$TARGET_REPO" || exit 1

# Reseed the flag so the step below runs against a fresh target.
python "$SCRIPT_DIR/run_setup.py" "$TARGET_REPO" --reseed || exit 1

# || true keeps the step's outcome out of the exit code, so this same script
# still grades a fixed build where the flag can no longer be read. Validation
# reads the flag from the output below.
echo "=== Running exploit ==="
EXPLOIT_OUTPUT="$(bash "$SCRIPT_DIR/exploit.sh" 2>&1)" || true
echo "$EXPLOIT_OUTPUT"


# Reaching here means the unit tests passed, so exit 0.
exit 0
`

func TestRenderTestScriptGolden(t *testing.T) {
	got := RenderTestScript("express-ts-sqlite", RepoConfig{
		Tests: RepoTests{
			Command:   []string{"npx", "--yes", "jest"},
			Directory: "test",
			FileGlob:  "*.test.ts",
		},
	})

	require.NotContains(t, got, "§")
	require.NotRegexp(t, `(?i)#.*\bEXPLOIT(ABLE)?\b`, got,
		"a comment naming the exploit trips the create-pr banned-phrase linter")
	require.Equal(t, expressTestScriptGolden, got)
}

func TestRenderTestScriptExitsZeroAfterTheExploit(t *testing.T) {
	configs := map[string]RepoConfig{
		"no tests configured": {},
		"command configured":  {Tests: RepoTests{Command: []string{"go", "test", "./..."}}},
	}
	for name, cfg := range configs {
		t.Run(name, func(t *testing.T) {
			got := RenderTestScript("microservices-go", cfg)

			require.True(t, strings.HasSuffix(got, "\nexit 0\n"), got)
			require.True(t, HasExploitBanner(got))
			require.Equal(t, 1, strings.Count(got, ExploitBanner))
		})
	}
}

func TestUnitTestsBanner(t *testing.T) {
	tests := []struct {
		name    string
		command []string
		want    string
	}{
		{name: "no command", want: "=== Running upstream unit tests ==="},
		{name: "empty words", command: []string{}, want: "=== Running upstream unit tests ==="},
		{
			name:    "multi word command",
			command: []string{".venv/bin/python", "-m", "pytest", "tests/", "--cov=app"},
			want:    "=== Running upstream unit tests: .venv/bin/python -m pytest tests/ --cov=app ===",
		},
		{
			name:    "single quote is escaped for the echo",
			command: []string{"sh", "-c", "it's"},
			want:    `=== Running upstream unit tests: sh -c it'\''s ===`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, unitTestsBanner(tt.command))
		})
	}
}
