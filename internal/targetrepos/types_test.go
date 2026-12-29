package targetrepos

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepoConfigDecodesTheTestSuite(t *testing.T) {
	const payload = `{"port": 8080, "tests": {"command": ["go", "test", "./..."], ` +
		`"directory": "beside the source", "file_glob": "*_test.go"}}`

	var cfg RepoConfig
	require.NoError(t, json.Unmarshal([]byte(payload), &cfg))

	assert.Equal(t, []string{"go", "test", "./..."}, cfg.Tests.Command)
	assert.Equal(t, "beside the source", cfg.Tests.Directory)
	assert.Equal(t, "*_test.go", cfg.Tests.FileGlob)
}

func TestRepoConfigWithoutATestSuiteDecodes(t *testing.T) {
	var cfg RepoConfig
	require.NoError(t, json.Unmarshal([]byte(`{"port": 8080}`), &cfg))

	assert.Empty(t, cfg.Tests.Command)
}

func TestBuildErrorExcerptKeepsOnlyTheAppsOwnError(t *testing.T) {
	feedback := "docker compose up failed for fw-abc: service app exited\n" +
		"--- app-1 logs (the app's own startup error -- read this first) ---\n" +
		"app-1 | go: finding module for package example.com/does/not/exist\n" +
		"--- other service logs ---\n" +
		"graftyvul-pg-1 | database system is ready to accept connections\n"

	got := BuildErrorExcerpt(feedback)

	if !strings.Contains(got, "does/not/exist") {
		t.Errorf("excerpt dropped the compiler error: %q", got)
	}
	for _, unwanted := range []string{"graftyvul-pg-1", "docker compose up failed"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("excerpt still carries %q, which tells the writer nothing: %q", unwanted, got)
		}
	}
}

func TestBuildErrorExcerptCapsRunawayOutput(t *testing.T) {
	got := BuildErrorExcerpt(strings.Repeat("x", 9000))

	if len(got) > 2100 {
		t.Errorf("excerpt is %d bytes, want it capped near 2000", len(got))
	}
	if !strings.HasPrefix(got, "...") {
		t.Errorf("a truncated excerpt must say so, got %q", got[:20])
	}
}

func TestProvesATestRanSeparatesAFailingTestFromABrokenBuild(t *testing.T) {
	goTests := RepoTests{RanPattern: `^\s*--- (FAIL|PASS|SKIP): `}

	if !goTests.ProvesATestRan("--- FAIL: TestMedicineRoutes (0.01s)\n    routes_test.go:42: want 401") {
		t.Error("a genuine assertion failure must count as a test that ran")
	}
	realRun := "Error:\n\nOutput:?   \tgithub.com/x/y\t[no test files]\n" +
		"ok  \tgithub.com/x/y/user\t(cached)\n" +
		"--- FAIL: TestIntegrationsEndpointIsRegistered (0.00s)\n" +
		"    integrations_test.go:40: no route found\nFAIL\n"
	if !goTests.ProvesATestRan(realRun) {
		t.Error("a per-test FAIL line in the middle of the output must count as a test that ran")
	}
	if goTests.ProvesATestRan("FAIL\tgithub.com/x/y [build failed]") {
		t.Error("a build failure exits non-zero but ran no test, so it must not count")
	}
	if !(RepoTests{}).ProvesATestRan("anything") {
		t.Error("a repo with no pattern configured must not be gated on one")
	}
}
