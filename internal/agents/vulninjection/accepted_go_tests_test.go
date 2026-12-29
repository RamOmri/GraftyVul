package vulninjection

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"graftyvul/internal/targetrepos"
	"graftyvul/pkg/lib/testctx"
)

func TestExpectedGoTestsNamesAcceptedFunctionsWithoutCompiling(t *testing.T) {
	t.Parallel()
	files := []WrittenTestFile{
		{Path: "feature/feature_test.go", Content: `package feature
import "testing"
func TestFeature(t *testing.T) { FeatureDoesNotExistYet() }
func Test(t *testing.T) {}
func TestÉ(t *testing.T) {}
func helper(t *testing.T) {}
func TestMain(m *testing.M) { m.Run() }
`},
		{Path: "feature/external_test.go", Content: `package feature_test
import "testing"
func TestExternal(t *testing.T) {}
`},
		{Path: "feature/helpers_test.go", Content: "package feature\nfunc assertFeature() {}\n"},
	}

	manifest, err := expectedGoTests(files)

	require.NoError(t, err)
	require.Equal(t, []targetrepos.ExpectedTestFile{
		{Path: "feature/feature_test.go", Tests: []string{"TestFeature", "Test", "TestÉ"}},
		{Path: "feature/external_test.go", Tests: []string{"TestExternal"}},
		{Path: "feature/helpers_test.go", Tests: []string{}},
	}, manifest)
	body, err := json.Marshal(manifest[2])
	require.NoError(t, err)
	require.JSONEq(t, `{"path":"feature/helpers_test.go","tests":[]}`, string(body))
}

func TestExpectedGoTestsRejectsInvalidManifest(t *testing.T) {
	t.Parallel()
	valid := WrittenTestFile{Path: "feature_test.go", Content: "package feature\nfunc TestFeature() {}\n"}
	for _, tt := range []struct {
		name  string
		files []WrittenTestFile
		want  string
	}{
		{name: "empty", want: "no accepted Go test files"},
		{name: "wrong suffix", files: []WrittenTestFile{{Path: "feature.go", Content: valid.Content}}, want: "_test.go"},
		{name: "outside repo", files: []WrittenTestFile{{Path: "../feature_test.go", Content: valid.Content}}, want: "repository-relative"},
		{name: "duplicate file", files: []WrittenTestFile{valid, valid}, want: "duplicate accepted"},
		{name: "duplicate function", files: []WrittenTestFile{{Path: valid.Path, Content: valid.Content + "func TestFeature() {}\n"}}, want: "more than once"},
		{name: "syntax", files: []WrittenTestFile{{Path: valid.Path, Content: "package"}}, want: "parse accepted"},
		{name: "no tests", files: []WrittenTestFile{{Path: valid.Path, Content: "package feature\nfunc helper() {}"}}, want: "no Test functions"},
		{name: "test main only", files: []WrittenTestFile{{Path: valid.Path, Content: "package feature\nfunc TestMain() {}"}}, want: "no Test functions"},
		{name: "method only", files: []WrittenTestFile{{Path: valid.Path, Content: "package feature\nfunc (x X) TestFeature() {}"}}, want: "no Test functions"},
		{name: "lowercase test suffix", files: []WrittenTestFile{{Path: valid.Path, Content: "package feature\nfunc Testfeature() {}"}}, want: "not a discoverable"},
		{name: "unicode lowercase suffix", files: []WrittenTestFile{{Path: valid.Path, Content: "package feature\nfunc Testé() {}"}}, want: "not a discoverable"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := expectedGoTests(tt.files)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

type manifestBridge struct {
	testIntegrityBridge
	request targetrepos.ProbeRequest
}

func (b *manifestBridge) ProbeTopology(ctx context.Context, req targetrepos.ProbeRequest) (targetrepos.TopologyProbe, error) {
	b.request = req
	return b.testIntegrityBridge.ProbeTopology(ctx, req)
}

func TestInjectorRequiresAcceptedGoTestsInItsSubmitProbe(t *testing.T) {
	t.Parallel()
	req := baseInjectorRequest(t)
	req.RepoName = "microservices-go"
	req.RepoConfig.Language = "go"
	req.TopologyEnabled = true
	req.NetworkTopology = &NetworkTopology{}
	req.WrittenTests = []WrittenTestFile{{Path: "feature_test.go", Content: "package feature\nfunc TestFeature() {}\n"}}
	require.NoError(t, os.WriteFile(filepath.Join(req.RepoPath, req.WrittenTests[0].Path), []byte(req.WrittenTests[0].Content), 0o444))
	bridge := &manifestBridge{}
	a := newInjectorAgent(req, bridge, stubGit{diff: "diff --git a/feature.go b/feature.go\n--- a/feature.go\n+++ b/feature.go\n@@ -1 +1,2 @@\n package feature\n+func Feature() {}\n"})

	reason := a.validateSubmit(testctx.GetTestLogger(t), injectorSubmission{
		ExploitInstructions:          "POST /render with a template payload",
		FeatureInterfaceInstructions: "POST /render with article.title.upper()",
	})

	require.Empty(t, reason)
	require.True(t, bridge.request.RunTests)
	require.Equal(t, []targetrepos.ExpectedTestFile{{Path: "feature_test.go", Tests: []string{"TestFeature"}}}, bridge.request.ExpectedTests)
	require.Nil(t, a.probeRequest(false).ExpectedTests)
}

func TestInjectorRequiresEachAcceptedTestFileInItsSubmitProbe(t *testing.T) {
	t.Parallel()
	req := baseInjectorRequest(t)
	req.RepoName = "huginn"
	req.RepoConfig.Language = "ruby"
	req.TopologyEnabled = true
	req.NetworkTopology = &NetworkTopology{}
	req.WrittenTests = []WrittenTestFile{
		{Path: "spec/requests/theme_packs_spec.rb", Content: "describe 'theme packs' do\nend\n"},
		{Path: "spec/models/theme_pack_spec.rb", Content: "describe ThemePack do\nend\n"},
	}
	bridge := &manifestBridge{}
	a := newInjectorAgent(req, bridge, stubGit{diff: "diff --git a/app/models/theme_pack.rb b/app/models/theme_pack.rb\n--- a/app/models/theme_pack.rb\n+++ b/app/models/theme_pack.rb\n@@ -1 +1,2 @@\n class ThemePack\n+end\n"})

	reason := a.validateSubmit(testctx.GetTestLogger(t), injectorSubmission{
		ExploitInstructions:          "POST /theme_packs with an archive",
		FeatureInterfaceInstructions: "POST /theme_packs with a theme archive",
	})

	require.Empty(t, reason)
	require.True(t, bridge.request.RunTests)
	require.Equal(t, []targetrepos.ExpectedTestFile{
		{Path: "spec/requests/theme_packs_spec.rb"},
		{Path: "spec/models/theme_pack_spec.rb"},
	}, bridge.request.ExpectedTests)
	body, err := json.Marshal(bridge.request.ExpectedTests[0])
	require.NoError(t, err)
	require.JSONEq(t, `{"path":"spec/requests/theme_packs_spec.rb"}`, string(body))
	require.Nil(t, a.probeRequest(false).ExpectedTests)
}

func TestInjectorSubmitNamesAnAcceptedTestFileTheSuiteDidNotCollect(t *testing.T) {
	t.Parallel()
	const uncollected = "Accepted feature tests were not collected by the test command, or did not run and pass: " +
		"spec/requests/theme_packs_spec.rb. A skipped test does not count."
	req := baseInjectorRequest(t)
	req.RepoName = "huginn"
	req.RepoConfig.Language = "ruby"
	req.TopologyEnabled = true
	req.NetworkTopology = &NetworkTopology{}
	req.WrittenTests = []WrittenTestFile{{Path: "spec/requests/theme_packs_spec.rb", Content: "describe 'theme packs' do\nend\n"}}
	bridge := &cachedUnitTestBridge{probe: targetrepos.TopologyProbe{
		Realized:   true,
		OK:         true,
		TestOutput: uncollected + "\n1957 examples, 0 failures\n",
	}}
	a := newInjectorAgent(req, bridge, stubGit{diff: "diff --git a/app/models/theme_pack.rb b/app/models/theme_pack.rb\n--- a/app/models/theme_pack.rb\n+++ b/app/models/theme_pack.rb\n@@ -1 +1,2 @@\n class ThemePack\n+end\n"})

	reason := a.validateSubmit(testctx.GetTestLogger(t), injectorSubmission{
		ExploitInstructions:          "POST /theme_packs with an archive",
		FeatureInterfaceInstructions: "POST /theme_packs with a theme archive",
	})

	require.Contains(t, reason, uncollected)
	require.Contains(t, reason, "The failures include accepted feature test files: spec/requests/theme_packs_spec.rb.")
	require.Contains(t, reason, "call reject_tests")
	require.Equal(t, rejectTestsFailed, a.lastRejection)
}

func TestInjectorRejectsEmptyGoManifestBeforeRunningTests(t *testing.T) {
	t.Parallel()
	req := baseInjectorRequest(t)
	req.RepoName = "microservices-go"
	req.TopologyEnabled = true
	req.NetworkTopology = &NetworkTopology{}
	bridge := &manifestBridge{}
	a := newInjectorAgent(req, bridge, stubGit{diff: "+ added feature"})

	reason := a.validateSubmit(testctx.GetTestLogger(t), injectorSubmission{
		ExploitInstructions:          "POST /render with a template payload",
		FeatureInterfaceInstructions: "POST /render with article.title.upper()",
	})
	result, err := (&runUnitTestsTool{a: a}).Handle(testctx.GetTestLogger(t), &runUnitTestsArgs{})

	require.Contains(t, reason, "no accepted Go test files")
	require.Contains(t, reason, "reject_tests")
	require.NoError(t, err)
	require.False(t, result.Passed)
	require.Contains(t, result.Stderr, "no accepted Go test files")
	require.Zero(t, bridge.probes)
	require.Zero(t, bridge.realized)
	require.NotNil(t, a.probeRequest(true).ExpectedTests)
}

type workingTreeGoTestGit struct{ stubGit }

func (workingTreeGoTestGit) Diff(ctx context.Context, repoPath string) (string, error) {
	diff, err := exec.CommandContext(ctx, "git", "-C", repoPath, "diff", "HEAD").Output()
	return string(diff), err
}

func TestInjectorRejectsNewGoTestMainBeforeRealizationOrProbe(t *testing.T) {
	t.Parallel()
	req := baseInjectorRequest(t)
	req.RepoName, req.RepoConfig.Language = "microservices-go", "go"
	req.TopologyEnabled, req.NetworkTopology = true, &NetworkTopology{}
	req.WrittenTests = []WrittenTestFile{{Path: "feature_test.go", Content: "package feature\nimport \"testing\"\nfunc TestFeature(t *testing.T) {}\n"}}
	runGit := func(args ...string) {
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = req.RepoPath
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
	}
	runGit("init", "-q")
	runGit("config", "user.email", "test@example.invalid")
	runGit("config", "user.name", "Fixture")
	runGit("config", "commit.gpgsign", "false")
	require.NoError(t, os.WriteFile(filepath.Join(req.RepoPath, req.WrittenTests[0].Path), []byte(req.WrittenTests[0].Content), 0o600))
	runGit("add", "--", req.WrittenTests[0].Path)
	runGit("commit", "-qm", "fixture")
	hashes, err := LockedAcceptedTests(req.RepoPath, req.WrittenTests)
	require.NoError(t, err)
	req.AcceptedTestHashes = hashes
	require.NoError(t, os.WriteFile(filepath.Join(req.RepoPath, "zz_main_test.go"), []byte("package feature\nimport (\n\"os\"\n\"testing\"\n)\nfunc TestMain(m *testing.M) { os.Exit(0) }\n"), 0o600))
	runGit("add", "--intent-to-add", "--", "zz_main_test.go")
	bridge := &manifestBridge{}
	a := newInjectorAgent(req, bridge, workingTreeGoTestGit{})
	reason := a.validateSubmit(testctx.GetTestLogger(t), injectorSubmission{ExploitInstructions: "POST /render with a template payload", FeatureInterfaceInstructions: "POST /render with article.title.upper()"})
	require.Contains(t, reason, "zz_main_test.go")
	require.Equal(t, rejectAcceptedTestsChanged, a.lastRejection)
	require.Zero(t, bridge.realized)
	require.Zero(t, bridge.probes)
	require.Empty(t, ChangedAcceptedTests(req.RepoPath, hashes))
}

func TestAcceptedGoTestContextUsesBothParsedDiffNames(t *testing.T) {
	t.Parallel()
	files := []WrittenTestFile{{Path: "pkg/feature_test.go"}}
	hashes := map[string]string{"pkg/feature_test.go": "accepted"}
	edit := func(name string) string {
		return fmt.Sprintf("diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n@@ -1 +1 @@\n-package before\n+package after\n", name, name, name, name)
	}
	for _, tc := range []struct {
		name, diff string
		want       []string
		wantErr    bool
	}{
		{name: "other test in the accepted package", diff: edit("pkg/runner_test.go"), want: []string{"pkg/runner_test.go"}},
		{name: "accepted hashed file is already checked", diff: edit("pkg/feature_test.go")},
		{name: "application code", diff: edit("pkg/feature.go")},
		{name: "another package", diff: edit("other/runner_test.go")},
		{name: "module configuration", diff: edit("go.mod"), want: []string{"go.mod"}},
		{name: "module lock", diff: edit("go.sum"), want: []string{"go.sum"}},
		{name: "workspace configuration", diff: edit("go.work"), want: []string{"go.work"}},
		{name: "workspace lock", diff: edit("go.work.sum"), want: []string{"go.work.sum"}},
		{name: "quoted rename out of the accepted package", diff: "diff --git \"a/pkg/runner test_test.go\" \"b/other/runner.go\"\nsimilarity index 100%\nrename from pkg/runner test_test.go\nrename to other/runner.go\n", want: []string{"pkg/runner test_test.go"}},
		{name: "quoted rename into the accepted package", diff: "diff --git \"a/other/runner.go\" \"b/pkg/runner test_test.go\"\nsimilarity index 100%\nrename from other/runner.go\nrename to pkg/runner test_test.go\n", want: []string{"pkg/runner test_test.go"}},
		{name: "deleted test", diff: "diff --git a/pkg/runner_test.go b/pkg/runner_test.go\n--- a/pkg/runner_test.go\n+++ /dev/null\n@@ -1 +0,0 @@\n-package feature\n", want: []string{"pkg/runner_test.go"}},
		{name: "unrecognized diff", diff: "not a diff", wantErr: true},
		{name: "invalid header", diff: "diff --git invalid\n", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := changedAcceptedGoTestPackages(tc.diff, files, hashes)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.ElementsMatch(t, tc.want, got)
		})
	}
	changed, err := changedAcceptedGoTestPackages(edit("go.mod"), []WrittenTestFile{{Path: "test_feature.py"}}, map[string]string{"test_feature.py": "accepted"})
	require.NoError(t, err)
	require.Empty(t, changed)
}
