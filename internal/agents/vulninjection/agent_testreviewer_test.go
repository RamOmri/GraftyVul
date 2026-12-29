package vulninjection

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"graftyvul/internal/repotools"
	"graftyvul/internal/targetrepos"
	"graftyvul/internal/testsuite"
	"graftyvul/pkg/agent/agenttest"
	"graftyvul/pkg/agent/core"
)

func baseFeatureTestReviewerInput(t *testing.T) FeatureTestReviewerInput {
	t.Helper()
	return FeatureTestReviewerInput{
		RepoPath:     t.TempDir(),
		FeatureBrief: []string{"add GET /api/lookup?code=<n>", "respond with the stored note for that code"},
		RepoConfig: targetrepos.RepoConfig{Tests: targetrepos.RepoTests{
			Command:   []string{".venv/bin/python", "-m", "pytest", "tests/"},
			Directory: "tests",
			FileGlob:  "test_*.py",
		}},
		SourceTests: []testsuite.Entry{{
			FilePath: "tests/test_notes.py",
			Excerpt:  "def test_notes_lookup():\nassert response.status_code == 200",
		}},
		PlannedTestFiles: []PlannedTestFile{{
			Path:       "tests/test_lookup.py",
			References: []string{"GET /api/lookup?code=<n>"},
		}},
		WrittenTests: []WrittenTestFile{{Path: "tests/test_lookup.py", Content: pytestFile}},
	}
}

func TestRunFeatureTestReviewerPasses(t *testing.T) {
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{
		agenttest.TurnToolUse("r1", featureTestReviewerSubmitTool, map[string]any{
			"passed":    true,
			"rationale": "the tests drive the planned endpoint and fail on the missing route",
		}),
	}}

	out, _, err := RunFeatureTestReviewer(testContext(t), PlanningDeps{Registry: newFakeRegistry(t, provider)}, baseFeatureTestReviewerInput(t))

	require.NoError(t, err)
	require.True(t, out.Passed)
	require.Empty(t, out.Feedback)
	require.Len(t, provider.Captured, 1)
}

func TestFeatureTestReviewerReadsExistingConstructorBeforeRejecting(
	t *testing.T,
) {
	in := baseFeatureTestReviewerInput(t)
	require.NoError(t, os.WriteFile(filepath.Join(in.RepoPath, "logger.go"),
		[]byte(loggerConstructor), 0o600))
	in.WrittenTests = []WrittenTestFile{{
		Path: "tests/feature_test.go",
		Content: `package feature_test

import (
    "testing"
    "example.com/app/feature"
    "example.com/app/logger"
)

func TestFeature(t *testing.T) {
    log := logger.NewLogger()
    if err := feature.Run(log); err != nil {
        t.Fatal(err)
    }
}
`,
	}}
	const feedback = "tests/feature_test.go assigns one value from " +
		"logger.NewLogger() (*Logger, error); receive both values and check err"
	review := agenttest.TurnToolUse("r1", featureTestReviewerSubmitTool,
		map[string]any{
			"passed": false, "feedback": feedback,
			"rationale": "the existing constructor returns two values",
		})
	review.OnRequest = func(req core.Request) {
		requireReadResult(t, req, "read1", "func NewLogger() (*Logger, error)")
	}
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{
		agenttest.TurnToolUse("read1", repotools.ToolRead,
			map[string]any{"file_path": "logger.go"}),
		review,
	}}

	out, _, err := RunFeatureTestReviewer(testContext(t),
		PlanningDeps{Registry: newFakeRegistry(t, provider)}, in)

	require.NoError(t, err)
	require.False(t, out.Passed)
	require.Equal(t, feedback, out.Feedback)
	require.Len(t, provider.Captured, 2)
	var toolNames []string
	for _, tool := range provider.Captured[0].Tools {
		toolNames = append(toolNames, tool.Name)
	}
	require.ElementsMatch(t, []string{
		repotools.ToolRead, repotools.ToolGlob, repotools.ToolGrep,
		repotools.ToolGetDirectoryTree, featureTestReviewerSubmitTool,
	}, toolNames)
}

func TestRunFeatureTestReviewerRequiresFeedbackOnRejection(t *testing.T) {
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{
		agenttest.TurnToolUse("r1", featureTestReviewerSubmitTool, map[string]any{
			"passed":    false,
			"rationale": "the test pins an exact error string",
		}),
		agenttest.TurnToolUse("r2", featureTestReviewerSubmitTool, map[string]any{
			"passed":    false,
			"rationale": "the test pins an exact error string",
			"feedback":  "assert the 2xx class instead of the exact body",
		}),
	}}

	out, _, err := RunFeatureTestReviewer(testContext(t), PlanningDeps{Registry: newFakeRegistry(t, provider)}, baseFeatureTestReviewerInput(t))

	require.NoError(t, err)
	require.False(t, out.Passed)
	require.Contains(t, out.Feedback, "2xx class")
	require.Len(t, provider.Captured, 2, "the feedback-less rejection must force a retry")
}

func TestRunFeatureTestReviewerWithoutAVerdictIsUnavailable(t *testing.T) {
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{agenttest.TurnText("the tests look fine to me")}}

	out, _, err := RunFeatureTestReviewer(testContext(t), PlanningDeps{Registry: newFakeRegistry(t, provider)}, baseFeatureTestReviewerInput(t))

	require.NoError(t, err)
	require.False(t, out.Passed, "a reviewer that never submitted must not read as a pass")
	require.Empty(t, out.Feedback)
	require.Equal(t, FeatureTestReviewerStatusUnavailable, out.Status)
}

func TestFeatureTestReviewerSystemPromptGolden(t *testing.T) {
	agenttest.AssertPromptGolden(t, *updateGolden, "featuretestreviewer_system.golden", featureTestReviewerSystemPrompt)
}

func TestFeatureTestReviewerTaskGolden(t *testing.T) {
	in := baseFeatureTestReviewerInput(t)
	in.FeatureSignature = &FeatureSignature{
		Description:     "Look a note up by code",
		IntendedInputs:  []string{"a numeric code"},
		RejectedInputs:  []string{"a SQL fragment"},
		SuccessResponse: "200 with the note",
	}
	in.PlannedTestFiles = []PlannedTestFile{{
		Path:       "tests/test_lookup.py",
		References: []string{"GET /api/lookup?code=<n>"},
	}}

	agenttest.AssertPromptGolden(t, *updateGolden, "featuretestreviewer_task.golden", buildFeatureTestReviewerTask(in))
}

func TestFeatureTestReviewerTaskLiftsTheDeclaredFileLimitWhenNoneWereDeclared(t *testing.T) {
	const override = "This overrides pass criteria 1 and 3 where they limit a test to the routes and symbols of the declared test files."
	declared := baseFeatureTestReviewerInput(t)
	undeclared := baseFeatureTestReviewerInput(t)
	undeclared.PlannedTestFiles = nil

	require.NotContains(t, buildFeatureTestReviewerTask(declared), override)
	require.Contains(t, buildFeatureTestReviewerTask(undeclared), "None were declared, so the tests choose the feature's routes and symbols. "+override)
}

func TestFeatureTestReviewerTaskWithoutABriefNamesWhatToJudgeAgainst(t *testing.T) {
	tests := []struct {
		name          string
		signature     *FeatureSignature
		noSourceTests bool
		want          []string
		absent        string
	}{
		{
			name:      "signature present",
			signature: &FeatureSignature{Description: "Look a note up by code"},
			want: []string{
				"No feature brief was written. Judge the tests against the feature signature in place of the brief.",
				"Fail one only when it contradicts the feature signature or the repository.",
			},
			absent: "Judge the tests against the target repository",
		},
		{
			name: "signature missing",
			want: []string{
				"No feature brief was written. Judge the tests against the source repository's tests and the target repository in place of the brief.",
				"Fail one only when it contradicts the repository.",
			},
			absent: "feature signature",
		},
		{
			name:          "signature and source tests missing",
			noSourceTests: true,
			want: []string{
				"No feature brief was written. Judge the tests against the target repository in place of the brief.",
				"Fail one only when it contradicts the repository.",
			},
			absent: "feature signature",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := baseFeatureTestReviewerInput(t)
			in.FeatureBrief = nil
			in.PlannedTestFiles = nil
			in.FeatureSignature = tt.signature
			if tt.noSourceTests {
				in.SourceTests = nil
			}

			task := buildFeatureTestReviewerTask(in)

			for _, want := range tt.want {
				require.Contains(t, task, want)
			}
			require.NotContains(t, task, tt.absent)
		})
	}
}

// TestFeatureTestReviewerMaxTokens pins that the thinking ceiling of 32768 is
// clamped to the row's MaxOutput of 8192, because the model host rejects a
// request above it.
func TestFeatureTestReviewerMaxTokens(t *testing.T) {
	tests := []struct {
		name          string
		thinking      bool
		wantMaxTokens int
	}{
		{name: "thinking off keeps its ceiling", thinking: false, wantMaxTokens: 8192},
		{name: "thinking on is clamped to the row", thinking: true, wantMaxTokens: 8192},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{
				agenttest.TurnToolUse("r1", featureTestReviewerSubmitTool, map[string]any{
					"passed":    true,
					"rationale": "the tests drive the planned endpoint and fail on the missing route",
				}),
			}}
			in := baseFeatureTestReviewerInput(t)
			in.Thinking = tt.thinking

			_, _, err := RunFeatureTestReviewer(testContext(t), PlanningDeps{Registry: newFakeRegistry(t, provider)}, in)
			require.NoError(t, err)

			require.Equal(t, tt.wantMaxTokens, lastRequest(t, provider).MaxTokens)
		})
	}
}
