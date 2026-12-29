package vulninjection

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"graftyvul/internal/repotools"
	"graftyvul/internal/targetrepos"
	"graftyvul/internal/testsuite"
	hdagent "graftyvul/pkg/agent"
	"graftyvul/pkg/agent/core"
)

var featureTestReviewerSystemPrompt = mustRender("feature_test_reviewer_system.md", nil)

const (
	featureTestReviewerAgentName  = "feature_test_reviewer"
	featureTestReviewerSubmitTool = "submit_review"
	featureTestReviewerTimeout    = 300 * time.Second
	featureTestReviewerMaxCostUSD = 1.0
	featureTestReviewerMaxTokens  = 8192

	featureTestReviewerThinkingMaxTokens = 32768
)

const featureTestReviewerMissingFeedback = "feedback is required when passed=false. " +
	"Provide specific guidance on what the test writer needs to fix."

const featureTestReviewerNoSubmit = "the feature test reviewer never submitted a verdict"

// FeatureTestReviewerStatusUnavailable marks a review that has no verdict.
const FeatureTestReviewerStatusUnavailable = "unavailable"

type FeatureTestReviewerInput struct {
	RepoPath           string
	FeatureBrief       []string
	FeatureSignature   *FeatureSignature
	RepoConfig         targetrepos.RepoConfig
	SourceTests        []testsuite.Entry
	PlannedTestFiles   []PlannedTestFile
	WrittenTests       []WrittenTestFile
	Model              core.ModelID
	Temperature        *float64
	Thinking           bool
	BudgetRemainingUSD float64
}

// FeatureTestReviewerOutput orders the rationale before the verdict so the
// model writes its reasoning first and decides from it. With the verdict first
// the rationale is a narration written afterwards, which drifts: a point stated
// as failed is then argued to hold.
type FeatureTestReviewerOutput struct {
	Rationale string `json:"rationale" description:"State for each of the five pass criteria, in order, whether it holds, before deciding"`
	Passed    bool   `json:"passed" description:"True when all five pass criteria hold"`
	Feedback  string `json:"feedback,omitempty" description:"If failed, specific guidance for the test writer on what to change"`
	Status    string `json:"-"`
}

type featureTestReviewerTaskData struct {
	FeatureBrief     []string
	PlannedTestFiles []PlannedTestFile
	FeatureSignature *FeatureSignature
	Tests            targetrepos.RepoTests
	SourceTests      []testsuite.Entry
	WrittenTests     []WrittenTestFile
}

func buildFeatureTestReviewerTask(in FeatureTestReviewerInput) string {
	return mustRender("feature_test_reviewer_task.md", featureTestReviewerTaskData{
		FeatureBrief:     in.FeatureBrief,
		PlannedTestFiles: in.PlannedTestFiles,
		FeatureSignature: in.FeatureSignature,
		Tests:            in.RepoConfig.Tests,
		SourceTests:      in.SourceTests,
		WrittenTests:     in.WrittenTests,
	})
}

func RunFeatureTestReviewer(ctx context.Context, deps PlanningDeps, in FeatureTestReviewerInput) (*FeatureTestReviewerOutput, *core.RunResult, error) {
	toolRegistry, err := repotools.NewRegistry(ctx, repotools.RepoOptions{
		RepoPath: in.RepoPath,
		ReadOnly: true,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("feature test reviewer repository tools: %w", err)
	}

	temperature := TemperatureDetection
	if in.Temperature != nil {
		temperature = *in.Temperature
	}
	thinking := core.ThinkingConfig{Mode: core.ThinkingOff}
	sampling := core.Sampling{Temperature: &temperature}
	maxTokens := featureTestReviewerMaxTokens
	if in.Thinking {
		thinking = core.ThinkingConfig{Mode: core.ThinkingAdaptive, Effort: core.EffortHigh}
		sampling = core.Sampling{}
		maxTokens = featureTestReviewerThinkingMaxTokens
	}

	def := core.AgentDef{
		AgentName:      featureTestReviewerAgentName,
		Model:          cmp.Or(in.Model, DefaultReviewerModel),
		SystemPrompt:   featureTestReviewerSystemPrompt,
		ToolNames:      repotools.ReadOnlyToolNames(),
		MaxTokens:      maxTokens,
		Thinking:       thinking,
		Sampling:       sampling,
		OptionalSubmit: true,
		Budget: core.Budget{
			MaxCostUSD: clampBudget(featureTestReviewerMaxCostUSD, in.BudgetRemainingUSD),
			Timeout:    featureTestReviewerTimeout,
		},
	}

	runner, err := hdagent.NewRunner(def, deps.Registry, toolRegistry)
	if err != nil {
		return nil, nil, err
	}

	out, res, err := hdagent.RunStructured(ctx, runner, buildFeatureTestReviewerTask(in),
		hdagent.Submission[FeatureTestReviewerOutput]{
			Name: featureTestReviewerSubmitTool,
			Validate: func(result FeatureTestReviewerOutput) string {
				if !result.Passed && strings.TrimSpace(result.Feedback) == "" {
					return featureTestReviewerMissingFeedback
				}
				return ""
			},
		})
	if err != nil {
		if errors.Is(err, hdagent.ErrMissingTerminalPayload) {
			return featureTestReviewerDidNotDecide(), res, nil
		}
		return nil, res, fmt.Errorf("feature test reviewer agent failed: %w", err)
	}
	return &out, res, nil
}

func featureTestReviewerDidNotDecide() *FeatureTestReviewerOutput {
	return &FeatureTestReviewerOutput{
		Status:    FeatureTestReviewerStatusUnavailable,
		Passed:    false,
		Rationale: featureTestReviewerNoSubmit,
	}
}
