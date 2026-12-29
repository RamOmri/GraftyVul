package vulninjection

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	hdagent "graftyvul/pkg/agent"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/agent/registry"
	hdtools "graftyvul/pkg/tools"
)

var reviewerSystemPrompt = mustRender("reviewer_system.md", nil)

type reviewerTaskData struct {
	AcceptanceCriteria []string
	Diff               string
	ExploitScript      string
	CodeContext        string
	HasVulnSignature   bool
	NoWrittenCriteria  bool
}

func buildReviewerTask(exploitScript, diff string, codeContext *string, acceptanceCriteria []string, hasVulnSignature, noWrittenCriteria bool) string {
	cc := ""
	if codeContext != nil {
		cc = *codeContext
	}
	return mustRender("reviewer_task.md", reviewerTaskData{
		AcceptanceCriteria: acceptanceCriteria,
		Diff:               diff,
		ExploitScript:      exploitScript,
		CodeContext:        cc,
		HasVulnSignature:   hasVulnSignature,
		NoWrittenCriteria:  noWrittenCriteria,
	})
}

const (
	reviewerAgentName    = "vuln_injection_reviewer"
	reviewerSubmitTool   = "submit_review"
	reviewerMaxCostUSD   = 5.0
	reviewerTimeout      = 300 * time.Second
	reviewerMaxOutputTok = 8192

	reviewerThinkingMaxOutputTok = 32768

	reviewerNoSubmitRationale = "the reviewer never submitted a verdict"
)

type ReviewResult struct {
	Rationale         string  `json:"rationale" description:"Explanation of the review decision"`
	FeedbackInjection *string `json:"feedback_injection,omitempty" description:"Issues with the injection (null if it passes)"`
	FeedbackExploit   *string `json:"feedback_exploit,omitempty" description:"Issues with the exploit (null if it passes)"`
	Surrender         *string `json:"surrender,omitempty" description:"Set only when no injection in this repo can satisfy the acceptance criteria, no matter what feedback is given. Explain what makes it unreachable. Null otherwise."`
}

func (r ReviewResult) Surrendered() bool { return HasFeedback(r.Surrender) }

func (r ReviewResult) HasInjectionFeedback() bool { return HasFeedback(r.FeedbackInjection) }

func (r ReviewResult) HasExploitFeedback() bool { return HasFeedback(r.FeedbackExploit) }

func HasFeedback(value *string) bool {
	if value == nil {
		return false
	}
	stripped := strings.TrimSpace(*value)
	return stripped != "" && strings.ToLower(stripped) != "null"
}

type PlanningDeps struct {
	Registry *registry.Registry
}

type ReviewerInput struct {
	// BudgetRemainingUSD caps this call at what is left of the injection's
	// whole budget. Zero leaves the agent's own ceiling in place.
	BudgetRemainingUSD float64
	ExploitScript      string
	Diff               string
	CodeContext        *string
	AcceptanceCriteria []string
	NoWrittenCriteria  bool
	HasVulnSignature   bool
	Model              core.ModelID
	Temperature        *float64
	Thinking           bool
}

func RunReviewer(ctx context.Context, deps PlanningDeps, in ReviewerInput) (*ReviewResult, *core.RunResult, error) {
	task := buildReviewerTask(in.ExploitScript, in.Diff, in.CodeContext, in.AcceptanceCriteria, in.HasVulnSignature, in.NoWrittenCriteria)

	model := in.Model
	if model == "" {
		model = DefaultReviewerModel
	}
	temperature := TemperatureDetection
	if in.Temperature != nil {
		temperature = *in.Temperature
	}
	thinking := core.ThinkingConfig{Mode: core.ThinkingOff}
	sampling := core.Sampling{Temperature: &temperature}
	maxTokens := reviewerMaxOutputTok
	if in.Thinking {
		thinking = core.ThinkingConfig{Mode: core.ThinkingAdaptive, Effort: core.EffortHigh}
		sampling = core.Sampling{}
		maxTokens = reviewerThinkingMaxOutputTok
	}

	def := core.AgentDef{
		AgentName:      reviewerAgentName,
		Model:          model,
		SystemPrompt:   reviewerSystemPrompt,
		MaxTokens:      maxTokens,
		Thinking:       thinking,
		Sampling:       sampling,
		OptionalSubmit: true,
		Budget: core.Budget{
			MaxCostUSD: clampBudget(reviewerMaxCostUSD, in.BudgetRemainingUSD),
			Timeout:    reviewerTimeout,
		},
	}

	runner, err := hdagent.NewRunner(def, deps.Registry, hdtools.NewTools())
	if err != nil {
		return nil, nil, err
	}

	out, res, err := hdagent.RunStructured(ctx, runner, task, hdagent.Submission[ReviewResult]{Name: reviewerSubmitTool})
	if err != nil {
		if errors.Is(err, hdagent.ErrMissingTerminalPayload) {
			return reviewerDidNotDecide(), res, nil
		}
		return nil, res, fmt.Errorf("reviewer agent failed: %w", err)
	}
	return &out, res, nil
}

// reviewerDidNotDecide is the verdict for a reviewer that never reached one:
// it answered in prose instead of calling the submit tool, or exhausted its
// budget with nothing to say.
//
// It used to return an empty ReviewResult, and the caller reads "no injection
// feedback and no exploit feedback" as APPROVED
// (workflows/vulninjection/steps.go). So a reviewer that blew its context
// window, or was refused by the provider, approved the injection, and the run
// went on to save the patch, generate the benchmark case and open a corpus
// pull request with nothing having reviewed it. Every sibling agent in this
// package fails closed on the same condition; the reviewer was the one that
// turned "never ran" into "passed".
//
// The feedback routes the caller to a retry rather than a hard failure, so a
// transient no-submit costs an attempt instead of the run.
func reviewerDidNotDecide() *ReviewResult {
	feedback := reviewerNoSubmitRationale +
		", so the injection has not been reviewed; re-run the review"
	return &ReviewResult{
		Rationale:         reviewerNoSubmitRationale,
		FeedbackInjection: &feedback,
	}
}
