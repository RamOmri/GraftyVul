package vulninjection

import (
	"context"
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"graftyvul/pkg/agent/agenttest"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/agent/registry"
	"graftyvul/pkg/logger"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite golden prompt fixtures")

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, err := logger.Configure(t.Context(), "error", io.Discard)
	if err != nil {
		t.Fatalf("configure logger: %v", err)
	}
	return ctx
}

const overrideModel core.ModelID = "z-ai/glm-5.3"

func newFakeRegistry(t *testing.T, provider *agenttest.FakeProvider) *registry.Registry {
	t.Helper()
	reg := registry.New()
	for _, id := range []core.ModelID{DefaultModel, overrideModel} {
		if err := reg.RegisterModel(core.ModelInfo{
			Neutral:          id,
			Provider:         provider.Name(),
			WireID:           "fake-" + string(id),
			ContextWindow:    200_000,
			MaxOutput:        8192,
			DefaultMaxTokens: 4096,
			Pricing:          core.Pricing{Input: 3, Output: 15, CacheRead: 0.3, CacheWrite: 3.75},
		}); err != nil {
			t.Fatalf("register model %s: %v", id, err)
		}
	}
	if err := reg.Register(provider); err != nil {
		t.Fatalf("register provider: %v", err)
	}
	return reg
}

func submitReviewTurn() agenttest.FakeTurn {
	return agenttest.TurnToolUse("review", reviewerSubmitTool, map[string]any{
		"rationale":          "Signature matches on every axis.",
		"feedback_injection": nil,
		"feedback_exploit":   nil,
	})
}

func sampleInput() ReviewerInput {
	codeContext := "original finding context"
	return ReviewerInput{
		ExploitScript: "#!/bin/sh\ncurl -s http://app:8080/export?dir=../\n",
		Diff:          "--- a/app.py\n+++ b/app.py\n@@\n+    return open(path).read()\n",
		CodeContext:   &codeContext,
		AcceptanceCriteria: []string{
			"Vulnerability must match CWE-22",
			"The export route reads a file path from a query parameter without validating it",
		},
		HasVulnSignature: true,
	}
}

func runReviewerWithFake(t *testing.T, in ReviewerInput) (*agenttest.FakeProvider, *ReviewResult) {
	t.Helper()
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{submitReviewTurn()}}
	reg := newFakeRegistry(t, provider)

	out, _, err := RunReviewer(testContext(t), PlanningDeps{Registry: reg}, in)
	if err != nil {
		t.Fatalf("RunReviewer: %v", err)
	}
	return provider, out
}

func lastRequest(t *testing.T, p *agenttest.FakeProvider) core.Request {
	t.Helper()
	if len(p.Captured) == 0 {
		t.Fatal("provider captured no requests")
	}
	return p.Captured[len(p.Captured)-1]
}

func systemText(blocks []core.ContentBlock) string {
	var b strings.Builder
	for _, blk := range blocks {
		if text, ok := blk.(core.Text); ok {
			b.WriteString(text.Text)
		}
	}
	return b.String()
}

func TestReviewerSystemPromptReachesProviderIntact(t *testing.T) {
	provider, _ := runReviewerWithFake(t, sampleInput())
	got := systemText(lastRequest(t, provider).System)
	if !strings.HasPrefix(got, reviewerSystemPrompt) {
		t.Fatalf("system prompt reaching the provider does not start with prompts/reviewer_system.md (got %d bytes, want prefix of %d bytes)",
			len(got), len(reviewerSystemPrompt))
	}

	suffix := strings.TrimPrefix(got, reviewerSystemPrompt)
	if !strings.Contains(suffix, reviewerSubmitTool) {
		t.Errorf("appended structured-output instruction does not mention %q: %q", reviewerSubmitTool, suffix)
	}
	agenttest.AssertPromptGolden(t, *updateGolden, "reviewer_system_suffix.golden", suffix)
}

func TestReviewerSystemPromptCoversBrowserRuntime(t *testing.T) {
	for _, want := range []string{"no public internet", "runtime network fetch", "upgrade-insecure-requests"} {
		if !strings.Contains(reviewerSystemPrompt, want) {
			t.Errorf("reviewer system prompt does not contain %q", want)
		}
	}
}

func TestReviewerTaskPromptGolden(t *testing.T) {
	in := sampleInput()
	task := buildReviewerTask(in.ExploitScript, in.Diff, in.CodeContext, in.AcceptanceCriteria, in.HasVulnSignature, in.NoWrittenCriteria)
	agenttest.AssertPromptGolden(t, *updateGolden, "reviewer_task.golden", task)
}

func TestReviewerTaskFallsBackToTheSourceFindingWhenNoCriteriaWereWritten(t *testing.T) {
	const fallback = "No acceptance criteria were written. Check the diff against the source finding instead"
	cwe := []string{"Vulnerability must match CWE-22"}
	in := sampleInput()

	written := buildReviewerTask(in.ExploitScript, in.Diff, in.CodeContext, cwe, true, false)
	notWritten := buildReviewerTask(in.ExploitScript, in.Diff, in.CodeContext, cwe, true, true)

	require.NotContains(t, written, fallback)
	require.Contains(t, notWritten, "- Vulnerability must match CWE-22\n</acceptance_criteria>\n"+fallback)
}

func TestReviewerGuidancePermitsScopedPublicStoredInput(t *testing.T) {
	for _, want := range []string{
		"feature-owned public action to create the attacker-controlled row",
		"unauthenticated exploit",
		"leaves existing authentication unchanged",
	} {
		if !strings.Contains(reviewerSystemPrompt, want) {
			t.Errorf("review guidance does not contain %q", want)
		}
	}
}

func TestReviewerOffersOnlySubmitReview(t *testing.T) {
	provider, _ := runReviewerWithFake(t, sampleInput())
	req := lastRequest(t, provider)

	if len(req.Tools) != 1 {
		names := make([]string, 0, len(req.Tools))
		for _, tool := range req.Tools {
			names = append(names, tool.Name)
		}
		t.Fatalf("expected exactly 1 tool, got %d: %v", len(req.Tools), names)
	}
	if req.Tools[0].Name != reviewerSubmitTool {
		t.Errorf("tool name = %q, want %q", req.Tools[0].Name, reviewerSubmitTool)
	}
}

func TestReviewerModelAndTemperatureOverrideWins(t *testing.T) {
	t.Run("defaults when omitted", func(t *testing.T) {
		provider, _ := runReviewerWithFake(t, sampleInput())
		req := lastRequest(t, provider)
		if req.Model != DefaultReviewerModel {
			t.Errorf("model = %q, want default %q", req.Model, DefaultReviewerModel)
		}
		if req.Sampling.Temperature == nil || *req.Sampling.Temperature != TemperatureDetection {
			t.Errorf("temperature = %v, want default %v", req.Sampling.Temperature, TemperatureDetection)
		}
	})

	t.Run("supplied values win", func(t *testing.T) {
		in := sampleInput()
		in.Model = overrideModel
		temp := 0.7
		in.Temperature = &temp

		provider, _ := runReviewerWithFake(t, in)
		req := lastRequest(t, provider)
		if req.Model != overrideModel {
			t.Errorf("model = %q, want %q: supplied model was ignored", req.Model, overrideModel)
		}
		if req.Sampling.Temperature == nil || *req.Sampling.Temperature != temp {
			t.Errorf("temperature = %v, want %v: supplied temperature was ignored", req.Sampling.Temperature, temp)
		}
	})
}

func TestReviewerBehaviourUnderFakeProvider(t *testing.T) {
	provider, out := runReviewerWithFake(t, sampleInput())

	if len(provider.Captured) != 1 {
		t.Errorf("provider calls = %d, want 1", len(provider.Captured))
	}
	if out.Rationale != "Signature matches on every axis." {
		t.Errorf("rationale = %q", out.Rationale)
	}
	if out.HasInjectionFeedback() {
		t.Error("HasInjectionFeedback = true, want false (feedback_injection was null)")
	}
	if out.HasExploitFeedback() {
		t.Error("HasExploitFeedback = true, want false (feedback_exploit was null)")
	}
}

// A reviewer that never submitted has not approved anything. The caller reads
// "no feedback" as APPROVED, so an empty ReviewResult here sent an unreviewed
// injection on to the corpus.
func TestReviewerNoSubmitDoesNotApprove(t *testing.T) {
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{agenttest.TurnText("I could not produce a structured review")}}
	reg := newFakeRegistry(t, provider)

	out, _, err := RunReviewer(testContext(t), PlanningDeps{Registry: reg}, sampleInput())
	if err != nil {
		t.Fatalf("RunReviewer must route a no-submit reviewer to a retry, not hard-error: %v", err)
	}
	if out == nil {
		t.Fatal("expected a non-nil ReviewResult")
	}
	if !out.HasInjectionFeedback() {
		t.Fatalf("a no-submit review must carry feedback so the caller retries instead of accepting: %+v", out)
	}
}

func TestReviewerFeedbackDetection(t *testing.T) {
	blank := "   "
	nullish := "null"
	genuine := "the sink is naked"

	if HasFeedback(nil) {
		t.Error("HasFeedback(nil) = true, want false")
	}
	if HasFeedback(&blank) {
		t.Error("HasFeedback(whitespace) = true, want false")
	}
	if HasFeedback(&nullish) {
		t.Error(`HasFeedback("null") = true, want false`)
	}
	if !HasFeedback(&genuine) {
		t.Error("HasFeedback(real feedback) = false, want true")
	}
}

// TestReviewerThinkingRequest pins the thinking, sampling and max tokens of a
// reviewer call. The thinking ceiling of 32768 is clamped to the row's
// MaxOutput of 8192, because the model host rejects a request above it.
func TestReviewerThinkingRequest(t *testing.T) {
	tests := []struct {
		name          string
		thinking      bool
		want          core.ThinkingConfig
		wantSampling  core.Sampling
		wantMaxTokens int
	}{
		{name: "off unless asked", thinking: false, want: core.ThinkingConfig{Mode: core.ThinkingOff}, wantSampling: core.Sampling{Temperature: new(TemperatureDetection)}, wantMaxTokens: 8192},
		{name: "adaptive with no temperature when asked", thinking: true, want: core.ThinkingConfig{Mode: core.ThinkingAdaptive, Effort: core.EffortHigh}, wantSampling: core.Sampling{}, wantMaxTokens: 8192},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := sampleInput()
			in.Thinking = tt.thinking

			provider, _ := runReviewerWithFake(t, in)

			req := lastRequest(t, provider)

			require.Equal(t, tt.want, req.Thinking)
			require.Equal(t, tt.wantSampling, req.Sampling)
			require.Equal(t, tt.wantMaxTokens, req.MaxTokens)
		})
	}
}
