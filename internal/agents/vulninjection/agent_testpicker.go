package vulninjection

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	hdagent "graftyvul/pkg/agent"
	"graftyvul/pkg/agent/core"
	hdtools "graftyvul/pkg/tools"
)

var testPickerSystemPrompt = mustRender("test_picker_system.md", nil)

const (
	testPickerAgentName  = "vuln_injection_test_picker"
	testPickerSubmitTool = "set_relevant_tests"
	testPickerMaxCostUSD = 0.50
	testPickerTimeout    = 180 * time.Second
	testPickerMaxOutTok  = 2048

	maxTestCandidates = 400
)

type TestPickerInput struct {
	FilePath   string
	Summary    string
	DataFlow   string
	Candidates []string

	// BudgetRemainingUSD caps this call at what is left of the stage budget.
	BudgetRemainingUSD float64

	Model core.ModelID
}

type PickedTest struct {
	Path string `json:"path" description:"One of the exact paths from the candidates list, spelled exactly as provided"`
	Why  string `json:"why" description:"One short sentence naming the behaviour this file tests"`
}

type TestPickerOutput struct {
	Relevant []PickedTest `json:"relevant" description:"Every test file that exercises the feature the vulnerability is in, most relevant first. Empty when no candidate exercises it."`
}

type testPickerRequest struct {
	VulnerableFile string   `json:"vulnerable_file"`
	Summary        string   `json:"summary"`
	DataFlow       string   `json:"data_flow,omitempty"`
	Candidates     []string `json:"candidates"`
}

func (out TestPickerOutput) validate(offered map[string]bool) string {
	seen := map[string]bool{}
	for _, picked := range out.Relevant {
		path := strings.TrimSpace(picked.Path)
		if path == "" {
			return "every entry needs a path"
		}
		if !offered[path] {
			return fmt.Sprintf("%q was not in the candidates list; return only the paths given, spelled exactly as provided", path)
		}
		if seen[path] {
			return fmt.Sprintf("%q appears more than once", path)
		}
		seen[path] = true
		if strings.TrimSpace(picked.Why) == "" {
			return fmt.Sprintf("%q needs one sentence naming the behaviour it tests", path)
		}
	}
	return ""
}

func (out TestPickerOutput) paths() []string {
	paths := make([]string, 0, len(out.Relevant))
	for _, picked := range out.Relevant {
		paths = append(paths, strings.TrimSpace(picked.Path))
	}
	return paths
}

func buildTestPickerTask(in TestPickerInput) string {
	candidates := in.Candidates
	if len(candidates) > maxTestCandidates {
		candidates = candidates[:maxTestCandidates]
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(testPickerRequest{
		VulnerableFile: in.FilePath,
		Summary:        in.Summary,
		DataFlow:       in.DataFlow,
		Candidates:     candidates,
	}); err != nil {
		return ""
	}
	return mustRender("test_picker_task.md", strings.TrimRight(buf.String(), "\n"))
}

func RunTestPicker(ctx context.Context, deps PlanningDeps, in TestPickerInput) ([]string, *core.RunResult, error) {
	if len(in.Candidates) == 0 {
		return nil, nil, nil
	}

	model := in.Model
	if model == "" {
		model = DefaultModel
	}
	temperature := TemperatureDetection

	def := core.AgentDef{
		AgentName:    testPickerAgentName,
		Model:        model,
		SystemPrompt: testPickerSystemPrompt,
		MaxTokens:    testPickerMaxOutTok,
		Thinking:     core.ThinkingConfig{Mode: core.ThinkingOff},
		Sampling:     core.Sampling{Temperature: &temperature},
		Budget:       core.Budget{MaxCostUSD: clampBudget(testPickerMaxCostUSD, in.BudgetRemainingUSD), Timeout: testPickerTimeout},
	}

	runner, err := hdagent.NewRunner(def, deps.Registry, hdtools.NewTools())
	if err != nil {
		return nil, nil, err
	}

	offered := make(map[string]bool, len(in.Candidates))
	for _, path := range in.Candidates {
		offered[path] = true
	}

	out, res, err := hdagent.RunStructured(ctx, runner, buildTestPickerTask(in), hdagent.Submission[TestPickerOutput]{
		Name:     testPickerSubmitTool,
		Validate: func(result TestPickerOutput) string { return result.validate(offered) },
	})
	if err != nil {
		return nil, res, fmt.Errorf("test picker agent failed: %w", err)
	}
	if reason := out.validate(offered); reason != "" {
		return nil, res, fmt.Errorf("test picker returned an invalid submission: %s", reason)
	}

	return out.paths(), res, nil
}
