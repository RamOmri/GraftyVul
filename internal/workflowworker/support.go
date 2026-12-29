package workflowworker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"graftyvul/internal/agents/modelalias"
	injagents "graftyvul/internal/agents/vulninjection"
	"graftyvul/internal/casemeta"
	"graftyvul/internal/casepipeline"
	"graftyvul/internal/targetrepos"
	"graftyvul/internal/testsuite"
	injwf "graftyvul/internal/workflows/vulninjection"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/agent/registry"
	"graftyvul/pkg/llm"
	"graftyvul/pkg/logger"
)

// defaultModel returns the model that every injection-stage agent runs when
// WORKFLOW_CONFIG_JSON is unset.
func defaultModel() (core.ModelID, error) {
	selected, err := llm.SelectedBackend()
	if err != nil {
		return "", err
	}
	if selected == core.ProviderOpenRouter {
		return llm.DefaultOpenRouterModel()
	}
	return injagents.DefaultModel, nil
}

type agentConfigJSON struct {
	Model       string   `json:"model"`
	Temperature *float64 `json:"temperature"`
	Thinking    bool     `json:"thinking"`
}

type workflowConfigJSON struct {
	InstructionAgent   *agentConfigJSON `json:"instruction_agent"`
	InjectionAgent     agentConfigJSON  `json:"injection_agent"`
	ExploitWriterAgent agentConfigJSON  `json:"exploit_writer_agent"`
	ReviewAgent        agentConfigJSON  `json:"review_agent"`
	TestWriterAgent    *agentConfigJSON `json:"test_writer_agent"`
	TestReviewerAgent  *agentConfigJSON `json:"test_reviewer_agent"`

	ResultsS3Prefix string            `json:"results_s3_prefix"`
	Labels          map[string]string `json:"labels"`

	SkipSignatureExtractor   *bool `json:"skip_signature_extractor"`
	SkipInstructionGenerator *bool `json:"skip_instruction_generator"`
	SkipFeatureTestReviewer  *bool `json:"skip_feature_test_reviewer"`
	SkipReviewer             *bool `json:"skip_reviewer"`
}

// defaultWorkflowConfig is the injection-stage configuration a run takes when
// WORKFLOW_CONFIG_JSON is unset. Every agent runs model.
func defaultWorkflowConfig(model string) workflowConfigJSON {
	return workflowConfigJSON{
		InstructionAgent:   &agentConfigJSON{Model: model, Temperature: new(0.5)},
		InjectionAgent:     agentConfigJSON{Model: model, Temperature: new(0.0)},
		ExploitWriterAgent: agentConfigJSON{Model: model, Temperature: new(0.0)},
		ReviewAgent:        agentConfigJSON{Model: model, Thinking: true},
		TestWriterAgent:    &agentConfigJSON{Model: model},
		TestReviewerAgent:  &agentConfigJSON{Model: model, Thinking: true},
	}
}

func envDuration(name string) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name)))
	if err != nil || secs <= 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

func agentEnabled(name string) (bool, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return true, nil
	}
	enabled, err := strconv.ParseBool(v)
	if err != nil {
		return true, fmt.Errorf("%s=%q: %w", name, v, err)
	}
	return enabled, nil
}

func envFloat(name string) float64 {
	value, err := strconv.ParseFloat(strings.TrimSpace(os.Getenv(name)), 64)
	if err != nil || value <= 0 {
		return 0
	}
	return value
}

func normalizeEnvValue(raw string) string {
	value := strings.TrimSpace(raw)
	if strings.EqualFold(value, "null") || strings.EqualFold(value, "none") {
		return ""
	}
	return value
}

func (c workflowConfigJSON) injection() (injwf.Config, error) {
	instruction, err := c.InstructionAgent.toInjectionPtr()
	if err != nil {
		return injwf.Config{}, fmt.Errorf("instruction_agent: %w", err)
	}
	injector, err := c.InjectionAgent.toInjection()
	if err != nil {
		return injwf.Config{}, fmt.Errorf("injection_agent: %w", err)
	}
	exploitWriter, err := c.ExploitWriterAgent.toInjection()
	if err != nil {
		return injwf.Config{}, fmt.Errorf("exploit_writer_agent: %w", err)
	}
	reviewer, err := c.ReviewAgent.toInjection()
	if err != nil {
		return injwf.Config{}, fmt.Errorf("review_agent: %w", err)
	}
	testWriter, err := c.TestWriterAgent.toInjectionPtr()
	if err != nil {
		return injwf.Config{}, fmt.Errorf("test_writer_agent: %w", err)
	}
	testReviewer, err := c.TestReviewerAgent.toInjectionPtr()
	if err != nil {
		return injwf.Config{}, fmt.Errorf("test_reviewer_agent: %w", err)
	}
	return injwf.Config{
		InstructionGenerator: instruction,
		Injector:             injector,
		ExploitWriter:        exploitWriter,
		Reviewer:             reviewer,
		FeatureTestWriter:    testWriter,
		FeatureTestReviewer:  testReviewer,
	}, nil
}

func workflowConfig() (workflowConfigJSON, error) {
	raw := strings.TrimSpace(os.Getenv("WORKFLOW_CONFIG_JSON"))
	if raw == "" {
		model, err := defaultModel()
		if err != nil {
			return workflowConfigJSON{}, err
		}
		return defaultWorkflowConfig(string(model)), nil
	}
	var cfg workflowConfigJSON
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, fmt.Errorf("WORKFLOW_CONFIG_JSON: %w", err)
	}
	return cfg, nil
}

func (a agentConfigJSON) toInjection() (injwf.AgentConfig, error) {
	model, err := modelalias.Resolve(a.Model, "")
	if err != nil {
		return injwf.AgentConfig{}, err
	}
	return injwf.AgentConfig{Model: string(model), Temperature: a.Temperature, Thinking: a.Thinking}, nil
}

func (a *agentConfigJSON) toInjectionPtr() (*injwf.AgentConfig, error) {
	if a == nil {
		return nil, nil
	}
	cfg, err := a.toInjection()
	if err != nil {
		return nil, err
	}
	return &cfg, nil
}

type injectionDeps struct {
	planning injagents.PlanningDeps
	injector injagents.InjectorDeps
	exploit  injagents.ExploitWriterDeps
}

func injectionAgentDeps(bridge *targetrepos.Bridge) injectionDeps {
	return injectionDeps{
		planning: injagents.PlanningDeps{Registry: registry.Default},
		injector: injagents.InjectorDeps{
			ModelRegistry: registry.Default,
			Bridge:        bridge,
			Git:           casepipeline.GitAdapter{},
		},
		exploit: injagents.ExploitWriterDeps{
			ModelRegistry: registry.Default,
			Bridge:        bridge,
			Repos:         casepipeline.NewRepos(bridge),
		},
	}
}

func requestCWE() string {
	cwe := strings.TrimSpace(os.Getenv("CWE"))
	if strings.EqualFold(cwe, "null") {
		cwe = ""
	}
	if cwe == "" {
		cwe = strings.TrimSpace(os.Getenv("FINDING_CWE"))
	}
	return cwe
}

func newTraceID() string {
	return uuid.NewString()
}

func announceTrace(ctx context.Context, traceID string) {
	span := trace.SpanFromContext(ctx)
	span.SetAttributes(
		attribute.String("nul.meta.execution", traceID),
		attribute.String("nul.meta.target_repo", os.Getenv("TARGET_REPO")))

	logger.L(ctx).Info("graftyvul stage trace",
		logger.String("graftyvul_trace_id", traceID),
		logger.String("grafana_trace_id", span.SpanContext().TraceID().String()))
}

var agentSwitches = []string{
	"GRAFTYVUL_SIGNATURE_EXTRACTOR",
	"GRAFTYVUL_INSTRUCTION_GENERATOR",
	"GRAFTYVUL_FEATURE_TEST_REVIEWER",
	"GRAFTYVUL_REVIEWER",
}

func agentStates() map[string]bool {
	states := make(map[string]bool, len(agentSwitches))
	for _, env := range agentSwitches {
		enabled, err := agentEnabled(env)
		states[env] = enabled && err == nil
	}
	return states
}

func recordLocalRun(ctx context.Context, which, traceID string) {
	path := strings.TrimSpace(os.Getenv("GRAFTYVUL_RUN_LOG"))
	if path == "" {
		return
	}

	entry := map[string]any{
		"recorded_at":        time.Now().UTC().Format(time.RFC3339),
		"stage":              which,
		"graftyvul_trace_id": traceID,
		"grafana_trace_id":   trace.SpanFromContext(ctx).SpanContext().TraceID().String(),
		"target_repo":        os.Getenv("TARGET_REPO"),
		"cwe":                requestCWE(),
		"finding_id":         os.Getenv("FINDING_ID"),
		"deployment_id":      os.Getenv("DEPLOYMENT_ID"),
		"version":            os.Getenv("VERSION"),
		"source_tests_dir":   os.Getenv("GRAFTYVUL_SOURCE_TESTS_DIR"),
		"injection_budget":   envFloat("GRAFTYVUL_VULN_INJECTION_BUDGET_USD"),
		"agents_enabled":     agentStates(),
	}
	if config, err := workflowConfig(); err == nil {
		entry["workflow_config"] = config
	} else {
		entry["workflow_config_error"] = err.Error()
	}

	line, err := json.Marshal(entry)
	if err != nil {
		logger.L(ctx).Warn("could not render the local run record", logger.Err(err))
		return
	}

	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		logger.L(ctx).Warn("could not open the local run log",
			logger.String("path", path), logger.Err(err))
		return
	}
	defer file.Close()
	if _, err := file.Write(append(line, '\n')); err != nil {
		logger.L(ctx).Warn("could not append to the local run log",
			logger.String("path", path), logger.Err(err))
		return
	}
	logger.L(ctx).Info("recorded the local run", logger.String("path", path))
}

var (
	errWorkflowPanic      = errors.New("workflow panicked")
	errSourceTestsContext = errors.New("source tests need a code context to join")
	errNoSourceTestFiles  = errors.New("no file there is a test the worker reads. It reads code files, such as .go, .py, .ts or .java, that are named as tests or sit below a folder such as tests or __tests__ inside the directory. It does not read .vue, .sql or .yaml files, and internal/testsuite/testsuite.go holds the full list. It skips support files such as orders_helper.py, and files below a folder such as fixtures, mocks, helpers or support unless they are named as tests. It also skips empty files, files over 512 KiB, folders such as .git, vendor and build, and links to folders")
	errNoSourceTests      = errors.New("no source test file holds a test declaration or an assertion word")
)

func withSourceTests(codeContext json.RawMessage, dir string) (json.RawMessage, error) {
	if len(codeContext) == 0 {
		return nil, errSourceTestsContext
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(codeContext, &fields); err != nil {
		return nil, fmt.Errorf("parse code context: %w", err)
	}
	if fields == nil {
		return nil, errSourceTestsContext
	}

	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("read source tests: %w", err)
	}
	candidates := testsuite.Candidates(resolved)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("read source tests from %s: %w", dir, errNoSourceTestFiles)
	}
	tests := testsuite.Excerpts(resolved, candidates)
	if len(tests) == 0 {
		return nil, fmt.Errorf("read source tests from %s: %w", dir, errNoSourceTests)
	}
	suite, err := json.Marshal(tests)
	if err != nil {
		return nil, fmt.Errorf("marshal source tests: %w", err)
	}
	fields["test_suite"] = suite

	return json.Marshal(fields)
}

func failureErrorName(runErr error) string {
	if errors.Is(runErr, errWorkflowPanic) {
		return "WorkflowPanicked"
	}
	if failure, ok := casemeta.GateFailureOf(runErr); ok {
		return failure.ErrorName()
	}
	if c, ok := injwf.ComponentOf(runErr); ok {
		return string(c)
	}
	return "WorkflowFailed"
}
