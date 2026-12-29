package workflowworker

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"

	"graftyvul/internal/casepipeline"
	"graftyvul/internal/targetrepos"
	injwf "graftyvul/internal/workflows/vulninjection"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/agent/registry"
	"graftyvul/pkg/llm"
	"graftyvul/pkg/logger"
	"graftyvul/pkg/telemetry"
)

const vulnInjectionWorkflow = "vuln-injection"

// maximumCodeContextBytes caps the code context file the worker reads.
const maximumCodeContextBytes = 64 << 20

// telemetryFlushTimeout caps the time in which a finished run sends its last
// traces and metrics.
const telemetryFlushTimeout = 5 * time.Second

var (
	errUnknownWorkflow     = errors.New("unknown workflow")
	errArtifactDirRequired = errors.New("GRAFTYVUL_ARTIFACT_DIR is required")
	errCodeContextRequired = errors.New("FINDING_ID needs CODE_CONTEXT_FILE or CODE_CONTEXT_JSON")
)

// Run executes the command.
func Run() {
	which := flag.String("workflow", vulnInjectionWorkflow, "the workflow to run: vuln-injection")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)

	ctx, err := logger.Configure(ctx, envOr("LOG_LEVEL", "info"), os.Stderr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "logger: %v\n", err)
		os.Exit(1)
	}
	stopTelemetry, err := telemetry.Start(ctx)
	if err != nil {
		logger.L(ctx).Error("telemetry did not start", logger.Err(err))
		os.Exit(1)
	}

	spanCtx, span := otel.Tracer("graftyvul").Start(ctx, "graftyvul."+*which)
	runErr := run(spanCtx, *which)
	if runErr != nil {
		logger.L(ctx).Error("workflow failed", logger.Err(runErr))
		span.SetStatus(codes.Error, runErr.Error())
	}
	span.End()

	flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), telemetryFlushTimeout)
	defer cancel()
	if err := stopTelemetry(flushCtx); err != nil {
		logger.L(ctx).Warn("failed to send the last traces and metrics", logger.Err(err))
	}
	if runErr != nil {
		os.Exit(1)
	}
}

func run(ctx context.Context, which string) error {
	if which != vulnInjectionWorkflow {
		return fmt.Errorf("%w %q, want %s", errUnknownWorkflow, which, vulnInjectionWorkflow)
	}
	if err := registerStageProviders(registry.Default, which, os.Getenv("WORKFLOW_CONFIG_JSON")); err != nil {
		return err
	}

	bridge, err := targetrepos.NewBridge()
	if err != nil {
		return err
	}

	result, runErr := dispatchSafely(ctx, which, bridge)

	if resultFile := strings.TrimSpace(os.Getenv("GRAFTYVUL_RESULT_FILE")); resultFile != "" {
		if err := writeWorkflowResult(resultFile, result, runErr); err != nil {
			return err
		}
		return runErr
	}
	if runErr != nil {
		return runErr
	}
	body, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal workflow result: %w", err)
	}
	fmt.Println(string(body))
	return nil
}

// workflowResult is the envelope written to GRAFTYVUL_RESULT_FILE.
type workflowResult struct {
	Output json.RawMessage `json:"output,omitempty"`
	Error  string          `json:"error,omitempty"`
	Cause  string          `json:"cause,omitempty"`
}

func writeWorkflowResult(path string, result any, runErr error) error {
	envelope := workflowResult{}
	if runErr != nil {
		envelope.Error = failureErrorName(runErr)
		envelope.Cause = runErr.Error()
	} else {
		body, err := json.Marshal(result)
		if err != nil {
			return fmt.Errorf("marshal workflow result: %w", err)
		}
		envelope.Output = body
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("marshal workflow result envelope: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create workflow result directory: %w", err)
	}
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, body, 0o600); err != nil {
		return fmt.Errorf("write workflow result: %w", err)
	}
	if err := os.Rename(temporary, path); err != nil {
		return fmt.Errorf("publish workflow result: %w", err)
	}
	return nil
}

// dispatchSafely turns a panic into a returned error so the run still writes
// its failure to the result file.
func dispatchSafely(ctx context.Context, which string, bridge *targetrepos.Bridge) (any, error) {
	return recoverPanic(which, func() (any, error) {
		return dispatch(ctx, bridge)
	})
}

func recoverPanic(which string, fn func() (any, error)) (result any, err error) {
	defer func() {
		if r := recover(); r != nil {
			result = nil
			err = fmt.Errorf("%w: %s workflow: %v\n%s", errWorkflowPanic, which, r, debug.Stack())
		}
	}()
	return fn()
}

func dispatch(ctx context.Context, bridge *targetrepos.Bridge) (any, error) {
	blobs, err := artifactStore()
	if err != nil {
		return nil, err
	}
	traceID := envOr("TRACE_ID", newTraceID())
	announceTrace(ctx, traceID)
	recordLocalRun(ctx, vulnInjectionWorkflow, traceID)

	req, err := injectionRequestFromEnv()
	if err != nil {
		return nil, err
	}
	if len(req.CodeContext) == 0 && req.FindingID != "" {
		return nil, errCodeContextRequired
	}
	if dir := strings.TrimSpace(os.Getenv("GRAFTYVUL_SOURCE_TESTS_DIR")); dir != "" {
		req.CodeContext, err = withSourceTests(req.CodeContext, dir)
		if err != nil {
			return nil, err
		}
	}

	flag := targetrepos.RunFlag(traceID)
	bridge = bridge.WithFlag(flag)
	agentDeps := injectionAgentDeps(bridge)
	wf := injwf.New(injwf.Deps{
		Timeout:       envDuration("GRAFTYVUL_VULN_INJECTION_TIMEOUT"),
		CostBudgetUSD: envFloat("GRAFTYVUL_VULN_INJECTION_BUDGET_USD"),
		Blobs:         blobs,
		Repos:         casepipeline.NewRepos(bridge),
		Topology:      casepipeline.NewTopology(bridge),
		Agents:        casepipeline.NewInjectionAgents(agentDeps.planning, agentDeps.injector, agentDeps.exploit, bridge),
		Signatures:    casepipeline.NewSignaturesWithStore(blobs, agentDeps.planning),
		RepoBase:      envOr("VULN_INJECTION_REPO_BASE", "/app/repo"),
		TraceID:       traceID,
		Flag:          flag,
	})
	return wf.Run(ctx, req)
}

// registerStageProviders registers the selected backend. It adds OpenRouter to
// another backend when workflowConfig names a model id with a slash that the
// selected backend does not serve.
func registerStageProviders(models *registry.Registry, stage, workflowConfig string) error {
	selected, err := llm.SelectedBackend()
	if err != nil {
		return err
	}
	if err := llm.RegisterDefault(models, selected); err != nil {
		return err
	}

	var gatewayModels []core.ModelID
	if stage == vulnInjectionWorkflow && strings.TrimSpace(workflowConfig) != "" {
		var agents map[string]json.RawMessage
		if err := json.Unmarshal([]byte(workflowConfig), &agents); err != nil {
			return fmt.Errorf("WORKFLOW_CONFIG_JSON: %w", err)
		}
		for _, raw := range agents {
			var agent struct {
				Model string `json:"model"`
			}
			if json.Unmarshal(raw, &agent) == nil && strings.Contains(agent.Model, "/") && !models.Knows(core.ModelID(agent.Model)) {
				gatewayModels = append(gatewayModels, core.ModelID(agent.Model))
			}
		}
	}
	if len(gatewayModels) > 0 && selected != core.ProviderOpenRouter {
		if err := llm.Register(models, core.ProviderOpenRouter); err != nil {
			return fmt.Errorf("WORKFLOW_CONFIG_JSON names the model %q: %w", gatewayModels[0], err)
		}
	}
	for _, row := range models.Catalog() {
		wire := strings.ToLower(row.WireID)
		if row.Provider == core.ProviderOpenRouter && (strings.Contains(wire, "anthropic") || strings.Contains(wire, "claude")) {
			return fmt.Errorf("openrouter must not serve the anthropic model %q", row.WireID)
		}
	}
	for _, model := range gatewayModels {
		if !models.Knows(model) {
			return fmt.Errorf("WORKFLOW_CONFIG_JSON names the model %q, and %s does not list it", model, llm.OpenRouterModelsEnv)
		}
	}
	return nil
}

func artifactStore() (casepipeline.DirBlobs, error) {
	dir := strings.TrimSpace(os.Getenv("GRAFTYVUL_ARTIFACT_DIR"))
	if dir == "" {
		return casepipeline.DirBlobs{}, errArtifactDirRequired
	}
	return casepipeline.DirBlobs{Root: dir}, nil
}

func injectionRequestFromEnv() (injwf.Request, error) {
	req := injwf.Request{
		DeploymentID: os.Getenv("DEPLOYMENT_ID"),
		FindingID:    os.Getenv("FINDING_ID"),
		TenantID:     normalizeEnvValue(os.Getenv("TENANT_ID")),
		TargetRepo:   os.Getenv("TARGET_REPO"),
		CWE:          strings.TrimSpace(os.Getenv("CWE")),
		VulnPrompt:   os.Getenv("VULN_PROMPT"),
	}
	if strings.EqualFold(req.CWE, "null") {
		req.CWE = ""
	}
	if raw := strings.TrimSpace(os.Getenv("CODE_CONTEXT_JSON")); raw != "" {
		req.CodeContext = json.RawMessage(raw)
	} else if path := strings.TrimSpace(os.Getenv("CODE_CONTEXT_FILE")); path != "" {
		codeContext, err := readCodeContextFile(path)
		if err != nil {
			return req, fmt.Errorf("CODE_CONTEXT_FILE: %w", err)
		}
		req.CodeContext = codeContext
	}
	if len(req.CodeContext) > 0 && req.VulnPrompt == "" {
		if err := nameFromCodeContext(&req); err != nil {
			return req, err
		}
	}

	if req.FindingID != "" && req.DeploymentID == "" {
		return req, errors.New("DEPLOYMENT_ID is required when FINDING_ID is set")
	}
	if req.TargetRepo == "" {
		return req, errors.New("TARGET_REPO is required")
	}
	if req.FindingID == "" && req.VulnPrompt == "" {
		return req, errors.New("a code context with a finding_id, FINDING_ID or VULN_PROMPT is required")
	}
	if req.VulnPrompt != "" && req.CWE == "" {
		return req, errors.New("CWE is required when VULN_PROMPT is set")
	}

	cfg, err := workflowConfig()
	if err != nil {
		return req, err
	}

	switches := []struct {
		env    string
		config *bool
		skip   *bool
	}{
		{"GRAFTYVUL_SIGNATURE_EXTRACTOR", cfg.SkipSignatureExtractor, &req.SkipSignatureExtractor},
		{"GRAFTYVUL_INSTRUCTION_GENERATOR", cfg.SkipInstructionGenerator, &req.SkipInstructionGenerator},
		{"GRAFTYVUL_FEATURE_TEST_REVIEWER", cfg.SkipFeatureTestReviewer, &req.SkipFeatureTestReviewer},
		{"GRAFTYVUL_REVIEWER", cfg.SkipReviewer, &req.SkipReviewer},
	}
	for _, sw := range switches {
		if sw.config != nil {
			*sw.skip = *sw.config
			continue
		}
		enabled, err := agentEnabled(sw.env)
		if err != nil {
			return req, err
		}
		*sw.skip = !enabled
	}

	config, err := cfg.injection()
	if err != nil {
		return req, fmt.Errorf("WORKFLOW_CONFIG_JSON: %w", err)
	}
	req.Config = config
	req.Labels = cfg.Labels
	req.ResultsS3Prefix = strings.TrimSpace(cfg.ResultsS3Prefix)
	return req, nil
}

// nameFromCodeContext takes the finding id and the CWE from the code context.
// A value that the environment sets wins.
func nameFromCodeContext(req *injwf.Request) error {
	var codeContext struct {
		FindingID string `json:"finding_id"`
		CWE       string `json:"cwe"`
	}
	if err := json.Unmarshal(req.CodeContext, &codeContext); err != nil {
		return fmt.Errorf("code context: %w", err)
	}
	req.FindingID = cmp.Or(req.FindingID, strings.TrimSpace(codeContext.FindingID))
	req.CWE = cmp.Or(req.CWE, strings.TrimSpace(codeContext.CWE))
	return nil
}

var (
	errCodeContextTooLarge = errors.New("code context exceeds its limit")
	errCodeContextEmpty    = errors.New("code context file is empty")
)

func readCodeContextFile(path string) (json.RawMessage, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	body, err := io.ReadAll(io.LimitReader(file, maximumCodeContextBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maximumCodeContextBytes {
		return nil, errCodeContextTooLarge
	}

	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, errCodeContextEmpty
	}
	return body, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
