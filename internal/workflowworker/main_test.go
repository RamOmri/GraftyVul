package workflowworker

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"graftyvul/internal/casepipeline"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/agent/registry"
	"graftyvul/pkg/lib/testctx"
	"graftyvul/pkg/llm"
)

func TestAMissingKeyNamesTheVariable(t *testing.T) {
	tests := []struct {
		name         string
		backend      string
		wantVariable string
	}{
		{name: "the default backend needs the fireworks key", backend: "", wantVariable: "FIREWORKS_API_KEY"},
		{name: "openrouter needs the openrouter key", backend: "openrouter", wantVariable: "OPENROUTER_API_KEY"},
		{name: "the removed anthropic backend is refused", backend: "anthropic", wantVariable: "LLM_BACKEND"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("LLM_BACKEND", tt.backend)
			t.Setenv("OPENROUTER_API_KEY", "")
			t.Setenv("FIREWORKS_API_KEY", "")

			err := run(testctx.GetTestLogger(t), vulnInjectionWorkflow)

			require.ErrorContains(t, err, tt.wantVariable)
		})
	}
}

func TestTheFireworksKeyAloneServesEveryAgent(t *testing.T) {
	setOnlyKey(t, "", "FIREWORKS_API_KEY")
	models := registry.New()

	err := registerStageProviders(models, vulnInjectionWorkflow, "")

	require.NoError(t, err)
	for authored, wire := range map[core.ModelID]string{
		core.ModelGLM53: "accounts/fireworks/models/glm-5p3",
		"unknown":       "accounts/fireworks/models/glm-5p3",
		"glm-5.3-flash": "accounts/fireworks/models/glm-5p3-flash",
	} {
		provider, row, err := models.Resolve(authored)
		require.NoError(t, err)
		require.Equal(t, core.ProviderFireworks, provider.Name())
		require.Equal(t, wire, row.WireID)
	}
}

func TestTheOpenRouterKeyAloneServesEveryAgent(t *testing.T) {
	setOnlyKey(t, "openrouter", "OPENROUTER_API_KEY")
	models := registry.New()

	err := registerStageProviders(models, vulnInjectionWorkflow, "")

	require.NoError(t, err)
	for _, authored := range []core.ModelID{core.ModelGLM53, "z-ai/glm-5.3"} {
		provider, row, err := models.Resolve(authored)
		require.NoError(t, err)
		require.Equal(t, core.ProviderOpenRouter, provider.Name())
		require.Equal(t, "z-ai/glm-5.3", row.WireID)
	}
}

func TestTheFirstOperatorModelIsTheOpenRouterDefault(t *testing.T) {
	setOnlyKey(t, "openrouter", "OPENROUTER_API_KEY")
	t.Setenv("GRAFTYVUL_OPENROUTER_MODELS", `[{"id":"qwen/qwen3-coder-next","in":0.2,"out":0.8},{"id":"moonshotai/kimi-k3","in":0.6,"out":2.5}]`)
	models := registry.New()

	err := registerStageProviders(models, vulnInjectionWorkflow, `{"review_agent":{"model":"moonshotai/kimi-k3"}}`)

	require.NoError(t, err)
	_, defaultRow, err := models.Resolve(core.ModelGLM53)
	require.NoError(t, err)
	require.Equal(t, "qwen/qwen3-coder-next", defaultRow.WireID)
	_, reviewerRow, err := models.Resolve("moonshotai/kimi-k3")
	require.NoError(t, err)
	require.Equal(t, "moonshotai/kimi-k3", reviewerRow.WireID)
}

func TestOpenRouterRefusesAConfiguredModelThatNoRowServes(t *testing.T) {
	setOnlyKey(t, "openrouter", "OPENROUTER_API_KEY")

	err := registerStageProviders(registry.New(), vulnInjectionWorkflow, `{"injection_agent":{"model":"qwen/qwen3-coder-next"}}`)

	require.ErrorContains(t, err, "qwen/qwen3-coder-next")
	require.ErrorContains(t, err, "GRAFTYVUL_OPENROUTER_MODELS")
}

// setOnlyKey gives the test the environment of a new user, who selects backend
// and sets the key variable and nothing else.
func setOnlyKey(t *testing.T, backend, key string) {
	t.Helper()
	for _, variable := range []string{
		"OPENROUTER_API_KEY", "FIREWORKS_API_KEY", llm.OpenRouterModelsEnv, llm.CompatBaseURLEnv, llm.CompatModelEnv,
	} {
		t.Setenv(variable, "")
	}
	t.Setenv("LLM_BACKEND", backend)
	t.Setenv(key, "test")
}

func TestFireworksRunsRegisterOpenRouterOnlyForAGatewayModel(t *testing.T) {
	const glm = `[{"id":"z-ai/glm-5.3","in":0.07,"out":1.4}]`
	const openRouterRun = `{"skip_scanner":false,"injection_agent":{"model":"z-ai/glm-5.3","temperature":null}}`
	const fireworksRun = `{"skip_scanner":false,"injection_agent":{"model":"glm-5.3","temperature":null}}`
	tests := []struct {
		name       string
		stage      string
		models     string
		config     string
		openRouter bool
		wantErr    string
	}{
		{name: "vuln injection serves the named model", stage: vulnInjectionWorkflow, models: glm, config: openRouterRun, openRouter: true},
		{name: "vuln injection on a fireworks model has no openrouter", stage: vulnInjectionWorkflow, models: glm, config: fireworksRun},
		{name: "vuln injection on the default config has no openrouter", stage: vulnInjectionWorkflow, models: glm},
		{name: "vuln injection refuses a gateway model that no row serves", stage: vulnInjectionWorkflow, models: glm, config: `{"injection_agent":{"model":"qwen/qwen3-coder-next"}}`, wantErr: "qwen/qwen3-coder-next"},
		{name: "vuln injection refuses an unreadable config", stage: vulnInjectionWorkflow, models: glm, config: "not json", wantErr: "WORKFLOW_CONFIG_JSON"},
		{name: "another stage has no openrouter", stage: "benchmark-generation", models: glm, config: openRouterRun},
		{name: "vuln injection refuses claude on openrouter", stage: vulnInjectionWorkflow, models: `[{"id":"anthropic/claude-sonnet-4.5","in":3,"out":15}]`, config: openRouterRun, wantErr: "anthropic/claude-sonnet-4.5"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for name, value := range map[string]string{
				"LLM_BACKEND":           "",
				"FIREWORKS_API_KEY":     "test",
				"OPENROUTER_API_KEY":    "test",
				llm.OpenRouterModelsEnv: tt.models,
				llm.CompatBaseURLEnv:    "",
				llm.CompatModelEnv:      "",
			} {
				t.Setenv(name, value)
			}
			models := registry.New()

			err := registerStageProviders(models, tt.stage, tt.config)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)

			_, registered := models.Provider(core.ProviderOpenRouter)
			require.Equal(t, tt.openRouter, registered)
			provider, _, err := models.Resolve(core.ModelGLM53)
			require.NoError(t, err)
			require.Equal(t, core.ProviderFireworks, provider.Name())
		})
	}
}

func TestACompatModelWithASlashNeedsNoOpenRouterKey(t *testing.T) {
	t.Setenv("LLM_BACKEND", "compat")
	t.Setenv(llm.CompatBaseURLEnv, "http://127.0.0.1:1")
	t.Setenv(llm.CompatModelEnv, "local/coder")
	t.Setenv("OPENROUTER_API_KEY", "")

	err := registerStageProviders(registry.New(), vulnInjectionWorkflow, `{"injection_agent":{"model":"local/coder"}}`)
	require.NoError(t, err)

	err = registerStageProviders(registry.New(), vulnInjectionWorkflow, `{"injection_agent":{"model":"z-ai/glm-5.3"}}`)
	require.ErrorContains(t, err, "z-ai/glm-5.3")
	require.ErrorContains(t, err, "OPENROUTER_API_KEY")
}

func TestArtifactStoreKeepsArtifactsInTheFolder(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GRAFTYVUL_ARTIFACT_DIR", dir)

	store, err := artifactStore()

	require.NoError(t, err)
	require.Equal(t, casepipeline.DirBlobs{Root: dir}, store)
}

func TestArtifactStoreNeedsTheFolder(t *testing.T) {
	t.Setenv("GRAFTYVUL_ARTIFACT_DIR", "")

	_, err := artifactStore()

	require.ErrorIs(t, err, errArtifactDirRequired)
}

func TestRunRefusesAnUnknownWorkflow(t *testing.T) {
	err := run(testctx.GetTestLogger(t), "create-pr")

	require.ErrorIs(t, err, errUnknownWorkflow)
}

func TestRecoverPanicReportsInsteadOfCrashing(t *testing.T) {
	result, err := recoverPanic("vuln-injection", func() (any, error) {
		var handles []string
		return handles[3], nil
	})
	if err == nil {
		t.Fatal("recoverPanic returned nil error; a panic must become a reported failure, not a crash")
	}
	if result != nil {
		t.Errorf("result = %v, want nil", result)
	}
	if !errors.Is(err, errWorkflowPanic) {
		t.Errorf("error does not wrap errWorkflowPanic: %v", err)
	}
	if name := failureErrorName(err); name != "WorkflowPanicked" {
		t.Errorf("failureErrorName = %q, want %q", name, "WorkflowPanicked")
	}
	if !strings.Contains(err.Error(), "vuln-injection") {
		t.Errorf("error does not name the workflow: %v", err)
	}
}

func TestRecoverPanicPassesThroughNormalResults(t *testing.T) {
	result, err := recoverPanic("vuln-injection", func() (any, error) {
		return "ok", nil
	})
	if err != nil {
		t.Fatalf("recoverPanic: %v", err)
	}
	if result != "ok" {
		t.Errorf("result = %v, want %q", result, "ok")
	}

	want := errors.New("workflow failed")
	if _, err := recoverPanic("vuln-injection", func() (any, error) { return nil, want }); !errors.Is(err, want) {
		t.Errorf("error = %v, want %v", err, want)
	}
}

func TestWriteWorkflowResultRecordsTheOutputOrTheFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out", "result.json")

	require.NoError(t, writeWorkflowResult(path, map[string]string{"status": "ok"}, nil))
	require.JSONEq(t, `{"output":{"status":"ok"}}`, readFile(t, path))

	require.NoError(t, writeWorkflowResult(path, nil, errors.New("boom")))
	require.JSONEq(t, `{"error":"WorkflowFailed","cause":"boom"}`, readFile(t, path))
}

func TestALocalRunRecordsItsTraceIDsAndConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runs.jsonl")
	t.Setenv("GRAFTYVUL_RUN_LOG", path)
	t.Setenv("TARGET_REPO", "express-ts-sqlite")
	t.Setenv("CWE", "89")
	t.Setenv("GRAFTYVUL_REVIEWER", "0")
	t.Setenv("WORKFLOW_CONFIG_JSON", `{"injection_agent":{"model":"glm-5.3","thinking":true}}`)
	ctx := testctx.GetTestLogger(t)

	recordLocalRun(ctx, "vuln-injection", "local-20261116")
	recordLocalRun(ctx, "vuln-injection", "local-20261117")

	lines := strings.Split(strings.TrimSpace(readFile(t, path)), "\n")
	require.Len(t, lines, 2)

	var first map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &first))
	require.Equal(t, "vuln-injection", first["stage"])
	require.Equal(t, "local-20261116", first["graftyvul_trace_id"])
	require.Equal(t, "express-ts-sqlite", first["target_repo"])
	require.Equal(t, "89", first["cwe"])
	require.Contains(t, first, "grafana_trace_id")
	require.Equal(t, map[string]any{
		"GRAFTYVUL_SIGNATURE_EXTRACTOR":   true,
		"GRAFTYVUL_INSTRUCTION_GENERATOR": true,
		"GRAFTYVUL_FEATURE_TEST_REVIEWER": true,
		"GRAFTYVUL_REVIEWER":              false,
	}, first["agents_enabled"])

	config, ok := first["workflow_config"].(map[string]any)
	require.True(t, ok, "the record carries the workflow config: %v", first["workflow_config"])
	injection, ok := config["injection_agent"].(map[string]any)
	require.True(t, ok, "the config carries the injection agent: %v", config)
	require.Equal(t, "glm-5.3", injection["model"])
	require.Equal(t, true, injection["thinking"])
}

func TestNoRunLogMeansNoFileIsWritten(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GRAFTYVUL_RUN_LOG", "")

	recordLocalRun(testctx.GetTestLogger(t), "vuln-injection", "local-20261116")

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(body)
}
