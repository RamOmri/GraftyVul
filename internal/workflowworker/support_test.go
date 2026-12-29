package workflowworker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"graftyvul/internal/casemeta"
	injwf "graftyvul/internal/workflows/vulninjection"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/logger"
)

func TestWorkflowConfigRejectsUnknownModelAlias(t *testing.T) {
	tests := []struct {
		name    string
		cfg     workflowConfigJSON
		wantErr string
	}{
		{
			name:    "injection agent alias typo",
			cfg:     workflowConfigJSON{ReviewAgent: agentConfigJSON{Model: "glm-5.3-typo"}},
			wantErr: `review_agent: unknown model "glm-5.3-typo"`,
		},
		{
			name:    "optional instruction agent alias typo",
			cfg:     workflowConfigJSON{InstructionAgent: &agentConfigJSON{Model: "gpt-4"}},
			wantErr: `instruction_agent: unknown model "gpt-4"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.cfg.injection()

			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestWorkflowConfigAcceptsAReviewerOnItsWritersModel(t *testing.T) {
	cfg := workflowConfigJSON{
		InjectionAgent:     agentConfigJSON{Model: "glm-5.3"},
		ExploitWriterAgent: agentConfigJSON{Model: "glm-5.3"},
		ReviewAgent:        agentConfigJSON{Model: "glm-5.3"},
	}

	_, err := cfg.injection()

	require.NoError(t, err)
}

func TestWorkflowConfigCarriesReviewerSettings(t *testing.T) {
	cfg := workflowConfigJSON{
		InjectionAgent:     agentConfigJSON{Model: "glm-5.3"},
		ExploitWriterAgent: agentConfigJSON{Model: "glm-5.3"},
		ReviewAgent:        agentConfigJSON{Model: "glm-5.3-flash", Thinking: true},
	}

	inj, err := cfg.injection()

	require.NoError(t, err)
	require.Equal(t, injwf.AgentConfig{Model: string(core.ModelGLM53Flash), Thinking: true}, inj.Reviewer)
}

func TestInjectionRequestConfig(t *testing.T) {
	t.Run("an unset WORKFLOW_CONFIG_JSON takes the default", func(t *testing.T) {
		t.Setenv("LLM_BACKEND", "")
		t.Setenv("GRAFTYVUL_OPENROUTER_MODELS", "")
		t.Setenv("WORKFLOW_CONFIG_JSON", "")
		t.Setenv("TARGET_REPO", "express-ts-sqlite")
		t.Setenv("CWE", "CWE-89")
		t.Setenv("VULN_PROMPT", "add a sql injection to the orders handler")

		req, err := injectionRequestFromEnv()

		require.NoError(t, err)
		require.NotNil(t, req.Config.InstructionGenerator,
			"a run with no instruction generator plans nothing, so the feature test writer has no instructions")
		glm := string(core.ModelGLM53)
		require.Equal(t, glm, req.Config.InstructionGenerator.Model)
		require.Equal(t, 0.5, *req.Config.InstructionGenerator.Temperature)
		require.Equal(t, glm, req.Config.Injector.Model)
		require.Equal(t, 0.0, *req.Config.Injector.Temperature)
		require.Equal(t, glm, req.Config.ExploitWriter.Model)
		require.Equal(t, 0.0, *req.Config.ExploitWriter.Temperature)
		require.Equal(t, glm, req.Config.Reviewer.Model)
		require.True(t, req.Config.Reviewer.Thinking)
		require.Nil(t, req.Config.Reviewer.Temperature)
		require.NotNil(t, req.Config.FeatureTestWriter)
		require.Equal(t, glm, req.Config.FeatureTestWriter.Model)
		require.NotNil(t, req.Config.FeatureTestReviewer)
		require.Equal(t, glm, req.Config.FeatureTestReviewer.Model)
		require.True(t, req.Config.FeatureTestReviewer.Thinking)
	})

	t.Run("the openrouter backend takes its first model", func(t *testing.T) {
		t.Setenv("LLM_BACKEND", "openrouter")
		t.Setenv("GRAFTYVUL_OPENROUTER_MODELS", "")
		t.Setenv("WORKFLOW_CONFIG_JSON", "")
		t.Setenv("TARGET_REPO", "express-ts-sqlite")
		t.Setenv("CWE", "CWE-89")
		t.Setenv("VULN_PROMPT", "add a sql injection to the orders handler")

		req, err := injectionRequestFromEnv()

		require.NoError(t, err)
		require.Equal(t, "z-ai/glm-5.3", req.Config.Injector.Model)
	})

	t.Run("the signature extractor is on unless the environment switches it off", func(t *testing.T) {
		t.Setenv("TARGET_REPO", "express-ts-sqlite")
		t.Setenv("CWE", "CWE-89")
		t.Setenv("VULN_PROMPT", "add a sql injection to the orders handler")

		for value, skip := range map[string]bool{"": false, "1": false, "true": false, "0": true, "false": true} {
			t.Setenv("GRAFTYVUL_SIGNATURE_EXTRACTOR", value)

			req, err := injectionRequestFromEnv()

			require.NoError(t, err)
			require.Equal(t, skip, req.SkipSignatureExtractor,
				"GRAFTYVUL_SIGNATURE_EXTRACTOR=%q", value)
		}

		t.Setenv("GRAFTYVUL_SIGNATURE_EXTRACTOR", "sometimes")

		_, err := injectionRequestFromEnv()

		require.ErrorContains(t, err, "GRAFTYVUL_SIGNATURE_EXTRACTOR")
	})

	t.Run("a supplied config wins", func(t *testing.T) {
		t.Setenv("WORKFLOW_CONFIG_JSON", `{"injection_agent":{"model":"glm-5.3-flash"}}`)
		t.Setenv("TARGET_REPO", "express-ts-sqlite")
		t.Setenv("CWE", "CWE-89")
		t.Setenv("VULN_PROMPT", "add a sql injection to the orders handler")

		req, err := injectionRequestFromEnv()

		require.NoError(t, err)
		require.Nil(t, req.Config.InstructionGenerator)
		require.Equal(t, string(core.ModelGLM53Flash), req.Config.Injector.Model)
	})

	t.Run("the tenant and the run labels reach the request", func(t *testing.T) {
		t.Setenv("WORKFLOW_CONFIG_JSON", `{"injection_agent":{"model":"glm-5.3"},"labels":{"arm":"default"}}`)
		t.Setenv("TENANT_ID", "GitHub-12345")
		t.Setenv("TARGET_REPO", "express-ts-sqlite")
		t.Setenv("CWE", "CWE-89")
		t.Setenv("VULN_PROMPT", "add a sql injection to the orders handler")

		req, err := injectionRequestFromEnv()

		require.NoError(t, err)
		require.Equal(t, "GitHub-12345", req.TenantID)
		require.Equal(t, map[string]string{"arm": "default"}, req.Labels)
	})
}

func TestInjectionRequestReadsTheCodeContextFile(t *testing.T) {
	dir := t.TempDir()
	codeContext := filepath.Join(dir, "arvo-370597908.json")
	require.NoError(t, os.WriteFile(codeContext, []byte("{\"finding_id\":\"arvo-370597908\"}\n"), 0o644))
	oversized := filepath.Join(dir, "oversized.json")
	require.NoError(t, os.WriteFile(oversized, nil, 0o644))
	require.NoError(t, os.Truncate(oversized, maximumCodeContextBytes+1))
	blank := filepath.Join(dir, "blank.json")
	require.NoError(t, os.WriteFile(blank, []byte(" \n"), 0o644))

	t.Setenv("TARGET_REPO", "huginn")
	t.Setenv("FINDING_ID", "arvo-370597908")
	t.Setenv("DEPLOYMENT_ID", "local")

	tests := []struct {
		name    string
		inline  string
		file    string
		want    string
		wantErr error
	}{
		{name: "reads the file", file: codeContext, want: `{"finding_id":"arvo-370597908"}`},
		{name: "CODE_CONTEXT_JSON wins over the file", inline: `{"finding_id":"inline"}`, file: codeContext, want: `{"finding_id":"inline"}`},
		{name: "a missing file fails", file: filepath.Join(dir, "missing.json"), wantErr: os.ErrNotExist},
		{name: "a file over the limit fails", file: oversized, wantErr: errCodeContextTooLarge},
		{name: "an empty file fails", file: blank, wantErr: errCodeContextEmpty},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("CODE_CONTEXT_JSON", tt.inline)
			t.Setenv("CODE_CONTEXT_FILE", tt.file)

			req, err := injectionRequestFromEnv()

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, string(req.CodeContext))
		})
	}
}

func TestTheCodeContextNamesTheFindingAndTheCWE(t *testing.T) {
	t.Setenv("TARGET_REPO", "express-ts-sqlite")
	t.Setenv("DEPLOYMENT_ID", "local")
	t.Setenv("FINDING_ID", "")
	t.Setenv("VULN_PROMPT", "")
	t.Setenv("CODE_CONTEXT_JSON", `{"finding_id":"cve-2024-53861","cwe":"CWE-697"}`)

	tests := []struct {
		name    string
		cwe     string
		wantCWE string
	}{
		{name: "an unset CWE comes from the code context", cwe: "", wantCWE: "CWE-697"},
		{name: "a set CWE wins", cwe: "CWE-89", wantCWE: "CWE-89"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("CWE", tt.cwe)

			req, err := injectionRequestFromEnv()

			require.NoError(t, err)
			require.Equal(t, "cve-2024-53861", req.FindingID)
			require.Equal(t, tt.wantCWE, req.CWE)
		})
	}
}

func TestInjectionRequestNeedsAFindingOrAPrompt(t *testing.T) {
	t.Setenv("TARGET_REPO", "express-ts-sqlite")
	t.Setenv("FINDING_ID", "")
	t.Setenv("VULN_PROMPT", "")
	t.Setenv("CODE_CONTEXT_JSON", `{"cwe":"CWE-697"}`)

	_, err := injectionRequestFromEnv()

	require.ErrorContains(t, err, "finding_id")
}

type fakeGateFailure struct{}

func (fakeGateFailure) Error() string             { return "graph contradicts its label" }
func (fakeGateFailure) Stage() string             { return "create_pr" }
func (fakeGateFailure) Gate() string              { return "infra_graph_label" }
func (fakeGateFailure) Verdict() casemeta.Verdict { return casemeta.VerdictReject }
func (fakeGateFailure) ErrorName() string         { return "InfraGraphLabelRejected" }

func TestFailureErrorNameSeparatesRejectionsFromFailures(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "unattributed failure", err: errors.New("boom"), want: "WorkflowFailed"},
		{name: "gate rejection", err: fmt.Errorf("refusing the case: %w", fakeGateFailure{}), want: "InfraGraphLabelRejected"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, failureErrorName(tt.err))
		})
	}
}

func spanAttr(span sdktrace.ReadOnlySpan, key string) string {
	for _, attr := range span.Attributes() {
		if string(attr.Key) == key {
			return attr.Value.AsString()
		}
	}
	return ""
}

func TestAnnounceTraceStampsTheRunAndLogsItsTraceIDs(t *testing.T) {
	t.Setenv("TARGET_REPO", "express-ts-sqlite")

	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	var output bytes.Buffer
	ctx, err := logger.Configure(t.Context(), "info", &output)
	require.NoError(t, err)
	ctx, span := provider.Tracer("test").Start(ctx, "graftyvul.vuln-injection")

	announceTrace(ctx, "fw-6f1c2d-1")
	span.End()

	ended := recorder.Ended()
	require.Len(t, ended, 1)
	require.Equal(t, "fw-6f1c2d-1", spanAttr(ended[0], "nul.meta.execution"))
	require.Equal(t, "express-ts-sqlite", spanAttr(ended[0], "nul.meta.target_repo"))

	logged := output.String()
	require.Contains(t, logged, `"graftyvul_trace_id":"fw-6f1c2d-1"`)
	require.Contains(t, logged, `"grafana_trace_id":"`+ended[0].SpanContext().TraceID().String()+`"`)
}

func TestWithSourceTests(t *testing.T) {
	addTest := "package svc\n\nfunc TestAdd(t *testing.T) {\n\trequire.Equal(t, 3, add(1, 2))\n}\n"
	tests := []struct {
		name        string
		codeContext string
		files       map[string]string
		links       map[string]string
		dir         string
		want        string
		wantErr     error
	}{
		{
			name:        "joins the tests to the code context",
			codeContext: `{"summary":"orders lookup","source":"markdown"}`,
			files:       map[string]string{"svc/add_test.go": addTest},
			want:        `{"source":"markdown","summary":"orders lookup","test_suite":[{"file_path":"svc/add_test.go","excerpt":"func TestAdd(t *testing.T) {\nrequire.Equal(t, 3, add(1, 2))"}]}`,
		},
		{
			name:        "replaces an earlier test suite",
			codeContext: `{"summary":"s","test_suite":[{"file_path":"old_test.go","excerpt":"assert old"}]}`,
			files:       map[string]string{"add_test.go": addTest},
			want:        `{"summary":"s","test_suite":[{"file_path":"add_test.go","excerpt":"func TestAdd(t *testing.T) {\nrequire.Equal(t, 3, add(1, 2))"}]}`,
		},
		{
			name:    "needs a code context",
			files:   map[string]string{"add_test.go": addTest},
			wantErr: errSourceTestsContext,
		},
		{
			name:        "treats a null code context as missing",
			codeContext: `null`,
			files:       map[string]string{"add_test.go": addTest},
			wantErr:     errSourceTestsContext,
		},
		{
			name:        "resolves a linked tests directory",
			codeContext: `{"summary":"s"}`,
			files:       map[string]string{"checkout/svc/add_test.go": addTest},
			links:       map[string]string{"tests": "checkout"},
			dir:         "tests",
			want:        `{"summary":"s","test_suite":[{"file_path":"svc/add_test.go","excerpt":"func TestAdd(t *testing.T) {\nrequire.Equal(t, 3, add(1, 2))"}]}`,
		},
		{
			name:        "skips files that are not tests",
			codeContext: `{"summary":"s"}`,
			files: map[string]string{
				".git/hooks/pre-commit.sample": "# this hook should stop the commit\n",
				"README.md":                    "assert the totals before release\n",
				"svc/add_test.go":              addTest,
			},
			want: `{"summary":"s","test_suite":[{"file_path":"svc/add_test.go","excerpt":"func TestAdd(t *testing.T) {\nrequire.Equal(t, 3, add(1, 2))"}]}`,
		},
		{
			name:        "a tests folder name does not make source files tests",
			codeContext: `{"summary":"s"}`,
			files: map[string]string{
				"source-tests/svc/orders.go":   "package svc\n\nfunc split() { strings.Split(a, b) }\n",
				"source-tests/svc/add_test.go": addTest,
			},
			dir:  "source-tests",
			want: `{"summary":"s","test_suite":[{"file_path":"svc/add_test.go","excerpt":"func TestAdd(t *testing.T) {\nrequire.Equal(t, 3, add(1, 2))"}]}`,
		},
		{
			name:        "needs a file named as a test",
			codeContext: `{"summary":"s"}`,
			files:       map[string]string{"svc/orders.go": "package svc\n\nfunc split() { strings.Split(a, b) }\n"},
			wantErr:     errNoSourceTestFiles,
		},
		{
			name:        "does not follow a link to a folder",
			codeContext: `{"summary":"s"}`,
			files:       map[string]string{"checkout/svc/add_test.go": addTest, "tests/README.md": "copied tests\n"},
			links:       map[string]string{"tests/svc": "../checkout/svc"},
			dir:         "tests",
			wantErr:     errNoSourceTestFiles,
		},
		{
			name:        "needs a test with an assertion",
			codeContext: `{"summary":"s"}`,
			files:       map[string]string{"svc/helpers_test.go": "package svc\n"},
			wantErr:     errNoSourceTests,
		},
		{
			name:        "reports a missing directory",
			codeContext: `{"summary":"s"}`,
			dir:         "missing",
			wantErr:     os.ErrNotExist,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for name, body := range tt.files {
				path := filepath.Join(root, filepath.FromSlash(name))
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
				require.NoError(t, os.WriteFile(path, []byte(body), 0o644))
			}
			for name, target := range tt.links {
				require.NoError(t, os.Symlink(target, filepath.Join(root, filepath.FromSlash(name))))
			}

			got, err := withSourceTests(json.RawMessage(tt.codeContext), filepath.Join(root, tt.dir))

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, string(got))
		})
	}
}

func TestTheRunConfigSwitchesAnAgentOffWhereTheEnvironmentCannot(t *testing.T) {
	t.Setenv("TARGET_REPO", "express-ts-sqlite")
	t.Setenv("CWE", "CWE-89")
	t.Setenv("VULN_PROMPT", "add a sql injection to the orders handler")
	t.Setenv("GRAFTYVUL_REVIEWER", "1")
	t.Setenv("GRAFTYVUL_SIGNATURE_EXTRACTOR", "0")

	t.Run("the config decides for the agents it names", func(t *testing.T) {
		t.Setenv("WORKFLOW_CONFIG_JSON", `{"skip_reviewer":true,"skip_feature_test_reviewer":true}`)

		req, err := injectionRequestFromEnv()

		require.NoError(t, err)
		require.True(t, req.SkipReviewer, "the config switched the reviewer off over GRAFTYVUL_REVIEWER=1")
		require.True(t, req.SkipFeatureTestReviewer)
		require.True(t, req.SkipSignatureExtractor, "the environment still decides what the config leaves out")
		require.False(t, req.SkipInstructionGenerator)
	})

	t.Run("a config that names no agent leaves the environment in charge", func(t *testing.T) {
		t.Setenv("WORKFLOW_CONFIG_JSON", `{"results_s3_prefix":"ablations/default"}`)

		req, err := injectionRequestFromEnv()

		require.NoError(t, err)
		require.False(t, req.SkipReviewer)
		require.True(t, req.SkipSignatureExtractor)
	})
}
