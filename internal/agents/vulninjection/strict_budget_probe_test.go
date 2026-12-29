package vulninjection

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"graftyvul/internal/repotools"
	"graftyvul/pkg/agent/agenttest"
	"graftyvul/pkg/agent/registry"
)

// A model host that compiles tool schemas into a grammar limits the size of all
// schemas of a request together.
const (
	maximumSchemaBytes      = 30_000
	maximumSchemaProperties = 80
)

func TestToolSchemasOfEachAgentFitTheBudget(t *testing.T) {
	tests := []struct {
		name string
		turn agenttest.FakeTurn
		run  func(ctx context.Context, t *testing.T, models *registry.Registry) error
	}{
		{
			name: "signature extractor",
			turn: agenttest.TurnToolUse("sig", signatureExtractorSubmitTool, map[string]any{
				"vuln_signature": []map[string]string{{"axis": "trust_boundary", "value": "network"}},
			}),
			run: func(ctx context.Context, _ *testing.T, models *registry.Registry) error {
				_, _, err := RunSignatureExtractor(ctx, PlanningDeps{Registry: models}, SignatureExtractorInput{
					CodeContext: CodeContext{
						Summary:    "path traversal in export",
						DataFlow:   "dir -> open",
						CodeBlocks: []CodeBlock{{FilePath: "app.py", LineStart: 1, LineEnd: 2, CodeText: "open(path)"}},
					},
					Model: DefaultModel,
				})
				return err
			},
		},
		{
			name: "test picker",
			turn: pickTurn(testPickerCandidates()[0]),
			run: func(ctx context.Context, _ *testing.T, models *registry.Registry) error {
				_, _, err := RunTestPicker(ctx, PlanningDeps{Registry: models}, testPickerInput())
				return err
			},
		},
		{
			name: "instruction generator",
			turn: setInstructionsTurn(),
			run: func(ctx context.Context, t *testing.T, models *registry.Registry) error {
				in := baseInstructionGenInput(t)
				tools, err := repotools.NewRegistry(ctx, repotools.RepoOptions{RepoPath: in.RepoPath, ReadOnly: true, WithCodeIntel: true})
				require.NoError(t, err)
				_, _, err = RunInstructionGenerator(ctx, PlanningDeps{Registry: models}, tools, in)
				return err
			},
		},
		{
			name: "exploit writer",
			turn: submitExploitTurn(),
			run: func(ctx context.Context, t *testing.T, models *registry.Registry) error {
				_, _, err := RunExploitWriter(ctx, ExploitWriterDeps{
					ModelRegistry: models,
					Bridge:        stubExploitBridge{},
					Repos:         causalRepos{},
					Validator:     func(context.Context, string, string) (bool, string) { return true, "" },
				}, baseExploitWriterRequest(t))
				return err
			},
		},
		{
			name: "injector",
			turn: submitInjectionTurn(),
			run: func(ctx context.Context, t *testing.T, models *registry.Registry) error {
				_, _, err := RunInjector(ctx, InjectorDeps{
					ModelRegistry: models,
					Git:           stubGit{diff: "+ added a render endpoint"},
					Bridge:        stubBridge{},
				}, baseInjectorRequest(t))
				return err
			},
		},
		{
			name: "reviewer",
			turn: submitReviewTurn(),
			run: func(ctx context.Context, _ *testing.T, models *registry.Registry) error {
				_, _, err := RunReviewer(ctx, PlanningDeps{Registry: models}, sampleInput())
				return err
			},
		},
		{
			name: "feature test writer",
			turn: agenttest.TurnToolUse("write", featureTestWriteTool, map[string]any{
				"path":    "tests/test_lookup.py",
				"content": pytestFile,
			}),
			run: func(ctx context.Context, t *testing.T, models *registry.Registry) error {
				_, _, err := RunFeatureTestWriter(ctx, PlanningDeps{Registry: models}, baseFeatureTestWriterInput(t))
				return err
			},
		},
		{
			name: "feature test reviewer",
			turn: agenttest.TurnToolUse("review", featureTestReviewerSubmitTool, map[string]any{
				"passed":    true,
				"rationale": "the tests drive the planned endpoint and fail on the missing route",
			}),
			run: func(ctx context.Context, t *testing.T, models *registry.Registry) error {
				_, _, err := RunFeatureTestReviewer(ctx, PlanningDeps{Registry: models}, baseFeatureTestReviewerInput(t))
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{tt.turn}}

			err := tt.run(testContext(t), t, newFakeRegistry(t, provider))

			require.NotEmpty(t, provider.Captured, "the agent sent no request: %v", err)
			require.NotEmpty(t, provider.Captured[0].Tools)
			var bytes, properties int
			for _, tool := range provider.Captured[0].Tools {
				body, err := json.Marshal(tool.Parameters)
				require.NoError(t, err)
				var schema any
				require.NoError(t, json.Unmarshal(body, &schema))
				bytes += len(body)
				properties += countSchemaProperties(schema)
			}
			require.LessOrEqual(t, bytes, maximumSchemaBytes)
			require.LessOrEqual(t, properties, maximumSchemaProperties)
		})
	}
}

func countSchemaProperties(schema any) int {
	count := 0
	switch schema := schema.(type) {
	case []any:
		for _, item := range schema {
			count += countSchemaProperties(item)
		}
	case map[string]any:
		if properties, ok := schema["properties"].(map[string]any); ok {
			count += len(properties)
		}
		for _, value := range schema {
			count += countSchemaProperties(value)
		}
	}
	return count
}
