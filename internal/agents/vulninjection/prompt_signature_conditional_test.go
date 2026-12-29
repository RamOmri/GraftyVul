package vulninjection

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"graftyvul/internal/targetrepos"
)

var signatureVocabulary = []string{
	"signature", "axis", "axes", "intended_input", "rejected_input",
	"success_response", "rejection_response", "authn_required", "preconditions",
}

func assertNoSignatureVocabulary(t *testing.T, name, prompt string) {
	t.Helper()
	lower := strings.ToLower(prompt)
	for _, word := range signatureVocabulary {
		if strings.Contains(lower, word) {
			t.Errorf("%s: a run with no vulnerability signature and no feature signature leaks the term %q", name, word)
		}
	}
}

func unsignedPrompts(t *testing.T) []struct{ name, prompt string } {
	t.Helper()
	cleanPrompt := "Reproduce the vulnerability in a realistic feature."
	instrTask, err := buildInstructionGeneratorTask("/tmp/repo", &targetrepos.RepoConfig{}, nil, nil, "89", &cleanPrompt, nil)
	require.NoError(t, err)
	injTask := buildInjectorTask(InjectorRequest{
		RepoName:    "repo",
		RepoConfig:  targetrepos.RepoConfig{Language: "go"},
		CodeContext: "A handler reads a request value and passes it to a dangerous call.",
	}.taskInput())
	reviewerTask := buildReviewerTask("#!/bin/bash\ncurl http://app/notes\n", "--- a\n+++ b\n",
		nil, []string{"A legitimate request returns a success response over the network."}, false, false)
	cleanTests := FeatureTestWriterInput{
		TargetRepo:       "repo",
		RepoConfig:       targetrepos.RepoConfig{Tests: targetrepos.RepoTests{Directory: "test", FileGlob: "*.test.ts", Command: []string{"jest"}}},
		FeatureBrief:     []string{"Add a route that stores a note and shows it on its page."},
		PlannedTestFiles: []PlannedTestFile{{Path: "test/notes.test.ts", References: []string{"POST /notes"}}},
	}
	ftrTask := buildFeatureTestReviewerTask(FeatureTestReviewerInput{
		FeatureBrief:     cleanTests.FeatureBrief,
		PlannedTestFiles: cleanTests.PlannedTestFiles,
		RepoConfig:       cleanTests.RepoConfig,
		WrittenTests:     []WrittenTestFile{{Path: "test/notes.test.ts", Content: "it('stores and shows a note', () => {})"}},
	})
	return []struct{ name, prompt string }{
		{"instruction_generator_system", mustRender("instruction_generator_system.md", runSignatures{})},
		{"instruction_generator_task", instrTask},
		{"injector_system", injectorSystemPromptFor(false)},
		{"injector_task", injTask},
		{"exploit_writer_system", exploitWriterSystemPromptFor(false)},
		{"reviewer_task", reviewerTask},
		{"feature_test_writer_task", buildFeatureTestWriterTask(cleanTests)},
		{"feature_test_reviewer_task", ftrTask},
	}
}

func TestUnsignedPromptsDropSignatureVocabulary(t *testing.T) {
	for _, tt := range unsignedPrompts(t) {
		t.Run(tt.name, func(t *testing.T) {
			assertNoSignatureVocabulary(t, tt.name, tt.prompt)
		})
	}
}

func TestUnsignedInstructionGeneratorToolsDropSignatureVocabulary(t *testing.T) {
	provider, _ := runInstructionGenWithFake(t, InstructionGeneratorInput{RepoPath: t.TempDir(), CWE: "89"})
	for _, tool := range lastRequest(t, provider).Tools {
		schema, err := json.Marshal(tool.Parameters)
		require.NoError(t, err)
		assertNoSignatureVocabulary(t, tool.Name+" name", tool.Name)
		assertNoSignatureVocabulary(t, tool.Name+" description", tool.Description)
		assertNoSignatureVocabulary(t, tool.Name+" schema", string(schema))
	}
}
