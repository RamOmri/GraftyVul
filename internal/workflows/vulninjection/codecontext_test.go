package vulninjection

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	agent "graftyvul/internal/agents/vulninjection"
	"graftyvul/internal/testsuite"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/lib/pointer"
	"graftyvul/pkg/lib/testctx"
)

func numberedLines(from, to int) []string {
	lines := make([]string, 0, to-from+1)
	for n := from; n <= to; n++ {
		lines = append(lines, fmt.Sprintf("line %d", n))
	}
	return lines
}

var largeContextTests = []testsuite.Entry{{FilePath: "test/render_test.go", Excerpt: strings.Repeat("t", 30_000)}}

func largeCodeContext(t *testing.T) (json.RawMessage, string) {
	t.Helper()
	handler := numberedLines(1, 400)
	handler[199] = "line 200 <cited>"
	generated := make([]string, 30)
	for i := range generated {
		generated[i] = strings.Repeat("g", 2_500)
	}

	raw, err := json.Marshal(struct {
		FindingID     string            `json:"finding_id"`
		CWE           string            `json:"cwe"`
		RepoCloneInfo map[string]string `json:"repo_clone_info"`
		Summary       string            `json:"summary"`
		DataFlow      string            `json:"data_flow"`
		CodeBlocks    []contextBlock    `json:"code_blocks"`
		TestSuite     []testsuite.Entry `json:"test_suite"`
	}{
		FindingID:     "finding-1",
		CWE:           "CWE-79",
		RepoCloneInfo: map[string]string{"repository": "owner/repo"},
		Summary:       strings.Repeat("s", 20_000),
		DataFlow:      "Files: src/handler.go\n  handler.go:200  render(query)",
		CodeBlocks: []contextBlock{
			{ID: json.RawMessage(`"lib/util.go#1-300"`), FilePath: "lib/util.go", LineStart: 1, LineEnd: 300, CodeText: strings.Join(numberedLines(1, 300), "\n")},
			{ID: json.RawMessage(`"src/handler.go#1-400"`), FilePath: "src/handler.go", LineStart: 1, LineEnd: 400, CodeText: strings.Join(handler, "\n") + "\n"},
			{FilePath: "gen/generated.go", LineStart: 1, LineEnd: 30, CodeText: strings.Join(generated, "\n")},
			{FilePath: "lib/small.go", LineStart: 1, LineEnd: 3, CodeText: "package lib\n\nfunc small() {}"},
		},
		TestSuite: largeContextTests,
	})
	require.NoError(t, err)

	window := numberedLines(180, 220)
	window[20] = "line 200 <cited>"
	capped := `{"finding_id":"finding-1","cwe":"CWE-79","repo_clone_info":{"repository":"owner/repo"},` +
		`"summary":"` + strings.Repeat("s", 8_000) + `\n... 8000 characters left out ...\n` + strings.Repeat("s", 4_000) + `",` +
		`"data_flow":"Files: src/handler.go\n  handler.go:200  render(query)",` +
		`"code_blocks":[` +
		`{"id":"src/handler.go#1-400","file_path":"src/handler.go","line_start":1,"line_end":400,` +
		`"code_text":"... 179 lines left out ...\n` + strings.Join(window, `\n`) + `\n... 180 lines left out ..."},` +
		`{"id":"lib/util.go#1-300","file_path":"lib/util.go","line_start":1,"line_end":300,` +
		`"code_text":"` + strings.Join(numberedLines(1, 30), `\n`) + `\n... 270 lines left out ..."},` +
		`{"file_path":"lib/small.go","line_start":1,"line_end":3,"code_text":"package lib\n\nfunc small() {}"}]}`
	return raw, capped
}

func TestCappedCodeContext(t *testing.T) {
	large, capped := largeCodeContext(t)
	padding := `,"test_suite":"` + strings.Repeat("t", codeContextLimit) + `"`
	utilBlock := `{"file_path":"lib/util.go","line_start":1,"line_end":1,"code_text":"package lib"}`
	handlerBlock := `{"file_path":"src/handler.go","line_start":1,"line_end":1,"code_text":"package src"}`
	tests := []struct {
		name string
		raw  json.RawMessage
		want string
	}{
		{
			name: "a context within the limit passes through unchanged",
			raw:  json.RawMessage(`{ "summary": "a sql injection in search",  "code_blocks": [] }`),
			want: `{ "summary": "a sql injection in search",  "code_blocks": [] }`,
		},
		{
			name: "a large context keeps the cited code first and skips a block that does not fit",
			raw:  large,
			want: capped,
		},
		{
			name: "a file name at the end of a sentence still puts its block first",
			raw:  json.RawMessage(`{"data_flow":"The query reaches handler.go.","code_blocks":[` + utilBlock + `,` + handlerBlock + `]` + padding + `}`),
			want: `{"data_flow":"The query reaches handler.go.","code_blocks":[` + handlerBlock + `,` + utilBlock + `]}`,
		},
		{
			name: "a block with line_start 0 starts at line 1",
			raw: json.RawMessage(`{"data_flow":"handler.go:25","code_blocks":[{"file_path":"src/handler.go","line_start":0,"line_end":50,` +
				`"code_text":"` + strings.Join(numberedLines(1, 50), `\n`) + `"}]` + padding + `}`),
			want: `{"data_flow":"handler.go:25","code_blocks":[{"file_path":"src/handler.go","line_start":0,"line_end":50,` +
				`"code_text":"... 4 lines left out ...\n` + strings.Join(numberedLines(5, 45), `\n`) + `\n... 5 lines left out ..."}]}`,
		},
		{
			name: "a large context that is not a JSON object is cut to the limit",
			raw:  json.RawMessage(strings.Repeat("x", codeContextLimit+10)),
			want: strings.Repeat("x", codeContextLimit),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, cappedCodeContext(tt.raw))
		})
	}
}

func TestCapTextKeepsWholeCharacters(t *testing.T) {
	tests := []struct {
		name  string
		text  string
		limit int
		want  string
	}{
		{name: "text within the limit", text: "abc", limit: 6, want: "abc"},
		{name: "single byte characters", text: "abcdefghij", limit: 6, want: "abcd\n... 4 characters left out ...\nij"},
		{name: "two byte characters", text: "aéééé", limit: 6, want: "aé\n... 2 characters left out ...\né"},
		{name: "the tail would start inside the last character", text: "abcdeé", limit: 3, want: "ab\n... 4 characters left out ...\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, capText(tt.text, tt.limit))
		})
	}
}

func TestADataFlowCitesAFileByTheEndOfItsPath(t *testing.T) {
	tests := []struct {
		name  string
		cited string
		file  string
		want  bool
	}{
		{name: "the file name", cited: "handler.go", file: "src/handler.go", want: true},
		{name: "the whole path", cited: "src/handler.go", file: "src/handler.go", want: true},
		{name: "a longer path", cited: "app/src/handler.go", file: "src/handler.go", want: true},
		{name: "the same name in another directory", cited: "lib/handler.go", file: "src/handler.go", want: false},
		{name: "the end of the file name", cited: "dler.go", file: "src/handler.go", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, citesFile(tt.cited, tt.file))
		})
	}
}

func TestKeptLinesMarksEachRunOfOmittedLines(t *testing.T) {
	tests := []struct {
		name string
		keep []bool
		want string
	}{
		{name: "one omitted line stays", keep: []bool{true, false, true, true}, want: "a\nb\nc\nd"},
		{name: "two omitted lines become one marker", keep: []bool{true, false, false, true}, want: "a\n... 2 lines left out ...\nd"},
		{name: "omitted lines at both ends", keep: []bool{false, false, true, false, false}, want: "... 2 lines left out ...\nc\n... 2 lines left out ..."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, keptLines([]string{"a", "b", "c", "d", "e"}[:len(tt.keep)], tt.keep))
		})
	}
}

type contextRecordingAgents struct {
	*scriptedAgents
	contexts []string
}

func (c *contextRecordingAgents) InstructionGenerator(ctx context.Context, in agent.InstructionGeneratorInput) (*agent.InstructionGeneratorResult, *core.RunResult, error) {
	c.contexts = append(c.contexts, "instruction generator: "+pointer.Deref(in.CodeContext))
	return c.scriptedAgents.InstructionGenerator(ctx, in)
}

func (c *contextRecordingAgents) Injector(ctx context.Context, req agent.InjectorRequest) (*agent.VulnInjectionResult, *core.RunResult, error) {
	c.contexts = append(c.contexts, "injector: "+req.CodeContext)
	return c.scriptedAgents.Injector(ctx, req)
}

func (c *contextRecordingAgents) Reviewer(ctx context.Context, in agent.ReviewerInput) (*agent.ReviewResult, *core.RunResult, error) {
	c.contexts = append(c.contexts, "reviewer: "+pointer.Deref(in.CodeContext))
	return c.scriptedAgents.Reviewer(ctx, in)
}

func TestThePlannerTheInjectorAndTheReviewerReadTheCappedCodeContext(t *testing.T) {
	raw, capped := largeCodeContext(t)
	agents := &contextRecordingAgents{scriptedAgents: &scriptedAgents{}}
	wf := New(Deps{
		Blobs:      &fakeBlobs{},
		Repos:      &fakeRepos{},
		Topology:   fakeTopology{enabled: true},
		Agents:     agents,
		Signatures: fakeSignatures{},
		RepoBase:   testRepoBase(t),
		Flag:       testFlag,
		TraceID:    "trace123",
	})
	req := baseRequest()
	req.CodeContext = raw

	res, err := wf.Run(testctx.GetTestLogger(t), req)

	require.NoError(t, err)
	require.Equal(t, StatusSuccess, res.Status)
	require.Equal(t, []string{"instruction generator: " + capped, "injector: " + capped, "reviewer: " + capped}, agents.contexts)
	require.Equal(t, largeContextTests, agents.writerSourceTests)
}
