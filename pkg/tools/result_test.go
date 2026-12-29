package tools

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEncodeResult(t *testing.T) {
	type run struct {
		Passed bool     `json:"passed"`
		Output string   `json:"output"`
		Files  []string `json:"files,omitempty"`
	}
	tests := []struct {
		name   string
		result any
		want   string
	}{
		{name: "text", result: "a\nb", want: "a\nb"},
		{name: "long text", result: strings.Repeat("a", 9000), want: strings.Repeat("a", 9000)},
		{name: "fields in the order of their keys", result: run{Passed: true, Output: "ok", Files: []string{"a.go", "b.go"}}, want: "files[2]: a.go,b.go\noutput: ok\npassed: true"},
		{name: "a value without JSON", result: func() {}, want: "the result has no text form: json: unsupported type: func()"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, EncodeResult(tt.result))
		})
	}
}

func TestEncodeResultCutsTheMiddleOfLongText(t *testing.T) {
	output := "START" + strings.Repeat("é", 5000) + "END"

	encoded := EncodeResult(map[string]any{
		"output": output,
		"rows":   []any{map[string]any{"log": output}},
		"status": "failed",
	})

	require.LessOrEqual(t, len(encoded), maxResultBytes)
	require.Equal(t, 2, strings.Count(encoded, "[cut]"))
	require.Equal(t, 2, strings.Count(encoded, "START"))
	require.Equal(t, 2, strings.Count(encoded, "END"))
	require.Contains(t, encoded, "status: failed")
	require.NotContains(t, encoded, "\uFFFD")
}
