// Package agenttest runs agents in tests against a scripted model.
package agenttest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"graftyvul/pkg/agent/core"
)

// FakeTurn is one scripted answer. OnRequest sees the request first.
type FakeTurn struct {
	Response  *core.Response
	Err       error
	OnRequest func(core.Request)
}

// FakeProvider plays its turns in order and records every request. After the
// last turn it answers with an empty message.
type FakeProvider struct {
	Turns    []FakeTurn
	Captured []core.Request
}

func (p *FakeProvider) Name() core.ProviderID { return "fake" }

func (p *FakeProvider) Complete(ctx context.Context, _ core.ModelInfo, request core.Request) (*core.Response, error) {
	request.Messages = slices.Clone(request.Messages)
	p.Captured = append(p.Captured, request)
	if len(p.Captured) > len(p.Turns) {
		return &core.Response{StopReason: core.StopEndTurn}, ctx.Err()
	}
	turn := p.Turns[len(p.Captured)-1]
	if turn.OnRequest != nil {
		turn.OnRequest(request)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return turn.Response, turn.Err
}

func TurnText(text string) FakeTurn {
	return FakeTurn{Response: &core.Response{
		Content:    []core.ContentBlock{core.Text{Text: text}},
		StopReason: core.StopEndTurn,
	}}
}

func TurnError(err error) FakeTurn { return FakeTurn{Err: err} }

// TurnToolUse calls the tool called name. It panics when input has no JSON form.
func TurnToolUse(id, name string, input any) FakeTurn {
	raw, err := json.Marshal(input)
	if err != nil {
		panic(err)
	}
	return FakeTurn{Response: &core.Response{
		Content:    []core.ContentBlock{core.ToolUse{ID: id, Name: name, Input: raw}},
		StopReason: core.StopToolUse,
	}}
}

// AssertPromptGolden compares got with testdata/golden/<name>. With update it
// writes the file instead.
func AssertPromptGolden(t *testing.T, update bool, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if update {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(got), 0o644))
		return
	}
	want, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, string(want), got)
}
