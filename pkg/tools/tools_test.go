package tools

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"graftyvul/pkg/agent/core"
)

type addArgs struct {
	Left  int `json:"left" description:"The first number."`
	Right int `json:"right,omitempty"`
}

func addTool(name string) Func[addArgs, int] {
	return Func[addArgs, int]{
		Name:        name,
		Description: "Add two numbers.",
		Call: func(_ context.Context, args addArgs) (int, error) {
			if args.Left < 0 {
				return 0, errors.New("left is below zero")
			}
			return args.Left + args.Right, nil
		},
	}
}

// slowTool is a tool with its own time limit.
type slowTool struct{ Func[addArgs, int] }

func (slowTool) GetExecutionBudget() ExecutionBudget {
	return ExecutionBudget{Timeout: time.Hour, MinExecution: time.Minute}
}

func TestSpecForReadsTheStructTags(t *testing.T) {
	spec := addTool("add").GetDefinition()

	schema, err := json.Marshal(spec.Parameters)
	require.NoError(t, err)
	require.Equal(t, "add", spec.Name)
	require.Equal(t, "Add two numbers.", spec.Description)
	require.JSONEq(t, `{
		"type": "object",
		"properties": {"left": {"type": "integer", "description": "The first number."}, "right": {"type": "integer"}},
		"required": ["left"],
		"additionalProperties": false
	}`, string(schema))
	require.Panics(t, func() { SpecFor[map[string]int]("wrong", "") })
}

func TestCall(t *testing.T) {
	registered := NewTools()
	AddTool(registered, addTool("add"))
	tests := []struct {
		name, tool, input string
		want              string
		wantErr           string
	}{
		{name: "a result", tool: "add", input: `{"left":1,"right":2}`, want: "3"},
		{name: "a number in a string", tool: "add", input: `{"left":"1"}`, want: "1"},
		{name: "an error of the tool", tool: "add", input: `{"left":-1}`, wantErr: "left is below zero"},
		{name: "a missing argument", tool: "add", input: `{}`, wantErr: "add needs these arguments, which the call leaves out: left"},
		{name: "a wrong type", tool: "add", input: `{"left":"one"}`, wantErr: "the arguments of add do not match its schema"},
		{name: "an unknown tool", tool: "subtract", input: `{}`, wantErr: `there is no tool called "subtract"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := registered.Call(t.Context(), tt.tool, json.RawMessage(tt.input))

			require.Equal(t, tt.want, got)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestPreCallHooksCanRefuseACall(t *testing.T) {
	registered := NewTools()
	AddTool(registered, addTool("add"))
	var seen []any
	registered.AppendPreCallHook(func(_ context.Context, name string, args any) error {
		seen = append(seen, name, args)
		if args.(*addArgs).Left == 7 {
			return errors.New("seven is refused")
		}
		return nil
	})

	sum, err := registered.Call(t.Context(), "add", json.RawMessage(`{"left":1}`))
	require.NoError(t, err)
	require.Equal(t, "1", sum)
	_, err = registered.Call(t.Context(), "add", json.RawMessage(`{"left":7}`))
	require.EqualError(t, err, "seven is refused")
	require.Equal(t, []any{"add", &addArgs{Left: 1}, "add", &addArgs{Left: 7}}, seen)
}

func TestCloneKeepsTheOriginal(t *testing.T) {
	registered := NewTools()
	AddTool(registered, addTool("add"))
	clone := registered.Clone()
	AddTool(clone, addTool("sum"))
	clone.AppendPreCallHook(func(context.Context, string, any) error { return errors.New("refused") })

	require.Equal(t, []string{"add"}, registered.GetToolNames())
	require.Equal(t, []string{"add", "sum"}, clone.GetToolNames())
	_, err := registered.Call(t.Context(), "add", json.RawMessage(`{"left":1}`))
	require.NoError(t, err)
	require.PanicsWithValue(t, "tool sum is already registered", func() { AddTool(clone, addTool("sum")) })
}

func TestExecutionBudget(t *testing.T) {
	registered := NewTools()
	AddTool(registered, addTool("add"))
	AddTool(registered, slowTool{addTool("slow")})

	budget, set := registered.ExecutionBudget("add")
	require.False(t, set)
	require.Equal(t, DefaultTimeout, budget.Limit(time.Hour))
	require.Equal(t, time.Second, budget.Limit(time.Second))

	budget, set = registered.ExecutionBudget("slow")
	require.True(t, set)
	require.Equal(t, time.Hour, budget.Limit(2*time.Hour))
	require.Equal(t, time.Minute, budget.Limit(-time.Second))
}

func TestGetDefinitionNamesAnUnknownTool(t *testing.T) {
	registered := NewTools()
	AddTool(registered, addTool("add"))

	spec, err := registered.GetDefinition("add")
	require.NoError(t, err)
	require.Equal(t, "add", spec.Name)

	spec, err = registered.GetDefinition("subtract")
	require.EqualError(t, err, `there is no tool called "subtract"`)
	require.Equal(t, core.ToolSpec{}, spec)
}
