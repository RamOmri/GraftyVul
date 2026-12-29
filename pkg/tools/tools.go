// Package tools holds the tools that an agent can call.
package tools

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/sashabaranov/go-openai/jsonschema"

	"graftyvul/pkg/agent/core"
)

// DefaultTimeout limits a call of a tool that sets no budget.
const DefaultTimeout = 2 * time.Minute

// Tool is one tool with typed arguments and a typed result.
type Tool[Args, Result any] interface {
	GetDefinition() core.ToolSpec
	Handle(ctx context.Context, args *Args) (Result, error)
}

// ExecutionBudget limits the time of one tool call.
type ExecutionBudget struct {
	Timeout time.Duration

	// MinExecution is the time a call gets when the agent run has less left.
	MinExecution time.Duration
}

// Limit returns the time a call gets when the agent run has remaining left.
func (b ExecutionBudget) Limit(remaining time.Duration) time.Duration {
	return min(b.Timeout, max(remaining, b.MinExecution))
}

// Budgeted is a tool that sets its execution budget.
type Budgeted interface{ GetExecutionBudget() ExecutionBudget }

// PreCallHook runs before a tool call. An error refuses the call, and the model
// reads its text.
type PreCallHook func(ctx context.Context, name string, args any) error

// callFunc runs one call and returns the text that the model reads.
type callFunc func(ctx context.Context, input json.RawMessage, before []PreCallHook) (string, error)

type registeredTool struct {
	spec   core.ToolSpec
	budget *ExecutionBudget
	call   callFunc
}

// Tools is the set of tools of one agent.
type Tools struct {
	registered []registeredTool
	before     []PreCallHook
}

func NewTools() *Tools { return &Tools{} }

// AddTool adds tool to t. It panics when t already holds a tool with that name.
func AddTool[Args, Result any](t *Tools, tool Tool[Args, Result]) {
	spec := tool.GetDefinition()
	if _, ok := t.find(spec.Name); ok {
		panic(fmt.Sprintf("tool %s is already registered", spec.Name))
	}
	entry := registeredTool{spec: spec, call: typedCall(spec, tool.Handle)}
	if budgeted, ok := any(tool).(Budgeted); ok {
		entry.budget = new(budgeted.GetExecutionBudget())
	}
	t.registered = append(t.registered, entry)
}

func typedCall[Args, Result any](spec core.ToolSpec, handle func(context.Context, *Args) (Result, error)) callFunc {
	return func(ctx context.Context, input json.RawMessage, before []PreCallHook) (string, error) {
		checked, err := CheckArguments(spec, input)
		if err != nil {
			return "", err
		}
		args := new(Args)
		if err := json.Unmarshal(checked, args); err != nil {
			return "", fmt.Errorf("the arguments of %s do not match its schema: %w", spec.Name, err)
		}
		for _, hook := range before {
			if err := hook(ctx, spec.Name, args); err != nil {
				return "", err
			}
		}
		result, err := handle(ctx, args)
		if err != nil {
			return "", err
		}
		return EncodeResult(result), nil
	}
}

// Func is a tool made from a function. Its schema comes from the struct tags
// json, description and enum of Args.
type Func[Args, Result any] struct {
	Name        string
	Description string
	Call        func(ctx context.Context, args Args) (Result, error)
}

func (f Func[Args, Result]) GetDefinition() core.ToolSpec {
	return SpecFor[Args](f.Name, f.Description)
}

func (f Func[Args, Result]) Handle(ctx context.Context, args *Args) (Result, error) {
	return f.Call(ctx, *args)
}

// SpecFor describes a tool whose arguments are the fields of Args. It panics
// when a field has no JSON schema, such as a map or a channel.
func SpecFor[Args any](name, description string) core.ToolSpec {
	schema, err := jsonschema.GenerateSchemaForType(*new(Args))
	if err != nil {
		panic(fmt.Sprintf("schema of tool %s: %v", name, err))
	}
	return core.ToolSpec{Name: name, Description: description, Parameters: schema}
}

// Clone returns a copy of t. A tool added to the copy is not added to t.
func (t *Tools) Clone() *Tools {
	return &Tools{registered: slices.Clone(t.registered), before: slices.Clone(t.before)}
}

// AppendPreCallHook adds hook after the present hooks and returns t.
func (t *Tools) AppendPreCallHook(hook PreCallHook) *Tools {
	t.before = append(t.before, hook)
	return t
}

func (t *Tools) GetToolNames() []string {
	names := make([]string, len(t.registered))
	for i, tool := range t.registered {
		names[i] = tool.spec.Name
	}
	return names
}

func (t *Tools) GetDefinition(name string) (core.ToolSpec, error) {
	tool, ok := t.find(name)
	if !ok {
		return core.ToolSpec{}, fmt.Errorf("there is no tool called %q", name)
	}
	return tool.spec, nil
}

// ExecutionBudget returns the budget of the tool called name, and whether the
// tool sets it. Other tools get DefaultTimeout.
func (t *Tools) ExecutionBudget(name string) (ExecutionBudget, bool) {
	tool, _ := t.find(name)
	return *cmp.Or(tool.budget, &ExecutionBudget{Timeout: DefaultTimeout}), tool.budget != nil
}

// Call runs the tool called name and returns the text that the model reads.
func (t *Tools) Call(ctx context.Context, name string, input json.RawMessage) (string, error) {
	tool, ok := t.find(name)
	if !ok {
		return "", fmt.Errorf("there is no tool called %q", name)
	}
	return tool.call(ctx, input, t.before)
}

func (t *Tools) find(name string) (registeredTool, bool) {
	index := slices.IndexFunc(t.registered, func(tool registeredTool) bool { return tool.spec.Name == name })
	if index < 0 {
		return registeredTool{}, false
	}
	return t.registered[index], true
}
