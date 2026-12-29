package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/tools"
)

// ErrMissingTerminalPayload reports a run that ended without a submission.
var ErrMissingTerminalPayload = errors.New("the agent submitted no result")

// Submission describes the tool with which an agent submits a T. The fields of
// T carry the struct tags json, description and enum.
type Submission[T any] struct {
	Name string

	// Validate returns the reason to refuse a result, or "" to accept it.
	Validate func(result T) (reject string)
}

// RunStructured runs an agent that submits its result as a T. The error wraps
// ErrMissingTerminalPayload when the run ends without a submission.
func RunStructured[T any](ctx context.Context, runner *Runner, prompt string, submission Submission[T]) (T, *core.RunResult, error) {
	validate := func(raw json.RawMessage) (reject string) {
		submitted, err := decode[T](raw)
		if err != nil {
			return err.Error()
		}
		if submission.Validate == nil {
			return ""
		}
		return submission.Validate(submitted)
	}
	spec := tools.SpecFor[T](submission.Name, "Submit the result. The task ends when the result is accepted.")
	structured := runner.withTerminal(spec, core.TerminalSpec{ValidateArgs: validate})
	structured.def.SystemPrompt += submitInstruction(submission.Name)

	result, err := structured.Run(ctx, prompt)
	if err != nil {
		return *new(T), result, err
	}
	if len(result.TerminalArgs) == 0 {
		return *new(T), result, missingPayload(result)
	}
	submitted, err := decode[T](result.TerminalArgs)
	if err != nil {
		return *new(T), result, fmt.Errorf("%w: %w", ErrMissingTerminalPayload, err)
	}
	return submitted, result, nil
}

func decode[T any](raw json.RawMessage) (T, error) {
	var submitted T
	if err := json.Unmarshal(raw, &submitted); err != nil {
		return *new(T), fmt.Errorf("the arguments do not match the schema: %w", err)
	}
	return submitted, nil
}

func submitInstruction(name string) string {
	return fmt.Sprintf("\n\nTo finish, call the %s tool with your result in its arguments. Only the arguments of that call are read, "+
		"so do not give the result as text.", name)
}

func missingPayload(result *core.RunResult) error {
	if result.ProviderError != "" {
		return fmt.Errorf("%w (%s): %s", ErrMissingTerminalPayload, result.StopReason, result.ProviderError)
	}
	return fmt.Errorf("%w (%s)", ErrMissingTerminalPayload, result.StopReason)
}
