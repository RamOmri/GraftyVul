// Package agent runs a model in a loop with tools until it submits a result.
package agent

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"

	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/agent/registry"
	"graftyvul/pkg/logger"
	"graftyvul/pkg/tools"
)

const (
	defaultGraceTurns         = 1
	defaultMaxTerminalRejects = 4

	// maxAnswersWithoutTools is the number of replies in a row that call no
	// tool, or that hit the output limit, before the run ends.
	maxAnswersWithoutTools = 4

	defaultNoToolCallReply = "This turn called no tool. Call one of your tools to go on, or submit your result."
	outputLimitReply       = "Your last answer was longer than the output limit, so it was dropped. The task and the results above " +
		"are unchanged. Go on with the task and give a shorter answer."
	wrapUpMessage = "A limit of this run is reached. Submit your best result now with the tool for it. Start no new work."
)

// Runner runs one agent.
type Runner struct {
	def      core.AgentDef
	provider core.Provider
	model    core.ModelInfo
	tools    *tools.Tools
	offered  []core.ToolSpec
}

// NewRunner returns a runner for def with a model of models and the tools of
// registered.
func NewRunner(def core.AgentDef, models *registry.Registry, registered *tools.Tools) (*Runner, error) {
	provider, model, err := cmp.Or(models, registry.Default).Resolve(def.Model)
	if err != nil {
		return nil, fmt.Errorf("agent %s: %w", def.AgentName, err)
	}
	offered := make([]core.ToolSpec, 0, len(def.ToolNames))
	for _, name := range def.ToolNames {
		spec, err := registered.GetDefinition(name)
		if err != nil {
			return nil, fmt.Errorf("agent %s: %w", def.AgentName, err)
		}
		offered = append(offered, spec)
	}
	def.Budget.GraceTurns = cmp.Or(def.Budget.GraceTurns, defaultGraceTurns)
	def.Budget.MaxTerminalRejects = cmp.Or(def.Budget.MaxTerminalRejects, defaultMaxTerminalRejects)
	def.NoToolCallReply = cmp.Or(def.NoToolCallReply, defaultNoToolCallReply)
	def.MaxTokens = min(cmp.Or(def.MaxTokens, model.DefaultMaxTokens), model.MaxOutput)
	return &Runner{def: def, provider: provider, model: model, tools: registered, offered: offered}, nil
}

// Run gives prompt to the agent and returns when the agent submits, stops or
// reaches a limit. The result is never nil. An error means that the provider
// failed or that ctx ended.
func (r *Runner) Run(ctx context.Context, prompt string) (*core.RunResult, error) {
	ctx, span := otel.Tracer("graftyvul/agent").Start(ctx, "agent "+r.def.AgentName)
	defer span.End()

	started := time.Now()
	result, err := newRun(r, prompt).loop(ctx)

	span.SetAttributes(
		attribute.String("gen_ai.request.model", r.model.WireID),
		attribute.String("graftyvul.stop_reason", string(result.StopReason)),
		attribute.Int("graftyvul.turns", result.Turns),
		attribute.Float64("graftyvul.cost_usd", result.CostUSD),
		attribute.Int64("gen_ai.usage.input_tokens", result.Usage.Prompt()),
		attribute.Int64("gen_ai.usage.output_tokens", result.Usage.OutputTokens),
	)
	if err != nil {
		span.RecordError(err)
	}
	logger.L(ctx).Info("agent finished",
		logger.String("agent", r.def.AgentName),
		logger.String("model", r.model.WireID),
		logger.String("stop_reason", string(result.StopReason)),
		logger.Int("turns", result.Turns),
		logger.Any("cost_usd", result.CostUSD),
		logger.String("duration", time.Since(started).Round(time.Second).String()))
	return result, err
}

// withTerminal returns a copy of r that also offers spec and ends when
// validate accepts a call of it.
func (r *Runner) withTerminal(spec core.ToolSpec, terminal core.TerminalSpec) *Runner {
	extended := *r
	extended.offered = append(slices.Clone(r.offered), spec)
	extended.def.Terminals = map[string]core.TerminalSpec{spec.Name: terminal}
	for name, present := range r.def.Terminals {
		extended.def.Terminals[name] = present
	}
	return &extended
}

// submitTools returns the offered tools that end the run.
func (r *Runner) submitTools() []core.ToolSpec {
	return slices.DeleteFunc(slices.Clone(r.offered), func(spec core.ToolSpec) bool {
		_, terminal := r.def.Terminals[spec.Name]
		return !terminal
	})
}
