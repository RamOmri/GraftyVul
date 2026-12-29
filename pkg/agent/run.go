package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/tools"
)

const (
	// maxWrapUpTime is the longest part of the time limit that is kept for the
	// grace turns.
	maxWrapUpTime = 2 * time.Minute

	// contextShare is the part of the context window that a prompt may fill
	// before old tool results are dropped.
	contextShare = 0.8

	// keptToolResults is the number of newest messages with tool results that
	// stay whole when old ones are dropped.
	keptToolResults = 10

	droppedResult = "[This result was dropped to save space. Call the tool again if you need it.]"
)

// run is the state of one Runner.Run call.
type run struct {
	*Runner
	result       *core.RunResult
	deadline     time.Time
	graceTurns   int
	rejects      int
	withoutTools int
	toolCalls    map[string]int
}

func newRun(r *Runner, prompt string) *run {
	state := &run{
		Runner:    r,
		toolCalls: map[string]int{},
		result: &core.RunResult{Messages: []core.Message{
			textMessage(core.RoleSystem, r.def.SystemPrompt),
			textMessage(core.RoleUser, prompt),
		}},
	}
	if r.def.Budget.Timeout > 0 {
		state.deadline = time.Now().Add(r.def.Budget.Timeout)
	}
	return state
}

func textMessage(role core.Role, text string) core.Message {
	return core.Message{Role: role, Content: []core.ContentBlock{core.Text{Text: text}}}
}

func (s *run) loop(ctx context.Context) (*core.RunResult, error) {
	for {
		if s.graceTurns == s.def.Budget.GraceTurns {
			return s.stop(core.StopReasonBudgetExhausted), nil
		}
		if s.limitReached() {
			if s.graceTurns == 0 {
				s.say(core.RoleUser, core.Text{Text: wrapUpMessage})
			}
			s.graceTurns++
		}

		response, err := s.complete(ctx)
		if err != nil {
			return s.failed(ctx, err)
		}
		s.account(response)
		if response.StopReason == core.StopRefusal {
			return s.stop(core.StopRefusal), core.ErrProviderRefusal
		}
		if ended := s.answer(ctx, response); ended {
			return s.result, ctx.Err()
		}
		if err := ctx.Err(); err != nil {
			return s.result, err
		}
		if float64(response.Usage.Prompt()) > contextShare*float64(s.model.ContextWindow) {
			s.result.Messages = dropOldResults(s.result.Messages)
		}
	}
}

func (s *run) stop(reason core.StopReason) *core.RunResult {
	s.result.StopReason = reason
	return s.result
}

func (s *run) say(role core.Role, blocks ...core.ContentBlock) {
	s.result.Messages = append(s.result.Messages, core.Message{Role: role, Content: blocks})
}

// limitReached reports whether the cost, the turns or the time of the run are
// spent, apart from the time kept for the grace turns.
func (s *run) limitReached() bool {
	budget := s.def.Budget
	return budget.MaxCostUSD > 0 && s.result.CostUSD >= budget.MaxCostUSD ||
		budget.MaxLLMTurns > 0 && s.result.Turns >= budget.MaxLLMTurns ||
		budget.Timeout > 0 && time.Until(s.deadline) <= s.wrapUpTime()
}

func (s *run) wrapUpTime() time.Duration { return min(s.def.Budget.Timeout/5, maxWrapUpTime) }

// complete sends the conversation to the model within the time that is left.
func (s *run) complete(ctx context.Context) (*core.Response, error) {
	if s.def.Budget.Timeout > 0 {
		deadline := s.deadline
		if soonest := time.Now().Add(s.wrapUpTime()); s.graceTurns > 0 && deadline.Before(soonest) {
			deadline = soonest
		}
		limited, cancel := context.WithDeadlineCause(ctx, deadline, errRunTimeout)
		defer cancel()
		ctx = limited
	}

	request := core.Request{
		Model:     s.def.Model,
		System:    s.result.Messages[0].Content,
		Messages:  s.result.Messages[1:],
		Tools:     s.offered,
		MaxTokens: s.def.MaxTokens,
		Thinking:  s.def.Thinking,
		Sampling:  s.def.Sampling,
	}
	if submit := s.submitTools(); s.graceTurns > 0 && !s.def.OptionalSubmit && len(submit) > 0 {
		request.Tools = submit
		request.ToolChoice = core.ToolChoice{Mode: core.ToolChoiceAny}
	}
	response, err := s.provider.Complete(ctx, s.model, request)
	if err != nil && errors.Is(context.Cause(ctx), errRunTimeout) {
		return nil, errRunTimeout
	}
	return response, err
}

var errRunTimeout = errors.New("the time limit of the run is reached")

// failed turns an error of the provider into the end of the run.
func (s *run) failed(ctx context.Context, err error) (*core.RunResult, error) {
	switch {
	case ctx.Err() != nil:
		return s.result, ctx.Err()
	case errors.Is(err, errRunTimeout):
		return s.stop(core.StopReasonBudgetExhausted), nil
	case errors.Is(err, core.ErrProviderAuth), errors.Is(err, core.ErrInvalidRequest):
		s.result.ProviderError = err.Error()
		return s.stop(core.StopReasonProviderRejected), nil
	case errors.Is(err, core.ErrProviderRefusal):
		return s.stop(core.StopRefusal), err
	}
	return s.result, err
}

func (s *run) account(response *core.Response) {
	s.result.Turns++
	s.result.Usage = s.result.Usage.Add(response.Usage)
	if response.BilledUSD != nil {
		s.result.CostUSD += *response.BilledUSD
		return
	}
	s.result.CostUSD += s.model.Pricing.Cost(response.Usage)
}

// answer adds response to the conversation, runs its tool calls, and reports
// whether the run is over.
func (s *run) answer(ctx context.Context, response *core.Response) bool {
	if response.StopReason == core.StopMaxTokens {
		return s.replyWithoutTools(core.StopMaxTokens, outputLimitReply)
	}
	var uses []core.ToolUse
	answered := false
	for _, block := range response.Content {
		switch block := block.(type) {
		case core.Text:
			answered = true
		case core.ToolUse:
			uses = append(uses, block)
		}
	}
	if answered || len(uses) > 0 {
		s.say(core.RoleAssistant, response.Content...)
	}
	if len(uses) == 0 {
		return s.replyWithoutTools(core.StopEndTurn, s.def.NoToolCallReply)
	}
	s.withoutTools = 0
	return s.useTools(ctx, uses)
}

// replyWithoutTools answers a turn that called no tool. It ends the run with
// reason when the answer is the result, or when replies do not help.
func (s *run) replyWithoutTools(reason core.StopReason, reply string) bool {
	final := reason == core.StopEndTurn && len(s.def.Terminals) == 0
	if final || s.graceTurns == s.def.Budget.GraceTurns || s.withoutTools == maxAnswersWithoutTools {
		s.stop(reason)
		return true
	}
	s.withoutTools++
	s.say(core.RoleUser, core.Text{Text: reply})
	return false
}

// useTools runs the calls of one turn in their order, with the submissions
// last, and adds the results to the conversation.
func (s *run) useTools(ctx context.Context, uses []core.ToolUse) bool {
	results := make([]core.ContentBlock, len(uses), len(uses)+1)
	for i, use := range uses {
		if _, terminal := s.def.Terminals[use.Name]; !terminal {
			results[i] = s.callTool(ctx, use)
		}
	}
	ended := s.def.StopAfterTools != nil && s.def.StopAfterTools()
	for i, use := range uses {
		terminal, ok := s.def.Terminals[use.Name]
		if !ok {
			continue
		}
		if ended {
			results[i] = toolResult(use, "The run is over, so this submission was not read.", false)
			continue
		}
		reject := s.submit(use, terminal)
		results[i] = toolResult(use, reject, reject != "")
		ended = reject == "" || s.result.ValidationBypassed
	}
	if ended {
		s.stop(core.StopReasonTerminalTool)
	} else if !s.def.Budget.SuppressStatusNote {
		results = append(results, core.Text{Text: s.statusNote()})
	}
	s.say(core.RoleUser, results...)
	return ended
}

func toolResult(use core.ToolUse, text string, failed bool) core.ToolResult {
	return core.ToolResult{
		ToolUseID: use.ID,
		Name:      use.Name,
		Content:   []core.ContentBlock{core.Text{Text: text}},
		IsError:   failed,
	}
}

// submit returns the reason to refuse the submission use, or "" when it ends
// the run.
func (s *run) submit(use core.ToolUse, terminal core.TerminalSpec) string {
	arguments, reject := s.checkSubmission(use, terminal)
	if reject != "" {
		s.rejects++
		s.result.LastTerminalReject = reject
		if s.rejects <= s.def.Budget.MaxTerminalRejects {
			return reject
		}
		s.result.ValidationBypassed = true
	}
	s.result.TerminalArgs = arguments
	return reject
}

func (s *run) checkSubmission(use core.ToolUse, terminal core.TerminalSpec) (arguments json.RawMessage, reject string) {
	spec := s.offeredTool(use.Name)
	if spec == nil {
		return use.Input, noSuchTool(use.Name)
	}
	arguments, err := tools.CheckArguments(*spec, use.Input)
	if err != nil {
		return use.Input, err.Error()
	}
	return arguments, terminal.ValidateArgs(arguments)
}

func noSuchTool(name string) string { return fmt.Sprintf("this agent has no tool called %q", name) }

func (s *run) offeredTool(name string) *core.ToolSpec {
	for i := range s.offered {
		if s.offered[i].Name == name {
			return &s.offered[i]
		}
	}
	return nil
}

// callTool runs one call. The call keeps the time that its tool needs, even
// when the run has less left.
func (s *run) callTool(ctx context.Context, use core.ToolUse) core.ToolResult {
	if s.offeredTool(use.Name) == nil {
		return toolResult(use, noSuchTool(use.Name), true)
	}
	limit, limited := s.def.ToolCallLimits[use.Name]
	if limited && s.toolCalls[use.Name] >= limit {
		return toolResult(use, fmt.Sprintf("%s can run %d times in this task, and all of them are used. Go on with the results you have.",
			use.Name, limit), true)
	}
	s.toolCalls[use.Name]++

	budget, _ := s.tools.ExecutionBudget(use.Name)
	timeout := budget.Timeout
	if s.def.Budget.Timeout > 0 {
		timeout = budget.Limit(time.Until(s.deadline))
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	text, err := s.tools.Call(callCtx, use.Name, use.Input)
	if err != nil {
		if ctx.Err() == nil && callCtx.Err() != nil {
			err = fmt.Errorf("%s did not finish within %s: %w", use.Name, timeout.Round(time.Second), err)
		}
		return toolResult(use, err.Error(), true)
	}
	if limited && s.toolCalls[use.Name] == limit {
		text = strings.TrimRight(text, "\n") + fmt.Sprintf("\n\nThis was the last call of %s in this task.", use.Name)
	}
	return toolResult(use, text, false)
}

// statusNote tells the model how much of each limit is spent.
func (s *run) statusNote() string {
	budget := s.def.Budget
	var spent []string
	if budget.MaxLLMTurns > 0 {
		spent = append(spent, fmt.Sprintf("turn %d of %d", s.result.Turns, budget.MaxLLMTurns))
	}
	if budget.MaxCostUSD > 0 {
		spent = append(spent, fmt.Sprintf("%.0f%% of the cost limit", 100*s.result.CostUSD/budget.MaxCostUSD))
	}
	if budget.Timeout > 0 {
		used := budget.Timeout - time.Until(s.deadline)
		spent = append(spent, fmt.Sprintf("%.0f%% of the time limit", 100*used.Seconds()/budget.Timeout.Seconds()))
	}
	if len(spent) == 0 {
		return "Submit your result when it is ready."
	}
	return "Spent so far: " + strings.Join(spent, ", ") + ". Submit your result before a limit is reached."
}

// dropOldResults returns messages without the text of the older tool results.
// It also leaves out the model's thinking, because a provider can refuse
// thinking whose earlier conversation changed.
func dropOldResults(messages []core.Message) []core.Message {
	kept := make([]core.Message, 0, len(messages))
	withResults := 0
	for _, message := range slices.Backward(messages) {
		holdsResult := false
		content := make([]core.ContentBlock, 0, len(message.Content))
		for _, block := range message.Content {
			switch typed := block.(type) {
			case core.Thinking, core.RedactedThinking:
				continue
			case core.ToolResult:
				holdsResult = true
				if withResults >= keptToolResults {
					typed.Content = []core.ContentBlock{core.Text{Text: droppedResult}}
				}
				block = typed
			}
			content = append(content, block)
		}
		if holdsResult {
			withResults++
		}
		kept = append(kept, core.Message{Role: message.Role, Content: content})
	}
	slices.Reverse(kept)
	return kept
}
