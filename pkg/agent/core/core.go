// Package core holds the types that agents, model providers and tools share.
package core

import (
	"context"
	"encoding/json"
	"time"

	"github.com/sashabaranov/go-openai/jsonschema"
)

// Role names the author of a message.
type Role string

const (
	RoleSystem    Role = "system"
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
)

// ContentBlock is one part of a message: Text, Thinking, RedactedThinking,
// ToolUse or ToolResult.
type ContentBlock interface{ isContentBlock() }

type Text struct{ Text string }

// Thinking is the model's reasoning. A provider needs it back unchanged, with
// its signature, on the next request.
type Thinking struct {
	Text      string
	Signature string
}

type RedactedThinking struct{ Data string }

type ToolUse struct {
	ID    string
	Name  string
	Input json.RawMessage
}

type ToolResult struct {
	ToolUseID string
	Name      string
	Content   []ContentBlock
	IsError   bool
}

func (Text) isContentBlock()             {}
func (Thinking) isContentBlock()         {}
func (RedactedThinking) isContentBlock() {}
func (ToolUse) isContentBlock()          {}
func (ToolResult) isContentBlock()       {}

type Message struct {
	Role    Role
	Content []ContentBlock
}

// ToolSpec describes a tool to the model.
type ToolSpec struct {
	Name        string
	Description string
	Parameters  *jsonschema.Definition
}

type ToolChoiceMode string

const (
	ToolChoiceAuto ToolChoiceMode = ""
	ToolChoiceAny  ToolChoiceMode = "any"
)

type ToolChoice struct{ Mode ToolChoiceMode }

type ThinkingMode string

const (
	ThinkingOff      ThinkingMode = "off"
	ThinkingAdaptive ThinkingMode = "adaptive"
)

type Effort string

const EffortHigh Effort = "high"

type ThinkingConfig struct {
	Mode   ThinkingMode
	Effort Effort
}

type Sampling struct{ Temperature *float64 }

// Request is one call to a model.
type Request struct {
	Model      ModelID
	System     []ContentBlock
	Messages   []Message
	Tools      []ToolSpec
	ToolChoice ToolChoice
	MaxTokens  int
	Thinking   ThinkingConfig
	Sampling   Sampling
}

// StopReason tells why a response or a run ended.
type StopReason string

const (
	StopEndTurn   StopReason = "end_turn"
	StopToolUse   StopReason = "tool_use"
	StopMaxTokens StopReason = "max_tokens"
	StopRefusal   StopReason = "refusal"

	StopReasonTerminalTool     StopReason = "terminal_tool"
	StopReasonBudgetExhausted  StopReason = "budget_exhausted"
	StopReasonProviderRejected StopReason = "provider_rejected"
)

// Usage counts tokens. InputTokens leaves out the cached tokens, and
// OutputTokens includes ThinkingTokens.
type Usage struct {
	InputTokens      int64
	OutputTokens     int64
	CacheReadTokens  int64
	CacheWriteTokens int64
	ThinkingTokens   int64
}

// Prompt returns the tokens of the whole prompt, cached or not.
func (u Usage) Prompt() int64 { return u.InputTokens + u.CacheReadTokens + u.CacheWriteTokens }

func (u Usage) Add(other Usage) Usage {
	return Usage{
		InputTokens:      u.InputTokens + other.InputTokens,
		OutputTokens:     u.OutputTokens + other.OutputTokens,
		CacheReadTokens:  u.CacheReadTokens + other.CacheReadTokens,
		CacheWriteTokens: u.CacheWriteTokens + other.CacheWriteTokens,
		ThinkingTokens:   u.ThinkingTokens + other.ThinkingTokens,
	}
}

type Response struct {
	Content    []ContentBlock
	StopReason StopReason
	Usage      Usage

	// BilledUSD is the cost that the provider reports. It is nil when the
	// provider reports none.
	BilledUSD *float64
}

type ProviderID string

const (
	ProviderOpenRouter ProviderID = "openrouter"
	ProviderFireworks  ProviderID = "fireworks"

	// ProviderCompat is any other endpoint with the Anthropic Messages API.
	ProviderCompat ProviderID = "compat"
)

// Provider sends requests to the models of one endpoint.
type Provider interface {
	Name() ProviderID
	Complete(ctx context.Context, model ModelInfo, request Request) (*Response, error)
}

// Budget limits one agent run. A zero field sets no limit.
type Budget struct {
	MaxCostUSD  float64
	Timeout     time.Duration
	MaxLLMTurns int

	// GraceTurns is the number of turns the model gets to submit after a limit
	// is reached. Zero means one turn.
	GraceTurns int

	// MaxTerminalRejects is the number of refused submissions after which the
	// next refusal ends the run. Zero means four.
	MaxTerminalRejects int

	// SuppressStatusNote leaves out the note on the spent budget that follows
	// each round of tool results.
	SuppressStatusNote bool
}

// TerminalSpec makes a tool the end of a run.
type TerminalSpec struct {
	// ValidateArgs returns the reason to refuse the submission, or "" to accept
	// it. The model reads the reason and the run goes on.
	ValidateArgs func(raw json.RawMessage) (reject string)
}

// AgentDef defines one agent.
type AgentDef struct {
	AgentName    string
	Model        ModelID
	SystemPrompt string
	ToolNames    []string
	MaxTokens    int
	Thinking     ThinkingConfig
	Sampling     Sampling
	Budget       Budget

	// Terminals holds the tools that end the run, by name.
	Terminals map[string]TerminalSpec

	// OptionalSubmit lets the model answer without a terminal tool after a
	// limit is reached. By default the grace turns force a terminal tool.
	OptionalSubmit bool

	// NoToolCallReply answers a turn that calls no tool while a terminal tool
	// is still due.
	NoToolCallReply string

	// ToolCallLimits caps the calls of a tool in one run, by name.
	ToolCallLimits map[string]int

	// StopAfterTools ends the run after a round of tool calls when it returns
	// true.
	StopAfterTools func() bool
}

// RunResult is the outcome of an agent run.
type RunResult struct {
	StopReason StopReason
	Messages   []Message
	Turns      int
	Usage      Usage
	CostUSD    float64

	// TerminalArgs holds the arguments of the submission that ended the run.
	TerminalArgs json.RawMessage

	// LastTerminalReject is the reason of the last refused submission.
	LastTerminalReject string

	// ValidationBypassed reports that the run ended on a refused submission,
	// because the limit of refusals was reached.
	ValidationBypassed bool

	// ProviderError is the error text of a request that the provider rejected.
	ProviderError string
}
