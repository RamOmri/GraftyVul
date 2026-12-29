package messages

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/sashabaranov/go-openai/jsonschema"

	"graftyvul/pkg/agent/core"
)

// newParams returns request in the types of the SDK. A model that thinks
// accepts no forced tool call, so such a request leaves the choice of the tool
// open.
func newParams(model core.ModelInfo, request core.Request) anthropic.MessageNewParams {
	params := anthropic.MessageNewParams{
		Model:        anthropic.Model(model.WireID),
		MaxTokens:    int64(request.MaxTokens),
		CacheControl: anthropic.NewCacheControlEphemeralParam(),
	}
	for _, block := range request.System {
		if text, ok := block.(core.Text); ok {
			params.System = append(params.System, anthropic.TextBlockParam{Text: text.Text})
		}
	}
	if last := len(params.System) - 1; last >= 0 {
		params.System[last].CacheControl = anthropic.NewCacheControlEphemeralParam()
	}
	for _, message := range request.Messages {
		params.Messages = append(params.Messages, newMessage(message))
	}
	for _, tool := range request.Tools {
		params.Tools = append(params.Tools, newTool(tool))
	}
	if request.Sampling.Temperature != nil {
		params.Temperature = anthropic.Float(*request.Sampling.Temperature)
	}

	if request.Thinking.Mode != core.ThinkingAdaptive {
		if request.ToolChoice.Mode == core.ToolChoiceAny {
			params.ToolChoice = anthropic.ToolChoiceUnionParam{OfAny: &anthropic.ToolChoiceAnyParam{}}
		}
		return params
	}
	params.Thinking = anthropic.ThinkingConfigParamUnion{OfAdaptive: &anthropic.ThinkingConfigAdaptiveParam{}}
	params.OutputConfig = anthropic.OutputConfigParam{Effort: anthropic.OutputConfigEffort(request.Thinking.Effort)}
	return params
}

func newMessage(message core.Message) anthropic.MessageParam {
	blocks := make([]anthropic.ContentBlockParamUnion, 0, len(message.Content))
	for _, block := range message.Content {
		switch block := block.(type) {
		case core.Text:
			blocks = append(blocks, anthropic.NewTextBlock(block.Text))
		case core.Thinking:
			blocks = append(blocks, anthropic.NewThinkingBlock(block.Signature, block.Text))
		case core.RedactedThinking:
			blocks = append(blocks, anthropic.NewRedactedThinkingBlock(block.Data))
		case core.ToolUse:
			blocks = append(blocks, anthropic.NewToolUseBlock(block.ID, block.Input, block.Name))
		case core.ToolResult:
			blocks = append(blocks, newToolResult(block))
		}
	}
	if message.Role == core.RoleAssistant {
		return anthropic.NewAssistantMessage(blocks...)
	}
	return anthropic.NewUserMessage(blocks...)
}

func newToolResult(result core.ToolResult) anthropic.ContentBlockParamUnion {
	block := anthropic.ToolResultBlockParam{ToolUseID: result.ToolUseID, IsError: anthropic.Bool(result.IsError)}
	for _, part := range result.Content {
		if text, ok := part.(core.Text); ok && text.Text != "" {
			block.Content = append(block.Content, anthropic.ToolResultBlockParamContentUnion{
				OfText: &anthropic.TextBlockParam{Text: text.Text},
			})
		}
	}
	return anthropic.ContentBlockParamUnion{OfToolResult: &block}
}

func newTool(tool core.ToolSpec) anthropic.ToolUnionParam {
	schema := anthropic.ToolInputSchemaParam{Properties: map[string]jsonschema.Definition{}}
	if tool.Parameters != nil {
		if tool.Parameters.Properties != nil {
			schema.Properties = tool.Parameters.Properties
		}
		schema.Required = tool.Parameters.Required
	}
	return anthropic.ToolUnionParam{OfTool: &anthropic.ToolParam{
		Name:        tool.Name,
		Description: anthropic.String(tool.Description),
		InputSchema: schema,
	}}
}

// billedUsage holds the usage fields that the SDK has no type for. OpenRouter
// reports the cost of each request in US dollars.
type billedUsage struct {
	Cost                *float64 `json:"cost"`
	OutputTokensDetails struct {
		ThinkingTokens int64 `json:"thinking_tokens"`
	} `json:"output_tokens_details"`
}

func newResponse(message anthropic.Message, billed billedUsage) (*core.Response, error) {
	response := &core.Response{
		StopReason: core.StopReason(message.StopReason),
		BilledUSD:  billed.Cost,
		Usage: core.Usage{
			InputTokens:      message.Usage.InputTokens,
			OutputTokens:     message.Usage.OutputTokens,
			CacheReadTokens:  message.Usage.CacheReadInputTokens,
			CacheWriteTokens: message.Usage.CacheCreationInputTokens,
			ThinkingTokens:   billed.OutputTokensDetails.ThinkingTokens,
		},
	}
	for _, block := range message.Content {
		switch block.Type {
		case "text":
			if strings.TrimSpace(block.Text) != "" {
				response.Content = append(response.Content, core.Text{Text: block.Text})
			}
		case "thinking":
			response.Content = append(response.Content, core.Thinking{Text: block.Thinking, Signature: block.Signature})
		case "redacted_thinking":
			response.Content = append(response.Content, core.RedactedThinking{Data: block.Data})
		case "tool_use":
			response.Content = append(response.Content, core.ToolUse{ID: block.ID, Name: block.Name, Input: replayable(block.Input)})
		default:
			return nil, fmt.Errorf("the response holds a block of the unknown type %q", block.Type)
		}
	}
	return response, nil
}

// replayable returns input when it is a JSON object. Otherwise it returns an
// object that holds the text, because an endpoint refuses a history with
// malformed tool input.
func replayable(input json.RawMessage) json.RawMessage {
	var object map[string]json.RawMessage
	if json.Unmarshal(input, &object) == nil && object != nil {
		return input
	}
	wrapped, err := json.Marshal(map[string]string{"malformed_json": string(input)})
	if err != nil {
		return json.RawMessage("{}")
	}
	return wrapped
}
