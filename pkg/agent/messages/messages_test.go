package messages

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
	"github.com/stretchr/testify/require"

	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/tools"
)

const messageStart = `{"type":"message_start","message":{"id":"m","type":"message","role":"assistant","model":"wire","content":[],` +
	`"stop_reason":null,"usage":{"input_tokens":10,"output_tokens":1,"cache_read_input_tokens":20,"cache_creation_input_tokens":30}}}`

// messageEnd returns the last events of a message.
func messageEnd(stopReason, usage string) []string {
	return []string{
		fmt.Sprintf(`{"type":"message_delta","delta":{"stop_reason":%q},"usage":%s}`, stopReason, usage),
		`{"type":"message_stop"}`,
	}
}

// block returns the events of one content block.
func block(index int, start string, deltas ...string) []string {
	events := []string{fmt.Sprintf(`{"type":"content_block_start","index":%d,"content_block":%s}`, index, start)}
	for _, delta := range deltas {
		events = append(events, fmt.Sprintf(`{"type":"content_block_delta","index":%d,"delta":%s}`, index, delta))
	}
	return append(events, fmt.Sprintf(`{"type":"content_block_stop","index":%d}`, index))
}

func writeEvents(w http.ResponseWriter, events ...string) {
	w.Header().Set("Content-Type", "text/event-stream")
	for _, event := range events {
		var typed struct{ Type string }
		if err := json.Unmarshal([]byte(event), &typed); err != nil {
			panic(err)
		}
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", typed.Type, event)
	}
}

func writeShortAnswer(w http.ResponseWriter) {
	writeEvents(w, append([]string{messageStart}, messageEnd("end_turn", `{"output_tokens":5}`)...)...)
}

// sentRequest is one request that the test server received.
type sentRequest struct {
	header http.Header
	body   map[string]any
}

func send(t *testing.T, endpoint Endpoint, model core.ModelInfo, request core.Request) sentRequest {
	t.Helper()
	var sent sentRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		sent = sentRequest{header: r.Header}
		_ = json.Unmarshal(raw, &sent.body)
		writeShortAnswer(w)
	}))
	defer server.Close()
	endpoint.BaseURL = server.URL

	_, err := New(endpoint).Complete(t.Context(), model, request)
	require.NoError(t, err)
	return sent
}

func TestRequestHoldsTheConversation(t *testing.T) {
	type searchArgs struct {
		Query string `json:"query" description:"What to look for."`
	}

	sent := send(t, Endpoint{}, core.ModelInfo{WireID: "wire"}, core.Request{
		System: []core.ContentBlock{core.Text{Text: "Be short."}},
		Messages: []core.Message{
			{Role: core.RoleUser, Content: []core.ContentBlock{core.Text{Text: "hello"}}},
			{Role: core.RoleAssistant, Content: []core.ContentBlock{
				core.Thinking{Text: "hm", Signature: "signed"},
				core.RedactedThinking{Data: "hidden"},
				core.ToolUse{ID: "call", Name: "search", Input: json.RawMessage(`{"query":"x"}`)},
			}},
			{Role: core.RoleUser, Content: []core.ContentBlock{
				core.ToolResult{ToolUseID: "call", Content: []core.ContentBlock{core.Text{Text: "nothing"}}, IsError: true},
				core.ToolResult{ToolUseID: "silent", Content: []core.ContentBlock{core.Text{Text: ""}}},
			}},
		},
		Tools:     []core.ToolSpec{tools.SpecFor[searchArgs]("search", "Search the web."), {Name: "stop"}},
		MaxTokens: 100,
	})

	body, err := json.Marshal(sent.body)
	require.NoError(t, err)
	require.JSONEq(t, `{
		"model": "wire",
		"max_tokens": 100,
		"stream": true,
		"cache_control": {"type": "ephemeral"},
		"system": [{"type": "text", "text": "Be short.", "cache_control": {"type": "ephemeral"}}],
		"messages": [
			{"role": "user", "content": [{"type": "text", "text": "hello"}]},
			{"role": "assistant", "content": [
				{"type": "thinking", "thinking": "hm", "signature": "signed"},
				{"type": "redacted_thinking", "data": "hidden"},
				{"type": "tool_use", "id": "call", "name": "search", "input": {"query": "x"}}
			]},
			{"role": "user", "content": [
				{"type": "tool_result", "tool_use_id": "call", "is_error": true, "content": [{"type": "text", "text": "nothing"}]},
				{"type": "tool_result", "tool_use_id": "silent", "is_error": false}
			]}
		],
		"tools": [
			{"name": "search", "description": "Search the web.", "input_schema": {
				"type": "object",
				"properties": {"query": {"type": "string", "description": "What to look for."}},
				"required": ["query"]
			}},
			{"name": "stop", "description": "", "input_schema": {"type": "object", "properties": {}}}
		]
	}`, string(body))
}

func TestRequestForcesAToolOnlyWithoutThinking(t *testing.T) {
	tests := []struct {
		name     string
		thinking core.ThinkingConfig
		want     string
	}{
		{name: "thinking off", want: `{"temperature":0.5,"tool_choice":{"type":"any"}}`},
		{
			name:     "adaptive thinking",
			thinking: core.ThinkingConfig{Mode: core.ThinkingAdaptive, Effort: core.EffortHigh},
			want:     `{"temperature":0.5,"thinking":{"type":"adaptive"},"output_config":{"effort":"high"}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sent := send(t, Endpoint{}, core.ModelInfo{}, core.Request{
				MaxTokens:  10_000,
				Thinking:   tt.thinking,
				ToolChoice: core.ToolChoice{Mode: core.ToolChoiceAny},
				Sampling:   core.Sampling{Temperature: new(0.5)},
			})

			for _, name := range []string{"model", "messages", "max_tokens", "stream", "cache_control"} {
				delete(sent.body, name)
			}
			body, err := json.Marshal(sent.body)
			require.NoError(t, err)
			require.JSONEq(t, tt.want, string(body))
		})
	}
}

func TestRequestCarriesTheCredentialsOfItsEndpoint(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "from the environment")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "from the environment")

	sent := send(t, Endpoint{APIKey: "key"}, core.ModelInfo{}, core.Request{})
	require.Equal(t, "key", sent.header.Get("X-Api-Key"))
	require.Empty(t, sent.header.Get("Authorization"))

	sent = send(t, Endpoint{Token: "token"}, core.ModelInfo{}, core.Request{})
	require.Empty(t, sent.header.Get("X-Api-Key"))
	require.Equal(t, "Bearer token", sent.header.Get("Authorization"))
}

func TestResponse(t *testing.T) {
	events := []string{messageStart}
	events = append(events, block(0, `{"type":"thinking","thinking":"","signature":""}`,
		`{"type":"thinking_delta","thinking":"let me see"}`, `{"type":"signature_delta","signature":"signed"}`)...)
	events = append(events, block(1, `{"type":"redacted_thinking","data":"hidden"}`)...)
	events = append(events, block(2, `{"type":"text","text":""}`, `{"type":"text_delta","text":" \n"}`)...)
	events = append(events, block(3, `{"type":"text","text":""}`, `{"type":"text_delta","text":"I search "}`, `{"type":"text_delta","text":"now."}`)...)
	events = append(events, block(4, `{"type":"tool_use","id":"call","name":"search","input":{}}`,
		`{"type":"input_json_delta","partial_json":"{\"query\":"}`, `{"type":"input_json_delta","partial_json":"\"x\"}"}`)...)
	events = append(events, block(5, `{"type":"tool_use","id":"list","name":"search","input":{}}`,
		`{"type":"input_json_delta","partial_json":"[1]"}`)...)
	events = append(events, messageEnd("tool_use", `{"output_tokens":7,"cost":0.0125,"output_tokens_details":{"thinking_tokens":3}}`)...)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeEvents(w, events...) }))
	defer server.Close()

	response, err := New(Endpoint{BaseURL: server.URL}).Complete(t.Context(), core.ModelInfo{}, core.Request{})

	require.NoError(t, err)
	require.Equal(t, &core.Response{
		Content: []core.ContentBlock{
			core.Thinking{Text: "let me see", Signature: "signed"},
			core.RedactedThinking{Data: "hidden"},
			core.Text{Text: "I search now."},
			core.ToolUse{ID: "call", Name: "search", Input: json.RawMessage(`{"query":"x"}`)},
			core.ToolUse{ID: "list", Name: "search", Input: json.RawMessage(`{"malformed_json":"[1]"}`)},
		},
		StopReason: core.StopToolUse,
		Usage:      core.Usage{InputTokens: 10, OutputTokens: 7, CacheReadTokens: 20, CacheWriteTokens: 30, ThinkingTokens: 3},
		BilledUSD:  new(0.0125),
	}, response)
}

func TestErrorsOfTheEndpoint(t *testing.T) {
	refuse := func(status int, message string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			fmt.Fprintf(w, `{"type":"error","error":{"type":"error","message":%q}}`, message)
		}
	}
	cut := func(w http.ResponseWriter, _ *http.Request) { writeEvents(w, messageStart) }
	failInStream := func(w http.ResponseWriter, _ *http.Request) {
		writeEvents(w, messageStart, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`)
	}
	tests := []struct {
		name         string
		answer       http.HandlerFunc
		want         error
		wantText     string
		wantAttempts int
	}{
		{name: "a wrong key", answer: refuse(http.StatusUnauthorized, "invalid x-api-key"), want: core.ErrProviderAuth, wantText: "invalid x-api-key", wantAttempts: 1},
		{name: "no credit", answer: refuse(http.StatusPaymentRequired, "add credits"), want: core.ErrProviderAuth, wantText: "add credits", wantAttempts: 1},
		{name: "a wrong request", answer: refuse(http.StatusBadRequest, "max_tokens: too large"), want: core.ErrInvalidRequest, wantText: "too large", wantAttempts: 1},
		{name: "an unknown model", answer: refuse(http.StatusNotFound, "no such model"), want: core.ErrInvalidRequest, wantText: "no such model", wantAttempts: 1},
		{name: "a prompt over the context window", answer: refuse(http.StatusBadRequest, "prompt is too long: 300000 tokens"), want: core.ErrContextOverflow, wantText: "300000", wantAttempts: 1},
		{name: "a rate limit", answer: refuse(http.StatusTooManyRequests, "slow down"), wantText: "slow down", wantAttempts: 3},
		{name: "a server error", answer: refuse(http.StatusBadGateway, "upstream"), wantText: "upstream", wantAttempts: 3},
		{name: "an error inside the stream", answer: failInStream, wantText: "Overloaded", wantAttempts: 3},
		{name: "a stream that ends early", answer: cut, want: errStreamCut, wantAttempts: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attempts := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts++
				tt.answer(w, r)
			}))
			defer server.Close()
			client := anthropic.NewClient(option.WithoutEnvironmentDefaults(), option.WithMaxRetries(0), option.WithBaseURL(server.URL))
			provider := &Provider{complete: StreamOp(client).WithRetry(2, time.Millisecond)}

			response, err := provider.Complete(t.Context(), core.ModelInfo{}, core.Request{})

			require.Nil(t, response)
			require.ErrorContains(t, err, tt.wantText)
			if tt.want != nil {
				require.ErrorIs(t, err, tt.want)
			} else {
				for _, known := range []error{core.ErrProviderAuth, core.ErrInvalidRequest, core.ErrContextOverflow} {
					require.NotErrorIs(t, err, known)
				}
			}
			require.Equal(t, tt.wantAttempts, attempts)
		})
	}
}

func TestARetrySucceeds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		attempts := 0
		complete := CompleteFunc(func(context.Context, core.ModelInfo, core.Request) (*core.Response, error) {
			attempts++
			if attempts < 4 {
				return nil, errors.New("connection reset")
			}
			return &core.Response{StopReason: core.StopEndTurn}, nil
		})
		started := time.Now()

		response, err := complete.WithRetry(5, time.Second)(t.Context(), core.ModelInfo{}, core.Request{})

		require.NoError(t, err)
		require.Equal(t, core.StopEndTurn, response.StopReason)
		require.Equal(t, 7*time.Second, time.Since(started))
	})
}

func TestAnAttemptEndsAtItsTimeLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		attempts := 0
		silent := CompleteFunc(func(ctx context.Context, _ core.ModelInfo, _ core.Request) (*core.Response, error) {
			attempts++
			<-ctx.Done()
			return nil, ctx.Err()
		})
		complete := silent.WithTimeout(time.Minute).WithRetry(1, time.Second)

		_, err := complete(t.Context(), core.ModelInfo{}, core.Request{})
		require.ErrorIs(t, err, errAttemptTimeout)
		require.Equal(t, 2, attempts)

		cancelled, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err = complete(cancelled, core.ModelInfo{}, core.Request{})
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, 3, attempts)
	})
}

func TestReplayableKeepsAnObject(t *testing.T) {
	for input, want := range map[string]string{
		`{"a":1}`: `{"a":1}`,
		`{"a":`:   `{"malformed_json":"{\"a\":"}`,
		`null`:    `{"malformed_json":"null"}`,
		``:        `{"malformed_json":""}`,
	} {
		require.Equal(t, want, string(replayable(json.RawMessage(input))), strings.TrimSpace(input))
	}
}
