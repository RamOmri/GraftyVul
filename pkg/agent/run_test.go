package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"graftyvul/pkg/agent/agenttest"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/agent/registry"
	"graftyvul/pkg/tools"
)

type noteArgs struct {
	Text string `json:"text"`
}

// testAgent has the tool "note", which returns its text, and the tool "submit",
// which refuses the text "bad".
func testAgent() (core.AgentDef, *tools.Tools) {
	registered := tools.NewTools()
	tools.AddTool(registered, tools.Func[noteArgs, string]{
		Name: "note",
		Call: func(_ context.Context, args noteArgs) (string, error) {
			if args.Text == "fail" {
				return "", errors.New("the note failed")
			}
			return "noted " + args.Text, nil
		},
	})
	tools.AddTool(registered, tools.Func[noteArgs, string]{
		Name: "submit",
		Call: func(context.Context, noteArgs) (string, error) { return "", nil },
	})
	return core.AgentDef{
		AgentName:    "tester",
		Model:        "model",
		SystemPrompt: "system",
		ToolNames:    []string{"note", "submit"},
		Terminals: map[string]core.TerminalSpec{"submit": {ValidateArgs: func(raw json.RawMessage) string {
			if strings.Contains(string(raw), "bad") {
				return "the result is bad"
			}
			return ""
		}}},
	}, registered
}

func testModels(t *testing.T, provider *agenttest.FakeProvider) *registry.Registry {
	t.Helper()
	models := registry.New()
	require.NoError(t, models.Register(provider))
	require.NoError(t, models.RegisterModel(core.ModelInfo{
		Neutral: "model", WireID: "wire", Provider: provider.Name(),
		ContextWindow: 1000, MaxOutput: 100, DefaultMaxTokens: 50,
		Pricing: core.Pricing{Output: 1e6},
	}))
	return models
}

func runAgent(t *testing.T, def core.AgentDef, registered *tools.Tools, turns ...agenttest.FakeTurn) (*core.RunResult, *agenttest.FakeProvider, error) {
	t.Helper()
	provider := &agenttest.FakeProvider{Turns: turns}
	runner, err := NewRunner(def, testModels(t, provider), registered)
	require.NoError(t, err)
	result, err := runner.Run(t.Context(), "task")
	return result, provider, err
}

func note(text string) agenttest.FakeTurn {
	return agenttest.TurnToolUse("note-"+text, "note", noteArgs{Text: text})
}

func submit(text string) agenttest.FakeTurn {
	return agenttest.TurnToolUse("submit-"+text, "submit", noteArgs{Text: text})
}

// costing returns turn with a response of n output tokens, which cost n US
// dollars at the rate of testModels.
func costing(turn agenttest.FakeTurn, n int64) agenttest.FakeTurn {
	response := *turn.Response
	response.Usage.OutputTokens = n
	return agenttest.FakeTurn{Response: &response}
}

// lastTexts returns the texts of the last message in request.
func lastTexts(request core.Request) []string {
	var texts []string
	for _, block := range request.Messages[len(request.Messages)-1].Content {
		switch block := block.(type) {
		case core.Text:
			texts = append(texts, block.Text)
		case core.ToolResult:
			texts = append(texts, block.Content[0].(core.Text).Text)
		}
	}
	return texts
}

func TestRunEndsWithAReason(t *testing.T) {
	refusal := agenttest.FakeTurn{Response: &core.Response{StopReason: core.StopRefusal}}
	cut := agenttest.FakeTurn{Response: &core.Response{Content: []core.ContentBlock{core.Text{Text: "long"}}, StopReason: core.StopMaxTokens}}
	text := agenttest.TurnText("an answer")
	broken := errors.New("connection reset")
	tests := []struct {
		name         string
		change       func(*core.AgentDef)
		turns        []agenttest.FakeTurn
		want         core.StopReason
		wantTurns    int
		wantArgs     string
		wantBypassed bool
		wantProvider string
		wantErr      error
	}{
		{name: "an accepted submission", turns: []agenttest.FakeTurn{note("a"), submit("good")}, want: core.StopReasonTerminalTool, wantTurns: 2, wantArgs: `{"text":"good"}`},
		{name: "a submission after a refused one", turns: []agenttest.FakeTurn{submit("bad"), submit("good")}, want: core.StopReasonTerminalTool, wantTurns: 2, wantArgs: `{"text":"good"}`},
		{
			name:      "one refusal over the limit",
			change:    func(def *core.AgentDef) { def.Budget.MaxTerminalRejects = 1 },
			turns:     []agenttest.FakeTurn{submit("bad"), submit("bad")},
			want:      core.StopReasonTerminalTool,
			wantTurns: 2, wantArgs: `{"text":"bad"}`, wantBypassed: true,
		},
		{name: "five answers without a tool", turns: []agenttest.FakeTurn{text, text, text, text, text}, want: core.StopEndTurn, wantTurns: 5},
		{name: "five answers over the output limit", turns: []agenttest.FakeTurn{cut, cut, cut, cut, cut}, want: core.StopMaxTokens, wantTurns: 5},
		{
			name:   "an answer of an agent that submits nothing",
			change: func(def *core.AgentDef) { def.Terminals = nil },
			turns:  []agenttest.FakeTurn{text}, want: core.StopEndTurn, wantTurns: 1,
		},
		{
			name:   "the turn limit",
			change: func(def *core.AgentDef) { def.Budget.MaxLLMTurns = 2 },
			turns:  []agenttest.FakeTurn{note("a"), note("b"), note("c")}, want: core.StopReasonBudgetExhausted, wantTurns: 3,
		},
		{
			name:   "the cost limit",
			change: func(def *core.AgentDef) { def.Budget.MaxCostUSD = 5 },
			turns:  []agenttest.FakeTurn{costing(note("a"), 5), note("b")}, want: core.StopReasonBudgetExhausted, wantTurns: 2,
		},
		{
			name:   "two grace turns",
			change: func(def *core.AgentDef) { def.Budget.MaxLLMTurns, def.Budget.GraceTurns = 1, 2 },
			turns:  []agenttest.FakeTurn{note("a"), submit("bad"), submit("good")}, want: core.StopReasonTerminalTool, wantTurns: 3, wantArgs: `{"text":"good"}`,
		},
		{
			name:   "a round of tools that ends the run",
			change: func(def *core.AgentDef) { def.StopAfterTools = func() bool { return true } },
			turns:  []agenttest.FakeTurn{note("a")}, want: core.StopReasonTerminalTool, wantTurns: 1,
		},
		{name: "a refusal of the model", turns: []agenttest.FakeTurn{refusal}, want: core.StopRefusal, wantTurns: 1, wantErr: core.ErrProviderRefusal},
		{
			name:  "refused credentials",
			turns: []agenttest.FakeTurn{agenttest.TurnError(fmt.Errorf("%w: 401", core.ErrProviderAuth))},
			want:  core.StopReasonProviderRejected, wantProvider: "the provider refused the credentials: 401",
		},
		{name: "a broken connection", turns: []agenttest.FakeTurn{agenttest.TurnError(broken)}, wantErr: broken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			def, registered := testAgent()
			if tt.change != nil {
				tt.change(&def)
			}

			result, _, err := runAgent(t, def, registered, tt.turns...)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, result.StopReason)
			require.Equal(t, tt.wantTurns, result.Turns)
			require.Equal(t, tt.wantArgs, string(result.TerminalArgs))
			require.Equal(t, tt.wantBypassed, result.ValidationBypassed)
			require.Equal(t, tt.wantProvider, result.ProviderError)
		})
	}
}

func TestToolResultsReachTheModel(t *testing.T) {
	def, registered := testAgent()
	def.ToolCallLimits = map[string]int{"note": 2}
	def.Budget.SuppressStatusNote = true

	_, provider, err := runAgent(t, def, registered,
		note("a"), note("fail"), note("c"),
		agenttest.TurnToolUse("unknown", "delete", noteArgs{}),
		agenttest.TurnToolUse("empty", "submit", struct{}{}),
		submit("bad"), submit("good"))

	require.NoError(t, err)
	var got []string
	for _, request := range provider.Captured {
		got = append(got, lastTexts(request)...)
	}
	require.Equal(t, []string{
		"task",
		"noted a",
		"the note failed",
		"note can run 2 times in this task, and all of them are used. Go on with the results you have.",
		`this agent has no tool called "delete"`,
		"submit needs these arguments, which the call leaves out: text",
		"the result is bad",
	}, got)
}

func TestTheLastAllowedToolCallSaysSo(t *testing.T) {
	def, registered := testAgent()
	def.ToolCallLimits = map[string]int{"note": 1}
	def.Budget.SuppressStatusNote = true

	_, provider, err := runAgent(t, def, registered, note("a"), submit("good"))

	require.NoError(t, err)
	require.Equal(t, []string{"noted a\n\nThis was the last call of note in this task."}, lastTexts(provider.Captured[1]))
}

func TestSubmissionsRunAfterTheOtherToolsOfTheirTurn(t *testing.T) {
	def, registered := testAgent()
	both := submit("good")
	both.Response.Content = append(both.Response.Content, note("a").Response.Content...)

	result, provider, err := runAgent(t, def, registered, both)

	require.NoError(t, err)
	require.Len(t, provider.Captured, 1)
	require.Equal(t, core.StopReasonTerminalTool, result.StopReason)
	require.Equal(t, []core.ContentBlock{
		core.ToolResult{ToolUseID: "submit-good", Name: "submit", Content: []core.ContentBlock{core.Text{Text: ""}}},
		core.ToolResult{ToolUseID: "note-a", Name: "note", Content: []core.ContentBlock{core.Text{Text: "noted a"}}},
	}, result.Messages[len(result.Messages)-1].Content)
}

func TestTheGraceTurnOffersOnlyTheSubmission(t *testing.T) {
	tests := []struct {
		name       string
		optional   bool
		wantTools  int
		wantChoice core.ToolChoiceMode
	}{
		{name: "a required submission", wantTools: 1, wantChoice: core.ToolChoiceAny},
		{name: "an optional submission", optional: true, wantTools: 2, wantChoice: core.ToolChoiceAuto},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			def, registered := testAgent()
			def.Budget.MaxLLMTurns = 1
			def.OptionalSubmit = tt.optional

			_, provider, err := runAgent(t, def, registered, note("a"), submit("good"))

			require.NoError(t, err)
			grace := provider.Captured[1]
			require.Len(t, grace.Tools, tt.wantTools)
			require.Equal(t, tt.wantChoice, grace.ToolChoice.Mode)
			require.Equal(t, []string{wrapUpMessage}, lastTexts(grace))
		})
	}
}

func TestTheStatusNoteNamesWhatIsSpent(t *testing.T) {
	def, registered := testAgent()
	def.Budget = core.Budget{MaxLLMTurns: 4, MaxCostUSD: 10}

	_, provider, err := runAgent(t, def, registered, costing(note("a"), 5), submit("good"))

	require.NoError(t, err)
	require.Equal(t, []string{
		"noted a",
		"Spent so far: turn 1 of 4, 50% of the cost limit. Submit your result before a limit is reached.",
	}, lastTexts(provider.Captured[1]))
}

func TestTheReportedCostWinsOverTheRates(t *testing.T) {
	def, registered := testAgent()
	first := costing(note("a"), 5)
	first.Response.BilledUSD = new(0.25)

	result, _, err := runAgent(t, def, registered, first, costing(submit("good"), 2))

	require.NoError(t, err)
	require.Equal(t, 2.25, result.CostUSD)
	require.Equal(t, int64(7), result.Usage.OutputTokens)
}

func TestTheTimeLimitKeepsTimeToSubmit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		def, registered := testAgent()
		def.Budget.Timeout = 10 * time.Minute
		slow := note("a")
		slow.OnRequest = func(core.Request) { time.Sleep(9 * time.Minute) }

		result, provider, err := runAgent(t, def, registered, slow, submit("good"))

		require.NoError(t, err)
		require.Equal(t, core.StopReasonTerminalTool, result.StopReason)
		require.Equal(t, []string{wrapUpMessage}, lastTexts(provider.Captured[1]))
	})
}

func TestARequestOverTheTimeLimitEndsTheRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		def, registered := testAgent()
		def.Budget.Timeout = 10 * time.Minute
		slow := note("a")
		slow.OnRequest = func(core.Request) { time.Sleep(11 * time.Minute) }

		result, _, err := runAgent(t, def, registered, slow)

		require.NoError(t, err)
		require.Equal(t, core.StopReasonBudgetExhausted, result.StopReason)
	})
}

func TestAToolCallEndsAtItsTimeLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		def, registered := testAgent()
		def.Budget.SuppressStatusNote = true
		tools.AddTool(registered, tools.Func[noteArgs, string]{
			Name: "wait",
			Call: func(ctx context.Context, _ noteArgs) (string, error) {
				<-ctx.Done()
				return "", ctx.Err()
			},
		})
		def.ToolNames = append(def.ToolNames, "wait")

		_, provider, err := runAgent(t, def, registered, agenttest.TurnToolUse("wait", "wait", noteArgs{}), submit("good"))

		require.NoError(t, err)
		require.Equal(t, []string{"wait did not finish within 2m0s: context deadline exceeded"}, lastTexts(provider.Captured[1]))
	})
}

func TestACancelledRunReturnsTheCause(t *testing.T) {
	def, registered := testAgent()
	ctx, cancel := context.WithCancel(t.Context())
	stopped := note("a")
	stopped.OnRequest = func(core.Request) { cancel() }
	runner, err := NewRunner(def, testModels(t, &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{stopped}}), registered)
	require.NoError(t, err)

	result, err := runner.Run(ctx, "task")

	require.ErrorIs(t, err, context.Canceled)
	require.NotNil(t, result)
}

func TestOldToolResultsLeaveAFullContext(t *testing.T) {
	def, registered := testAgent()
	turns := make([]agenttest.FakeTurn, 0, keptToolResults+3)
	for i := range keptToolResults + 2 {
		turn := note(fmt.Sprint(i))
		turn.Response.Content = append([]core.ContentBlock{core.Thinking{Text: "hm", Signature: "s"}}, turn.Response.Content...)
		if i == keptToolResults+1 {
			turn.Response.Usage.InputTokens = 900
		}
		turns = append(turns, turn)
	}
	turns = append(turns, submit("good"))

	_, provider, err := runAgent(t, def, registered, turns...)

	require.NoError(t, err)
	var results []string
	thoughts := 0
	for _, message := range provider.Captured[len(provider.Captured)-1].Messages {
		for _, block := range message.Content {
			switch block := block.(type) {
			case core.ToolResult:
				results = append(results, block.Content[0].(core.Text).Text)
			case core.Thinking:
				thoughts++
			}
		}
	}
	require.Len(t, results, keptToolResults+2)
	require.Equal(t, []string{droppedResult, droppedResult, "noted 2"}, results[:3])
	require.Zero(t, thoughts)
}

func TestNewRunnerNamesWhatIsMissing(t *testing.T) {
	models := testModels(t, &agenttest.FakeProvider{})

	def, registered := testAgent()
	def.ToolNames = append(def.ToolNames, "delete")
	_, err := NewRunner(def, models, registered)
	require.ErrorContains(t, err, `agent tester: there is no tool called "delete"`)

	def, registered = testAgent()
	def.Model = "other"
	_, err = NewRunner(def, models, registered)
	require.ErrorIs(t, err, core.ErrUnknownModel)
}

func TestNewRunnerKeepsTheOutputWithinTheModel(t *testing.T) {
	for asked, want := range map[int]int{0: 50, 80: 80, 4000: 100} {
		def, registered := testAgent()
		def.MaxTokens = asked

		_, provider, err := runAgent(t, def, registered, submit("good"))

		require.NoError(t, err)
		require.Equal(t, want, provider.Captured[0].MaxTokens)
	}
}
