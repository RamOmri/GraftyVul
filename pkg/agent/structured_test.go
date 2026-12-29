package agent

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"graftyvul/pkg/agent/agenttest"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/tools"
)

type verdict struct {
	Passed bool   `json:"passed"`
	Reason string `json:"reason"`
}

func TestRunStructured(t *testing.T) {
	give := func(input any) agenttest.FakeTurn { return agenttest.TurnToolUse("give", "give_verdict", input) }
	accepted := give(verdict{Passed: true, Reason: "it works"})
	empty := give(verdict{Passed: true})
	tests := []struct {
		name    string
		turns   []agenttest.FakeTurn
		want    verdict
		wantErr string
	}{
		{name: "an accepted result", turns: []agenttest.FakeTurn{accepted}, want: verdict{Passed: true, Reason: "it works"}},
		{name: "values in the wrong type", turns: []agenttest.FakeTurn{give(map[string]any{"passed": "true", "reason": 7})}, want: verdict{Passed: true, Reason: "7"}},
		{name: "a result after a refused one", turns: []agenttest.FakeTurn{empty, accepted}, want: verdict{Passed: true, Reason: "it works"}},
		{name: "a result that stays refused", turns: []agenttest.FakeTurn{empty, empty, empty, empty, empty}, want: verdict{Passed: true}},
		{name: "a missing field", turns: []agenttest.FakeTurn{give(map[string]any{"passed": true}), accepted}, want: verdict{Passed: true, Reason: "it works"}},
		{
			name:    "a rejected request",
			turns:   []agenttest.FakeTurn{agenttest.TurnError(fmt.Errorf("%w: 401", core.ErrProviderAuth))},
			wantErr: "the agent submitted no result (provider_rejected): the provider refused the credentials: 401",
		},
		{name: "no result", wantErr: "the agent submitted no result (end_turn)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := &agenttest.FakeProvider{Turns: tt.turns}
			runner, err := NewRunner(core.AgentDef{AgentName: "judge", Model: "model", SystemPrompt: "Judge."}, testModels(t, provider), tools.NewTools())
			require.NoError(t, err)

			got, result, err := RunStructured(t.Context(), runner, "task", Submission[verdict]{
				Name: "give_verdict",
				Validate: func(submitted verdict) string {
					if submitted.Reason == "" {
						return "give a reason"
					}
					return ""
				},
			})

			require.NotNil(t, result)
			require.Equal(t, tt.want, got)
			if tt.wantErr != "" {
				require.ErrorIs(t, err, ErrMissingTerminalPayload)
				require.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			request := provider.Captured[0]
			require.Equal(t, "Judge."+submitInstruction("give_verdict"), request.System[0].(core.Text).Text)
			require.Equal(t, "give_verdict", request.Tools[0].Name)
			require.Equal(t, []string{"passed", "reason"}, request.Tools[0].Parameters.Required)
		})
	}
}
