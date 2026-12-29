package casemeta

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

type fakeGateFailure struct{}

func (fakeGateFailure) Error() string     { return "graph contradicts its label" }
func (fakeGateFailure) Stage() string     { return "create_pr" }
func (fakeGateFailure) Gate() string      { return "infra_graph_label" }
func (fakeGateFailure) Verdict() Verdict  { return VerdictReject }
func (fakeGateFailure) ErrorName() string { return "InfraGraphLabelRejected" }

func TestGateFailureOf(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		want   GateFailure
		wantOK bool
	}{
		{name: "nil", err: nil},
		{name: "plain error", err: errors.New("boom")},
		{name: "direct", err: fakeGateFailure{}, want: fakeGateFailure{}, wantOK: true},
		{name: "wrapped", err: fmt.Errorf("refusing to open PR: %w", fakeGateFailure{}), want: fakeGateFailure{}, wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := GateFailureOf(tt.err)

			require.Equal(t, tt.wantOK, ok)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestFailureOutcome(t *testing.T) {
	require.Equal(t, StageOutcome{
		Stage:   "create_pr",
		Gate:    "infra_graph_label",
		Verdict: VerdictReject,
		Reason:  "graph contradicts its label",
		TraceID: "trace-1",
	}, FailureOutcome(fakeGateFailure{}, "trace-1"))
}
