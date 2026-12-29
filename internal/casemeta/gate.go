package casemeta

import "errors"

// GateFailure is an error carrying the gate decision that stopped a case. The
// worker reports ErrorName to Step Functions and Slack, and the stage-outcome
// funnel counts it by Stage, Gate and Verdict, so a gate's considered "no" is
// told apart from a component that could not run.
type GateFailure interface {
	error
	Stage() string
	Gate() string
	Verdict() Verdict
	ErrorName() string
}

// GateFailureOf returns the gate failure err carries, if any.
func GateFailureOf(err error) (GateFailure, bool) {
	var failure GateFailure
	if errors.As(err, &failure) {
		return failure, true
	}
	return nil, false
}

// FailureOutcome is the stage outcome a gate failure records.
func FailureOutcome(failure GateFailure, traceID string) StageOutcome {
	return StageOutcome{
		Stage:   failure.Stage(),
		Gate:    failure.Gate(),
		Verdict: failure.Verdict(),
		Reason:  failure.Error(),
		TraceID: traceID,
	}
}
