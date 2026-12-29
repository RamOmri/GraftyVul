package casemeta

import (
	"context"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"graftyvul/pkg/logger"
)

// OutcomeMetric counts stage outcomes by stage, gate and verdict, so the
// generator's funnel (where cases die, and why) is a query, not a log search.
const OutcomeMetric = "graftyvul.stage_outcome"

// Verdict is what a gate decided.
type Verdict string

// Verdicts a gate can reach. Reject is a gate's considered "no"; Error is a
// gate that could not decide, which rejects the case all the same.
const (
	VerdictPass      Verdict = "pass"
	VerdictRetry     Verdict = "retry"
	VerdictReject    Verdict = "reject"
	VerdictError     Verdict = "error"
	VerdictDuplicate Verdict = "duplicate"
	VerdictUnique    Verdict = "unique"

	// VerdictSkip is a check the case did not meet that is recorded rather
	// than enforced: the case goes on.
	VerdictSkip Verdict = "skip"

	// VerdictUniquePartial is unique among the records the gate could read,
	// with at least one existing record unreadable and so not compared.
	VerdictUniquePartial Verdict = "unique_partial"
)

// StageOutcome is one gate decision in a case's generation.
type StageOutcome struct {
	Stage   string  `json:"stage"`
	Gate    string  `json:"gate"`
	Verdict Verdict `json:"verdict"`
	Reason  string  `json:"reason,omitempty"`
	TraceID string  `json:"trace_id,omitempty"`
}

// GateOutcome is the published form of a StageOutcome. The trace id and the
// reason stay in outcomes.jsonl and the logs: a reason can quote reviewer prose
// about the source finding, and the record ships in the public corpus.
type GateOutcome struct {
	Stage   string  `json:"stage"`
	Gate    string  `json:"gate"`
	Verdict Verdict `json:"verdict"`
}

// Published reduces the outcome to what the case record carries.
func (o StageOutcome) Published() GateOutcome {
	return GateOutcome{Stage: o.Stage, Gate: o.Gate, Verdict: o.Verdict}
}

// PublishedOutcomes reduces each outcome to what the case record carries.
func PublishedOutcomes(outcomes []StageOutcome) []GateOutcome {
	if len(outcomes) == 0 {
		return nil
	}
	out := make([]GateOutcome, 0, len(outcomes))
	for _, o := range outcomes {
		out = append(out, o.Published())
	}
	return out
}

// RecordOutcome logs the outcome and counts it on OutcomeMetric. The count goes
// nowhere when no OpenTelemetry endpoint is set; the log line is always written.
func RecordOutcome(ctx context.Context, o StageOutcome) {
	log := logger.L(ctx)
	log.Info("graftyvul stage outcome",
		logger.String("metric", OutcomeMetric),
		logger.String("stage", o.Stage),
		logger.String("gate", o.Gate),
		logger.String("verdict", string(o.Verdict)),
		logger.String("reason", o.Reason),
		logger.String("pipeline_trace_id", o.TraceID))

	counter, err := otel.Meter("graftyvul").Int64Counter(OutcomeMetric,
		metric.WithDescription("GraftyVul case-generation gate outcomes"))
	if err != nil {
		log.Warn("could not create the stage outcome counter", logger.Err(err))
		return
	}
	counter.Add(ctx, 1, metric.WithAttributes(
		attribute.String("stage", o.Stage),
		attribute.String("gate", o.Gate),
		attribute.String("verdict", string(o.Verdict)),
	))
}
