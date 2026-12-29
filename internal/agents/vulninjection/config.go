package vulninjection

import "graftyvul/pkg/agent/core"

// DefaultModel is the model of an agent when the job config leaves it unset.
const DefaultModel = core.ModelGLM53

// DefaultReviewerModel is the model of the reviewers when the job config leaves
// it unset.
const DefaultReviewerModel = core.ModelGLM53

const (
	TemperatureDetection  = 0.0
	TemperatureGeneration = 0.3
)

// clampBudget lowers an agent's own cost ceiling to the budget the run has
// left, so one call cannot spend past a cap the caller already checked.
func clampBudget(ceiling, remaining float64) float64 {
	if remaining > 0 && remaining < ceiling {
		return remaining
	}
	return ceiling
}
