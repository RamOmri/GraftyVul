package vulninjection

import "time"

// RolelessExecutionLimits returns the existing maximum agent executions per workflow.
func RolelessExecutionLimits() map[string]int {
	rounds := maxRejections + maxTestWriterRetries
	tests := maxFeatureTestAttempts * (maxTestWriterRetries + 1)
	reviews := rounds * (maxReviewerRefusals + 1)
	return map[string]int{"signatures": 1, "instruction": 1, "injector": rounds, "exploit": reviews + maxRuntimeValidationRetries, "feature-test-writer": tests, "feature-test-reviewer": tests * maxFeatureTestReviewAttempts, "reviewer": reviews}
}

// RolelessCostBudget returns the same aggregate cost ceiling as the workflow.
func RolelessCostBudget(configured float64) float64 {
	if configured > 0 {
		return configured
	}
	return defaultCostBudgetUSD
}

// RolelessTimeout returns the existing workflow timeout for trusted admission.
func RolelessTimeout(configured time.Duration) time.Duration {
	if configured > 0 {
		return configured
	}
	return defaultWorkflowTimeout
}

// RolelessMinimumCallBudgetUSD returns the existing paid-phase admission floor.
func RolelessMinimumCallBudgetUSD() float64 { return minCallBudgetUSD }
