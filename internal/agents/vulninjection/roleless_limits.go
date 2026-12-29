package vulninjection

import (
	"graftyvul/pkg/agent/core"
)

// RolelessLimits returns the existing agent limits for trusted model admission.
func RolelessLimits(scope string, thinking bool) (core.AgentDef, bool) {
	var def core.AgentDef
	switch scope {
	case "signatures":
		def = core.AgentDef{MaxTokens: signatureExtractorMaxOutTok, Budget: core.Budget{MaxCostUSD: signatureExtractorMaxCostUSD, Timeout: signatureExtractorTimeout}}
	case "instruction":
		def.Budget = core.Budget{MaxCostUSD: instructionMaxCostUSD, Timeout: instructionTimeout, GraceTurns: instructionGraceTurns}
	case "injector":
		def.Budget = core.Budget{MaxCostUSD: injectorMaxCostUSD, Timeout: injectorTimeout, MaxLLMTurns: injectorMaxTurns}
	case "exploit":
		def.Budget = core.Budget{MaxCostUSD: exploitWriterMaxCost, Timeout: exploitTimeoutTopology}
	case "feature-test-writer":
		def.Budget = core.Budget{MaxCostUSD: featureTestWriterMaxCost, Timeout: featureTestWriterTimeout, MaxLLMTurns: featureTestWriterMaxTurns}
	case "feature-test-reviewer":
		def = core.AgentDef{MaxTokens: featureTestReviewerMaxTokens, Budget: core.Budget{MaxCostUSD: featureTestReviewerMaxCostUSD, Timeout: featureTestReviewerTimeout}}
		if thinking {
			def.MaxTokens = featureTestReviewerThinkingMaxTokens
		}
	case "reviewer":
		def = core.AgentDef{MaxTokens: reviewerMaxOutputTok, Budget: core.Budget{MaxCostUSD: reviewerMaxCostUSD, Timeout: reviewerTimeout}}
		if thinking {
			def.MaxTokens = reviewerThinkingMaxOutputTok
		}
	default:
		return core.AgentDef{}, false
	}
	def.Model = DefaultModel
	if scope == "signatures" {
		def.Model = signatureExtractorModel
	}
	if scope == "reviewer" || scope == "feature-test-reviewer" {
		def.Model = DefaultReviewerModel
	}
	return def, true
}
