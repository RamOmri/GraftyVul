package vulninjection

import agent "graftyvul/internal/agents/vulninjection"

func benchmarkIncompatible(extracted agent.ExtractedSignatures) (string, bool) {
	assessment := extracted.Assessment
	if assessment.Extractable != nil && !*assessment.Extractable {
		return "signature extractor judged the finding not extractable: there is no concrete vulnerability to replicate", true
	}
	if assessment.ArtifactKind != "" && assessment.ArtifactKind != agent.ArtifactApplicationCode {
		return "finding lives in " + string(assessment.ArtifactKind) + ", not application code, so it cannot be replicated into a target application", true
	}

	return "", false
}
