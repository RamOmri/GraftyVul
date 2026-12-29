package vulninjection

import (
	"testing"

	"github.com/stretchr/testify/require"
	agent "graftyvul/internal/agents/vulninjection"
)

func TestBenchmarkIncompatible(t *testing.T) {
	yes, no := true, false
	network := agent.Signature{"trust_boundary": "network", "sink_effect": "read-data"}

	tests := []struct {
		name       string
		sig        agent.Signature
		assessment agent.SignatureAssessment
		want       bool
	}{
		{name: "extractable application code", sig: network, assessment: agent.SignatureAssessment{Extractable: &yes, ArtifactKind: agent.ArtifactApplicationCode}, want: false},
		{name: "not extractable", sig: network, assessment: agent.SignatureAssessment{Extractable: &no, ArtifactKind: agent.ArtifactApplicationCode}, want: true},
		{name: "iac", sig: network, assessment: agent.SignatureAssessment{Extractable: &yes, ArtifactKind: agent.ArtifactIaC}, want: true},
		{name: "cloud config", sig: network, assessment: agent.SignatureAssessment{Extractable: &yes, ArtifactKind: agent.ArtifactCloudConfig}, want: true},
		{name: "dependency", sig: network, assessment: agent.SignatureAssessment{Extractable: &yes, ArtifactKind: agent.ArtifactDependency}, want: true},
		{name: "no extraction for a prompt-driven run", sig: nil, want: false},
		{name: "client-side sink", sig: agent.Signature{"trust_boundary": "browser"}, assessment: agent.SignatureAssessment{Extractable: &yes, ArtifactKind: agent.ArtifactApplicationCode}, want: false},
		{name: "availability sink", sig: agent.Signature{"trust_boundary": "network", "sink_effect": "exhaust-resource"}, assessment: agent.SignatureAssessment{Extractable: &yes, ArtifactKind: agent.ArtifactApplicationCode}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, got := benchmarkIncompatible(agent.ExtractedSignatures{VulnSignature: tt.sig, Assessment: tt.assessment})

			require.Equal(t, tt.want, got)
		})
	}
}

func TestAmbitiousApplicationSignaturesReachThePlanner(t *testing.T) {
	for name, sig := range map[string]agent.Signature{
		"missing dockerfile user": {
			"authn_required":       "none",
			"control_dependency":   "code-execution",
			"exploit_prerequisite": "code-execution-vulnerability",
			"input_shape":          "network",
			"privilege_context":    "root",
			"sink_effect":          "privilege-escalation",
			"trust_boundary":       "container-runtime",
		},
		"kubernetes boundary": {
			"trust_boundary": "orchestrator/kubernetes",
			"sink_effect":    "privilege-escalation",
		},
		"needs an existing rce": {
			"trust_boundary":       "network",
			"sink_effect":          "privilege-escalation",
			"exploit_prerequisite": "code-execution-vulnerability",
		},
	} {
		if reason, incompatible := benchmarkIncompatible(agent.ExtractedSignatures{VulnSignature: sig}); incompatible {
			t.Errorf("%s: refused before the planner or injector could inspect the target (%s)", name, reason)
		}
	}
}

func TestAnApplicationLevelSignatureStillReachesTheInjector(t *testing.T) {
	for name, sig := range map[string]agent.Signature{
		"sql injection": {
			"authn_required":     "none",
			"control_dependency": "structure",
			"input_shape":        "structured-body",
			"sink_effect":        "read-data",
			"trust_boundary":     "network",
		},
		"path traversal": {
			"control_dependency": "location",
			"input_shape":        "path-segment",
			"sink_effect":        "read-data",
			"trust_boundary":     "network",
		},
		"inter-service read": {
			"resource_scope": "wildcard",
			"sink_effect":    "read-data",
			"trust_boundary": "inter-service",
		},
	} {
		if reason, incompatible := benchmarkIncompatible(agent.ExtractedSignatures{VulnSignature: sig}); incompatible {
			t.Errorf("%s: refused as incompatible (%s), which would drop work the pipeline does succeed at", name, reason)
		}
	}
}
