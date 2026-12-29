package casemeta

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

const legacyInjectionRecord = `{
  "status": "success",
  "trace_id": "13abeec0ccdec0eb40d278cc3500c052",
  "total_cost": 2.5,
  "duration": 1417.5,
  "cwe": "116",
  "target_repo": "eshop-onweb",
  "finding_id": "01KEBERZSD749Q2XZTZZ83X02V",
  "deployment_id": "customer-slug",
  "vuln_signature": {
    "trust_boundary": "network",
    "authn_required": "authenticated",
    "injection_type": "html",
    "notes": "customer medication export concatenates fields into HTML"
  },
  "failure_modes": {"exploit_writer": 1, "review": 1, "total": 2},
  "review_rationale": "reviewer prose quoting customer code",
  "feature_interface_instructions": "POST /api/customer-route",
  "feature_signature": {
    "description": "Exports reviews as HTML.",
    "intended_inputs": ["{}"],
    "rejected_inputs": [],
    "preconditions": [],
    "success_response": "200",
    "rejection_response": "401",
    "regression_signals": [],
    "notes": "nested free prose"
  },
  "network_topology": {"version": 1, "services": []},
  "patch_s3_key": "pyvul/customer-slug/x.patch",
  "exploit_s3_key": "pyvul/customer-slug/x_exploit.sh",
  "compose_s3_key": "pyvul/customer-slug/compose.yml",
  "dockerfile_s3_key": "pyvul/customer-slug/Dockerfile",
  "saved_artifacts": {"patch": "pyvul/customer-slug/x.patch"},
  "total_cost_usd": 0.75,
  "input_tokens": 10,
  "output_tokens": 20,
  "total_tokens": 30,
  "graftyvul_version": "1.2.0"
}`

func TestSanitizePreservesFeatureTestRejections(t *testing.T) {
	raw := []byte(`{"status":"success","failure_modes":` +
		`{"feature_tests":2,"review":1,"total":3}}`)

	meta, err := Sanitize(raw)

	require.NoError(t, err)
	require.Equal(t, &FailureModes{
		FeatureTests: 2, Review: 1, Total: 3,
	}, meta.FailureModes)

	encoded, err := json.Marshal(meta)
	require.NoError(t, err)
	roundTrip, err := Sanitize(encoded)
	require.NoError(t, err)
	require.Equal(t, meta.FailureModes, roundTrip.FailureModes)
}

func TestSanitize(t *testing.T) {
	temperature := 0.2
	tests := []struct {
		name string
		raw  string
		want CaseMetadata
	}{
		{
			name: "legacy injection dump keeps only allowlisted fields",
			raw:  legacyInjectionRecord,
			want: CaseMetadata{
				Status:           "success",
				GraftyVulVersion: "1.2.0",
				TargetRepo:       "eshop-onweb",
				FindingKey:       "e2e2489e6d5addbb",
				RequestedCWE:     "116",
				InjectionMode:    DefaultInjectionMode,
				VulnSignature: map[string]string{
					"trust_boundary": "network",
					"authn_required": "authenticated",
					"injection_type": "html",
				},
				FeatureSignature: &FeatureSignature{
					Description:       "Exports reviews as HTML.",
					IntendedInputs:    []string{"{}"},
					RejectedInputs:    []string{},
					Preconditions:     []string{},
					SuccessResponse:   "200",
					RejectionResponse: "401",
					RegressionSignals: []string{},
				},
				NetworkTopology: json.RawMessage(`{"version":1,"services":[]}`),
				Usage: Usage{
					InjectionCostUSD:         2.5,
					InjectionDurationSeconds: 1417.5,
					GenerationCostUSD:        0.75,
					GenerationTokens:         &Tokens{Input: 10, Output: 20, Total: 30},
				},
				FailureModes: &FailureModes{ExploitWriter: 1, Review: 1, Total: 2},
			},
		},
		{
			name: "allowlisted record round-trips unchanged",
			raw: `{
  "status": "success",
  "target_repo": "express-ts-sqlite",
  "finding_key": "0123456789abcdef",
  "requested_cwe": "CWE-89",
  "realised_cwe": "89",
  "injection_mode": "seam",
  "usage": {"generation_cost_usd": 1.5},
  "gate_outcomes": [{"stage": "createpr", "gate": "dedup", "verdict": "unique", "trace_id": "t-9", "reason": "reviewer prose"}],
  "provenance": {
    "agents": {"meta_writer": {"model": "sonnet", "temperature": 0.2}},
    "patch_sha256": "abc"
  }
}`,
			want: CaseMetadata{
				Status:        "success",
				TargetRepo:    "express-ts-sqlite",
				FindingKey:    "0123456789abcdef",
				RequestedCWE:  "89",
				RealisedCWE:   "89",
				InjectionMode: "seam",
				Usage:         Usage{GenerationCostUSD: 1.5},
				GateOutcomes: []GateOutcome{
					{Stage: "createpr", Gate: "dedup", Verdict: VerdictUnique},
				},
				Provenance: &Provenance{
					Agents: map[string]AgentProvenance{
						"meta_writer": {Model: "sonnet", Temperature: &temperature},
					},
					PatchSHA256: "abc",
				},
			},
		},
		{
			name: "camel-case finding id and null topology",
			raw:  `{"findingId": "01KEBERZSD749Q2XZTZZ83X02V", "cwe": 116, "network_topology": null}`,
			want: CaseMetadata{
				FindingKey:    "e2e2489e6d5addbb",
				RequestedCWE:  "116",
				InjectionMode: DefaultInjectionMode,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Sanitize([]byte(tt.raw))
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

// TestSanitizeAcceptsNumericCWE pins that the raw injection-result dump, which
// records requested_cwe and realised_cwe as numbers, is sanitized without a
// type error and both are normalized to their string form.
func TestSanitizeAcceptsNumericCWE(t *testing.T) {
	got, err := Sanitize([]byte(`{"status":"success","requested_cwe":78,"realised_cwe":78}`))
	require.NoError(t, err)
	require.Equal(t, "78", got.RequestedCWE)
	require.Equal(t, "78", got.RealisedCWE)
}

// TestDeniedContentNeverSurvives is the guarantee the corpus relies on: no
// key or value that identifies the source deployment or finding is written.
func TestDeniedContentNeverSurvives(t *testing.T) {
	meta, err := Sanitize([]byte(legacyInjectionRecord))
	require.NoError(t, err)
	encoded, err := meta.Encode()
	require.NoError(t, err)

	for _, denied := range []string{
		`"deployment_id"`,
		`"finding_id"`,
		`"findingId"`,
		`"notes"`,
		`"review_rationale"`,
		`"trace_id"`,
		`"feature_interface_instructions"`,
		`"saved_artifacts"`,
		`_s3_key"`,
		"customer-slug",
		"01KEBERZSD749Q2XZTZZ83X02V",
		"customer medication",
		"reviewer prose",
		"nested free prose",
		"/api/customer-route",
	} {
		t.Run(denied, func(t *testing.T) {
			require.NotContains(t, string(encoded), denied)
		})
	}
}

func TestSanitizeIsIdempotent(t *testing.T) {
	once, err := Sanitize([]byte(legacyInjectionRecord))
	require.NoError(t, err)
	encoded, err := once.Encode()
	require.NoError(t, err)

	twice, err := Sanitize(encoded)
	require.NoError(t, err)
	reencoded, err := twice.Encode()
	require.NoError(t, err)

	require.JSONEq(t, string(encoded), string(reencoded))
}

func TestSanitizeRejectsMalformedJSON(t *testing.T) {
	_, err := Sanitize([]byte(`{"status":`))
	require.Error(t, err)
}

func TestFindingKey(t *testing.T) {
	tests := []struct {
		id   string
		want string
	}{
		{id: "01KEBERZSD749Q2XZTZZ83X02V", want: "e2e2489e6d5addbb"},
		{id: "  01KEBERZSD749Q2XZTZZ83X02V\n", want: "e2e2489e6d5addbb"},
		{id: "", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			require.Equal(t, tt.want, FindingKey(tt.id))
		})
	}
}

func TestNormalizeCWE(t *testing.T) {
	tests := []struct {
		name string
		in   any
		want string
	}{
		{name: "bare string", in: "89", want: "89"},
		{name: "prefixed", in: "CWE-089", want: "89"},
		{name: "json number", in: float64(611), want: "611"},
		{name: "int", in: 22, want: "22"},
		{name: "zero", in: "0", want: ""},
		{name: "null string", in: "null", want: ""},
		{name: "nil", in: nil, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, NormalizeCWE(tt.in))
		})
	}
}

func TestImageDigest(t *testing.T) {
	tests := []struct {
		ref  string
		want string
	}{
		{ref: "registry.example.invalid/graftyvul:1.2.0-worker", want: ""},
		{ref: "registry.example.invalid/graftyvul@sha256:abc", want: "sha256:abc"},
		{ref: "", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			require.Equal(t, tt.want, ImageDigest(tt.ref))
		})
	}
}

func TestPromptDigestDependsOnEveryPrompt(t *testing.T) {
	base := PromptDigest(map[string]string{"a": "one"}, map[string]string{"b": "two"})

	require.Len(t, base, 64)
	require.Equal(t, base, PromptDigest(map[string]string{"b": "two", "a": "one"}))
	require.NotEqual(t, base, PromptDigest(map[string]string{"a": "one", "b": "too"}))
	require.NotEqual(t, base, PromptDigest(map[string]string{"a": "onetwo", "b": ""}))
	require.Empty(t, PromptDigest())
}

// TestOutcomeDetailNeverSurvives pins that a gate outcome's trace id and reason
// stay out of the published record, whichever writer put them there.
func TestOutcomeDetailNeverSurvives(t *testing.T) {
	meta, err := Sanitize([]byte(`{"gate_outcomes": [
		{"stage": "benchmark_generation", "gate": "test_reviewer", "verdict": "retry",
		 "trace_id": "0af7651916cd43dd8448eb211c80319c", "reason": "the exploit reads customer-route data"}
	]}`))
	require.NoError(t, err)
	encoded, err := meta.Encode()
	require.NoError(t, err)

	require.Equal(t, []GateOutcome{
		{Stage: "benchmark_generation", Gate: "test_reviewer", Verdict: VerdictRetry},
	}, meta.GateOutcomes)
	for _, denied := range []string{`"trace_id"`, `"reason"`, "0af7651916cd43dd8448eb211c80319c", "customer-route"} {
		require.NotContains(t, string(encoded), denied)
	}
}

func TestPublishedOutcomes(t *testing.T) {
	require.Nil(t, PublishedOutcomes(nil))
	require.Equal(t, []GateOutcome{
		{Stage: "s", Gate: "g", Verdict: VerdictPass},
	}, PublishedOutcomes([]StageOutcome{
		{Stage: "s", Gate: "g", Verdict: VerdictPass, Reason: "r", TraceID: "t"},
	}))
}

func TestSanitizeKeepsTestAssertions(t *testing.T) {
	got, err := Sanitize([]byte(`{"status": "success", "test_assertions": {"positive": 3, "negative_control": 1, "rejected": 2}}`))

	require.NoError(t, err)
	require.Equal(t, &TestAssertions{Positive: 3, NegativeControl: 1, Rejected: 2}, got.TestAssertions)
}
