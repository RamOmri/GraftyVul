package casepipeline

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	injagents "graftyvul/internal/agents/vulninjection"
	"graftyvul/pkg/agent/agenttest"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/agent/registry"
	"graftyvul/pkg/lib/testctx"
)

func TestContextDigestChangesWithTheContext(t *testing.T) {
	a := contextDigest([]byte(`{"code_blocks":[{"file_path":"real.js"}]}`))
	b := contextDigest([]byte(`{"code_blocks":[]}`))
	if a == "" || b == "" {
		t.Fatal("digest of a non-empty context must not be empty")
	}
	if a == b {
		t.Fatal("two different code contexts produced the same digest")
	}
	if a != contextDigest([]byte(`{"code_blocks":[{"file_path":"real.js"}]}`)) {
		t.Fatal("digest is not stable for the same context")
	}
}

func TestCachedSignaturesUsability(t *testing.T) {
	extractable, notExtractable := true, false
	assessed := injagents.SignatureAssessment{Extractable: &extractable, ArtifactKind: injagents.ArtifactApplicationCode}
	skipped := injagents.SignatureAssessment{Extractable: &notExtractable, ArtifactKind: injagents.ArtifactIaC}
	oldDigest := contextDigest([]byte("old context"))
	closed := injagents.Signature{"sink_api_family": "raw-sql-string", "source_kind": "query", "framework_layer": "repository", "sink_effect": "read-data"}
	legacy := injagents.Signature{"sink_effect": "read-data"}

	tests := []struct {
		name   string
		cached cachedSignatures
		digest string
		want   bool
	}{
		{name: "matching context", cached: cachedSignatures{VulnSignature: closed, FeatureSignatureVersion: featureSignatureContractVersion, SignatureAssessment: assessed, ContextDigest: oldDigest}, digest: oldDigest, want: true},
		{name: "superseded context", cached: cachedSignatures{VulnSignature: closed, FeatureSignatureVersion: featureSignatureContractVersion, SignatureAssessment: assessed, ContextDigest: oldDigest}, digest: contextDigest([]byte("new context")), want: false},
		{name: "entry written before digests existed", cached: cachedSignatures{VulnSignature: closed, FeatureSignatureVersion: featureSignatureContractVersion, SignatureAssessment: assessed}, digest: contextDigest([]byte("any")), want: true},
		{name: "entry written before the assessment existed", cached: cachedSignatures{VulnSignature: closed, ContextDigest: oldDigest}, digest: oldDigest, want: false},
		{name: "replicable entry written before the closed axes existed", cached: cachedSignatures{VulnSignature: legacy, FeatureSignatureVersion: featureSignatureContractVersion, SignatureAssessment: assessed, ContextDigest: oldDigest}, digest: oldDigest, want: false},
		{name: "replicable entry with an out-of-vocabulary axis", cached: cachedSignatures{VulnSignature: injagents.Signature{"sink_api_family": "sql", "source_kind": "query", "framework_layer": "repository"}, FeatureSignatureVersion: featureSignatureContractVersion, SignatureAssessment: assessed, ContextDigest: oldDigest}, digest: oldDigest, want: false},
		{name: "replicable entry written before the transferable feature contract", cached: cachedSignatures{VulnSignature: closed, SignatureAssessment: assessed, ContextDigest: oldDigest}, digest: oldDigest, want: false},
		{name: "replicable entry written by a different feature contract", cached: cachedSignatures{VulnSignature: closed, FeatureSignatureVersion: featureSignatureContractVersion + 1, SignatureAssessment: assessed, ContextDigest: oldDigest}, digest: oldDigest, want: false},
		{name: "skipped entry needs no closed axes", cached: cachedSignatures{VulnSignature: legacy, SignatureAssessment: skipped, ContextDigest: oldDigest}, digest: oldDigest, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.cached.usableFor(tt.digest))
		})
	}
}

func TestCachedSignaturesCarryTheAssessment(t *testing.T) {
	extractable := false
	tests := []struct {
		name string
		body string
		want injagents.SignatureAssessment
	}{
		{
			name: "entry with an assessment",
			body: `{"vuln_signature":{"trust_boundary":"network"},"extractable":false,"artifact_kind":"cloud_config"}`,
			want: injagents.SignatureAssessment{Extractable: &extractable, ArtifactKind: injagents.ArtifactCloudConfig},
		},
		{
			name: "entry cached before the assessment existed",
			body: `{"vuln_signature":{"trust_boundary":"network"}}`,
			want: injagents.SignatureAssessment{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cached cachedSignatures
			require.NoError(t, json.Unmarshal([]byte(tt.body), &cached))

			require.Equal(t, tt.want, cached.SignatureAssessment)
		})
	}
}

type memoryStore map[string]string

func (m memoryStore) GetText(_ context.Context, key string) (string, error) {
	body, ok := m[key]
	if !ok {
		return "", errors.New("no such key")
	}
	return body, nil
}

func (m memoryStore) PutText(_ context.Context, key, _, body string) error {
	m[key] = body
	return nil
}

func TestExtractCachesTheCurrentFeatureSignatureContract(t *testing.T) {
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{
		agenttest.TurnToolUse("signatures", "set_signatures", map[string]any{
			"extractable":   true,
			"artifact_kind": "application_code",
			"vuln_signature": []map[string]string{
				{"axis": "sink_api_family", "value": "raw-sql-string"},
				{"axis": "source_kind", "value": "query"},
				{"axis": "framework_layer", "value": "repository"},
			},
			"feature_signature": map[string]any{
				"description":        "Retrieve records matching a search term",
				"intended_inputs":    []string{"a bounded search term"},
				"rejected_inputs":    []string{"input that alters query structure"},
				"preconditions":      []string{"a populated searchable store"},
				"success_response":   "matching records are returned",
				"rejection_response": "invalid search input is refused",
				"regression_signals": []string{"valid searches fail"},
			},
		}),
	}}
	store := memoryStore{}
	s := &Signatures{
		blobs: store,
		deps:  injagents.PlanningDeps{Registry: signatureRegistry(t, provider)},
	}
	codeContext := []byte(`{"summary":"SQL injection in search","data_flow":"query to database"}`)
	ctx := testctx.GetTestLogger(t)

	first, _, err := s.Extract(ctx, "acme", "finding-1", codeContext)
	require.NoError(t, err)

	var cached cachedSignatures
	require.NoError(t, json.Unmarshal([]byte(store[SignatureKey("acme", "finding-1")]), &cached))
	require.Equal(t, featureSignatureContractVersion, cached.FeatureSignatureVersion)
	require.Equal(t, first.FeatureSignature, cached.FeatureSignature)

	second, run, err := s.Extract(ctx, "acme", "finding-1", codeContext)
	require.NoError(t, err)
	require.Nil(t, run)
	require.Equal(t, first, second)
	require.Len(t, provider.Captured, 1)
}

func signatureRegistry(t *testing.T, provider *agenttest.FakeProvider) *registry.Registry {
	t.Helper()

	reg := registry.New()
	require.NoError(t, reg.RegisterModel(core.ModelInfo{
		Neutral:          core.ModelGLM53,
		Provider:         provider.Name(),
		WireID:           "fake-glm",
		ContextWindow:    200_000,
		MaxOutput:        8192,
		DefaultMaxTokens: 4096,
		Pricing:          core.Pricing{Input: 3, Output: 15, CacheRead: 0.3, CacheWrite: 3.75},
	}))
	require.NoError(t, reg.Register(provider))
	return reg
}

func TestExtractMissesDoNotPanicOnMissingDigests(t *testing.T) {
	extractable := true
	tests := []struct {
		name        string
		cached      string
		codeContext []byte
	}{
		{name: "no assessment and no digest", cached: `{"vuln_signature":{"trust_boundary":"network"}}`, codeContext: []byte("not json")},
		{name: "no assessment and an empty run digest", cached: `{"vuln_signature":{"trust_boundary":"network"},"context_digest":"abc"}`, codeContext: nil},
		{name: "short cached digest", cached: mustJSON(t, cachedSignatures{
			VulnSignature:           injagents.Signature{"sink_api_family": "fs-path", "source_kind": "path", "framework_layer": "controller"},
			FeatureSignatureVersion: featureSignatureContractVersion,
			SignatureAssessment:     injagents.SignatureAssessment{Extractable: &extractable},
			ContextDigest:           "abc",
		}), codeContext: []byte("not json")},
		{name: "replicable entry without the closed axes", cached: mustJSON(t, cachedSignatures{
			VulnSignature:           injagents.Signature{"trust_boundary": "network"},
			FeatureSignatureVersion: featureSignatureContractVersion,
			SignatureAssessment:     injagents.SignatureAssessment{Extractable: &extractable},
		}), codeContext: []byte("not json")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testctx.GetTestLogger(t)
			store := memoryStore{SignatureKey("acme", "finding-1"): tt.cached}
			s := &Signatures{blobs: store}

			_, _, err := s.Extract(ctx, "acme", "finding-1", tt.codeContext)

			require.ErrorContains(t, err, "code context")
		})
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	body, err := json.Marshal(v)
	require.NoError(t, err)
	return string(body)
}
