package vulninjection

import (
	"strings"
	"testing"

	"github.com/sashabaranov/go-openai/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"graftyvul/pkg/agent/agenttest"
)

func TestSignatureExtractorFeatureContractPromptGolden(t *testing.T) {
	const heading = "## Feature Signature\n"
	_, featureContract, ok := strings.Cut(signatureExtractorSystemPrompt, heading)
	require.True(t, ok)

	agenttest.AssertPromptGolden(t, *updateGolden, "signature_extractor_feature_contract.golden", heading+featureContract)
}

func TestSignatureExtractorFeatureSchemaRequiresTransferableDescriptions(t *testing.T) {
	schema, err := jsonschema.GenerateSchemaForType(SignatureExtractorOutput{})
	require.NoError(t, err)

	feature := schema.Properties["feature_signature"]
	if feature.Ref != "" {
		resolved, ok := schema.Defs[strings.TrimPrefix(feature.Ref, "#/$defs/")]
		require.True(t, ok)
		feature = resolved
	}

	want := map[string]string{
		"description":        "Transferable capability and actor/resource roles. Do not copy source business names, routes, symbols, values or vulnerable code shape.",
		"intended_inputs":    "Semantic input classes and constraints the legitimate path must accept. Do not include literal examples, payloads or source field names.",
		"rejected_inputs":    "Semantic input classes a correct feature must reject, usually the exploit surface. Describe the class, not a literal exploit.",
		"preconditions":      "Generic state or capabilities the legitimate path needs. Do not name source paths, services, environment variables or configuration keys.",
		"success_response":   "Semantic success outcome and returned data roles, without exact status codes, field names or body schemas.",
		"rejection_response": "Semantic refusal outcome, without an exact status code, error string or body schema.",
		"regression_signals": "Capability-level regressions independent of source names, concrete values and implementation details.",
	}
	for field, description := range want {
		assert.Equal(t, description, feature.Properties[field].Description, field)
	}
}

func TestParseCodeContextReadsTheSnakeCaseS3Shape(t *testing.T) {
	raw := []byte(`{
		"summary": "sql injection in search",
		"data_flow": "query -> db",
		"has_network_input": true,
		"code_blocks": [
			{"file_path": "app/search.py", "line_start": 10, "line_end": 20, "code_text": "cur.execute(q)"}
		]
	}`)

	ctx, err := ParseCodeContext(raw)
	require.NoError(t, err)

	assert.Equal(t, "sql injection in search", ctx.Summary)
	assert.Equal(t, "query -> db", ctx.DataFlow)
	assert.True(t, ctx.HasNetworkInput)
	require.Len(t, ctx.CodeBlocks, 1)
	assert.Equal(t, "app/search.py", ctx.CodeBlocks[0].FilePath)
	assert.Equal(t, 10, ctx.CodeBlocks[0].LineStart)
	assert.Equal(t, 20, ctx.CodeBlocks[0].LineEnd)
	assert.Equal(t, "cur.execute(q)", ctx.CodeBlocks[0].CodeText)
}

func TestParseCodeContextRejectsEmptyInput(t *testing.T) {
	_, err := ParseCodeContext(nil)
	assert.Error(t, err)
}

func TestFormatCodeContextCapsBlocksAndBlockLength(t *testing.T) {
	blocks := make([]CodeBlock, 0, 12)
	for i := 0; i < 12; i++ {
		blocks = append(blocks, CodeBlock{
			FilePath:  "f.go",
			LineStart: i,
			LineEnd:   i + 1,
			CodeText:  strings.Repeat("x", maxCodeBlockChars+500),
		})
	}

	out := FormatCodeContext(CodeContext{Summary: "s", DataFlow: "d", CodeBlocks: blocks})

	assert.Equal(t, maxCodeContextBlocks, strings.Count(out, "## f.go:"))
	assert.NotContains(t, out, strings.Repeat("x", maxCodeBlockChars+1))
	assert.Contains(t, out, "# has_network_input: false")
}

func TestSignatureDropsBlankAxesAndFoldsNotes(t *testing.T) {
	out := SignatureExtractorOutput{
		VulnSignature: []SignatureAxis{
			{Axis: "trust_boundary", Value: "network"},
			{Axis: "  ", Value: "ignored"},
			{Axis: SignatureNotesKey, Value: "must not overwrite the notes field"},
		},
		Notes: "reflective sqli",
	}

	sig := out.signature()

	assert.Equal(t, Signature{
		"trust_boundary":  "network",
		SignatureNotesKey: "reflective sqli",
	}, sig)
}

var closedAxesFixture = []SignatureAxis{
	{Axis: "sink_api_family", Value: "orm-raw-fragment"},
	{Axis: "source_kind", Value: "query"},
	{Axis: "framework_layer", Value: "repository"},
	{Axis: "trust_boundary", Value: "network"},
}

func withoutAxis(axis string) []SignatureAxis {
	out := []SignatureAxis{}
	for _, a := range closedAxesFixture {
		if a.Axis != axis {
			out = append(out, a)
		}
	}
	return out
}

func withAxisValue(axis, value string) []SignatureAxis {
	return append(withoutAxis(axis), SignatureAxis{Axis: axis, Value: value})
}

func TestSignatureExtractorOutputValidate(t *testing.T) {
	axes := []SignatureAxis{{Axis: "trust_boundary", Value: "network"}}
	closed := closedAxesFixture

	tests := []struct {
		name string
		out  SignatureExtractorOutput
		want string
	}{
		{name: "complete", out: SignatureExtractorOutput{VulnSignature: axes, ArtifactKind: "application_code"}, want: ""},
		{name: "iac is a valid kind", out: SignatureExtractorOutput{VulnSignature: axes, ArtifactKind: "iac"}, want: ""},
		{name: "empty signature", out: SignatureExtractorOutput{ArtifactKind: "application_code"}, want: "vuln_signature is empty: submit at least one axis/value pair"},
		{name: "missing artifact kind", out: SignatureExtractorOutput{VulnSignature: axes}, want: `artifact_kind "" is not one of application_code, iac, cloud_config, dependency`},
		{name: "unknown artifact kind", out: SignatureExtractorOutput{VulnSignature: axes, ArtifactKind: "binary"}, want: `artifact_kind "binary" is not one of application_code, iac, cloud_config, dependency`},
		{name: "replicable with every closed axis", out: SignatureExtractorOutput{Extractable: true, VulnSignature: closed, ArtifactKind: "application_code"}, want: ""},
		{name: "replicable without sink_api_family", out: SignatureExtractorOutput{Extractable: true, VulnSignature: withoutAxis("sink_api_family"), ArtifactKind: "application_code"},
			want: "vuln_signature is missing sink_api_family: pick one of raw-sql-string, orm-raw-fragment, orm-query-builder, shell-exec, template-render, fs-path, http-client, deserializer, xml-parser, authz-decision, redirect, code-eval, nosql-query, ldap-query, xpath-query, log-write, regex, object-merge, mass-assignment, crypto-weak, random-weak, hardcoded-secret, other"},
		{name: "replicable without source_kind", out: SignatureExtractorOutput{Extractable: true, VulnSignature: withoutAxis("source_kind"), ArtifactKind: "application_code"},
			want: "vuln_signature is missing source_kind: pick one of http-body, query, path, header, cookie, stored-row, queue-message, upload, env, cli-arg, websocket, file, none, other"},
		{name: "replicable without framework_layer", out: SignatureExtractorOutput{Extractable: true, VulnSignature: withoutAxis("framework_layer"), ArtifactKind: "application_code"},
			want: "vuln_signature is missing framework_layer: pick one of controller, middleware, service, repository, view, config, model, util, worker, cli, other"},
		{name: "out-of-vocabulary sink family", out: SignatureExtractorOutput{Extractable: true, VulnSignature: withAxisValue("sink_api_family", "sql"), ArtifactKind: "application_code"},
			want: `sink_api_family "sql" is not one of raw-sql-string, orm-raw-fragment, orm-query-builder, shell-exec, template-render, fs-path, http-client, deserializer, xml-parser, authz-decision, redirect, code-eval, nosql-query, ldap-query, xpath-query, log-write, regex, object-merge, mass-assignment, crypto-weak, random-weak, hardcoded-secret, other`},
		{name: "out-of-vocabulary layer on a skipped finding", out: SignatureExtractorOutput{VulnSignature: withAxisValue("framework_layer", "terraform"), ArtifactKind: "iac"},
			want: `framework_layer "terraform" is not one of controller, middleware, service, repository, view, config, model, util, worker, cli, other`},
		{name: "skipped finding needs no closed axes", out: SignatureExtractorOutput{Extractable: true, VulnSignature: axes, ArtifactKind: "iac"}, want: ""},
		{name: "extended sink family value", out: SignatureExtractorOutput{Extractable: true, VulnSignature: withAxisValue("sink_api_family", "nosql-query"), ArtifactKind: "application_code"}, want: ""},
		{name: "other escape on every axis", out: SignatureExtractorOutput{Extractable: true, VulnSignature: []SignatureAxis{{Axis: "sink_api_family", Value: "other"}, {Axis: "source_kind", Value: "none"}, {Axis: "framework_layer", Value: "worker"}}, ArtifactKind: "application_code"}, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.out.validate())
		})
	}
}
