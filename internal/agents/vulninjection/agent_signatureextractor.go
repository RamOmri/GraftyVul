package vulninjection

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	hdagent "graftyvul/pkg/agent"
	"graftyvul/pkg/agent/core"
	hdtools "graftyvul/pkg/tools"
)

var signatureExtractorSystemPrompt = mustRender("signature_extractor_system.md", nil)

const (
	signatureExtractorAgentName  = "vuln_injection_signature_extractor"
	signatureExtractorSubmitTool = "set_signatures"
	signatureExtractorModel      = DefaultModel
	signatureExtractorMaxCostUSD = 1.0
	signatureExtractorTimeout    = 180 * time.Second
	signatureExtractorMaxOutTok  = 4096

	maxCodeContextBlocks = 8
	maxCodeBlockChars    = 1500
)

type CodeBlock struct {
	FilePath  string `json:"file_path"`
	LineStart int    `json:"line_start"`
	LineEnd   int    `json:"line_end"`
	CodeText  string `json:"code_text"`
}

type CodeContext struct {
	Summary         string      `json:"summary"`
	DataFlow        string      `json:"data_flow"`
	CodeBlocks      []CodeBlock `json:"code_blocks"`
	HasNetworkInput bool        `json:"has_network_input"`
}

type SignatureAxis struct {
	Axis  string `json:"axis" description:"Axis name in snake_case, e.g. trust_boundary"`
	Value string `json:"value" description:"Short lowercase value, e.g. network"`
}

type SignatureExtractorOutput struct {
	Extractable      bool             `json:"extractable" description:"True only when the code context shows a concrete, exploitable vulnerability whose attack shape can be identified"`
	ArtifactKind     string           `json:"artifact_kind" enum:"application_code,iac,cloud_config,dependency" description:"Where the vulnerable code lives: application_code, iac (Terraform, CloudFormation, Kubernetes or similar), cloud_config (IAM or cloud resource policy) or dependency (a vulnerable third-party package version)"`
	VulnSignature    []SignatureAxis  `json:"vuln_signature" description:"The vulnerability's axis/value pairs. Axis names must be unique. An extractable application_code finding must include sink_api_family, source_kind and framework_layer, each from its closed vocabulary."`
	Notes            string           `json:"notes,omitempty" description:"Free-form nuance about the signature, ignored during matching"`
	FeatureSignature FeatureSignature `json:"feature_signature" description:"Transferable cross-repository capability contract for the legitimate feature that contains the vulnerability"`
}

type SignatureExtractorInput struct {
	CodeContext CodeContext
	Model       core.ModelID
}

func (o SignatureExtractorOutput) signature() Signature {
	sig := make(Signature, len(o.VulnSignature)+1)
	for _, axis := range o.VulnSignature {
		name := strings.TrimSpace(axis.Axis)
		if name == "" || name == SignatureNotesKey {
			continue
		}
		sig[name] = strings.TrimSpace(axis.Value)
	}
	if notes := strings.TrimSpace(o.Notes); notes != "" {
		sig[SignatureNotesKey] = notes
	}
	return sig
}

func (o SignatureExtractorOutput) validate() string {
	if len(o.signature()) == 0 {
		return "vuln_signature is empty: submit at least one axis/value pair"
	}
	if !slices.Contains(ArtifactKinds, ArtifactKind(o.ArtifactKind)) {
		return fmt.Sprintf("artifact_kind %q is not one of application_code, iac, cloud_config, dependency", o.ArtifactKind)
	}
	extractable := o.Extractable
	replicable := SignatureAssessment{Extractable: &extractable, ArtifactKind: ArtifactKind(o.ArtifactKind)}.Replicable()
	return o.signature().ClosedAxesProblem(replicable)
}

func ParseCodeContext(raw []byte) (CodeContext, error) {
	var ctx CodeContext
	if len(raw) == 0 {
		return ctx, fmt.Errorf("code context is empty")
	}
	if err := json.Unmarshal(raw, &ctx); err != nil {
		return ctx, fmt.Errorf("decode code context: %w", err)
	}
	return ctx, nil
}

type codeContextView struct {
	Summary         string
	DataFlow        string
	HasNetworkInput bool
	CodeBlocks      []CodeBlock
}

func (ctx CodeContext) view() codeContextView {
	blocks := ctx.CodeBlocks
	if len(blocks) > maxCodeContextBlocks {
		blocks = blocks[:maxCodeContextBlocks]
	}
	capped := make([]CodeBlock, len(blocks))
	for i, block := range blocks {
		block.CodeText = truncateRunes(block.CodeText, maxCodeBlockChars)
		capped[i] = block
	}
	return codeContextView{
		Summary:         ctx.Summary,
		DataFlow:        ctx.DataFlow,
		HasNetworkInput: ctx.HasNetworkInput,
		CodeBlocks:      capped,
	}
}

func FormatCodeContext(ctx CodeContext) string {
	return mustRender("signature_extractor_context.md", ctx.view())
}

func truncateRunes(s string, limit int) string {
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	return string(runes[:limit])
}

func buildSignatureExtractorTask(ctx CodeContext) string {
	return mustRender("signature_extractor_task.md", ctx.view())
}

func RunSignatureExtractor(ctx context.Context, deps PlanningDeps, in SignatureExtractorInput) (ExtractedSignatures, *core.RunResult, error) {
	model := in.Model
	if model == "" {
		model = signatureExtractorModel
	}
	temperature := TemperatureDetection

	def := core.AgentDef{
		AgentName:    signatureExtractorAgentName,
		Model:        model,
		SystemPrompt: signatureExtractorSystemPrompt,
		MaxTokens:    signatureExtractorMaxOutTok,
		Thinking:     core.ThinkingConfig{Mode: core.ThinkingOff},
		Sampling:     core.Sampling{Temperature: &temperature},
		Budget:       core.Budget{MaxCostUSD: signatureExtractorMaxCostUSD, Timeout: signatureExtractorTimeout},
	}

	runner, err := hdagent.NewRunner(def, deps.Registry, hdtools.NewTools())
	if err != nil {
		return ExtractedSignatures{}, nil, err
	}

	out, res, err := hdagent.RunStructured(ctx, runner, buildSignatureExtractorTask(in.CodeContext),
		hdagent.Submission[SignatureExtractorOutput]{
			Name:     signatureExtractorSubmitTool,
			Validate: func(result SignatureExtractorOutput) string { return result.validate() },
		})
	if err != nil {
		return ExtractedSignatures{}, res, fmt.Errorf("signature extractor agent failed: %w", err)
	}
	if reason := out.validate(); reason != "" {
		return ExtractedSignatures{}, res, fmt.Errorf("signature extractor returned an invalid submission: %s", reason)
	}

	feature := out.FeatureSignature
	extractable := out.Extractable
	return ExtractedSignatures{
		VulnSignature:    out.signature(),
		FeatureSignature: &feature,
		Assessment:       SignatureAssessment{Extractable: &extractable, ArtifactKind: ArtifactKind(out.ArtifactKind)},
	}, res, nil
}
