package vulninjection

import (
	"embed"
	"strings"
	"text/template"
)

//go:embed prompts/*.md
var promptFiles embed.FS

var prompts = template.Must(template.New("prompts").Funcs(template.FuncMap{
	"trim": strings.TrimSpace,
}).ParseFS(promptFiles, "prompts/*.md"))

type runSignatures struct {
	HasVulnSignature    bool
	HasFeatureSignature bool
}

func (runSignatures) SinkAPIFamilyValues() string {
	return strings.Join(ClosedAxisValues[AxisSinkAPIFamily], " | ")
}

func (runSignatures) SourceKindValues() string {
	return strings.Join(ClosedAxisValues[AxisSourceKind], " | ")
}

func (runSignatures) FrameworkLayerValues() string {
	return strings.Join(ClosedAxisValues[AxisFrameworkLayer], " | ")
}

var bothSignatures = runSignatures{HasVulnSignature: true, HasFeatureSignature: true}

func mustRender(name string, data any) string {
	var b strings.Builder
	if err := prompts.ExecuteTemplate(&b, name, data); err != nil {
		panic(err)
	}
	return b.String()
}

// SystemPrompts returns the system prompt of every injection-stage agent, keyed
// by the agent name provenance records it under.
func SystemPrompts() map[string]string {
	return map[string]string{
		"instruction_generator":          mustRender("instruction_generator_system.md", bothSignatures),
		"instruction_generator_unsigned": mustRender("instruction_generator_system.md", runSignatures{}),
		"injector":                       injectorSystemPromptFor(true),
		"injector_unsigned":              injectorSystemPromptFor(false),
		"exploit_writer":                 exploitWriterSystemPromptFor(true),
		"exploit_writer_unsigned":        exploitWriterSystemPromptFor(false),
		"reviewer":                       reviewerSystemPrompt,
		"signature_extractor":            signatureExtractorSystemPrompt,
		"test_picker":                    testPickerSystemPrompt,
		"feature_test_writer":            featureTestWriterSystemPrompt,
		"feature_test_reviewer":          featureTestReviewerSystemPrompt,
	}
}
