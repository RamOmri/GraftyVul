package vulninjection

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

const SignatureNotesKey = "notes"

type Signature map[string]string

// ArtifactKind names the kind of artefact a finding's vulnerable code lives in.
type ArtifactKind string

const (
	ArtifactApplicationCode ArtifactKind = "application_code"
	ArtifactIaC             ArtifactKind = "iac"
	ArtifactCloudConfig     ArtifactKind = "cloud_config"
	ArtifactDependency      ArtifactKind = "dependency"
)

// ArtifactKinds lists every ArtifactKind the signature extractor may emit.
var ArtifactKinds = []ArtifactKind{ArtifactApplicationCode, ArtifactIaC, ArtifactCloudConfig, ArtifactDependency}

// The closed signature axes. Unlike the free-form axes, each takes a value
// from a fixed vocabulary, so the injection reviewer can require an exact
// match: a realised sink in a different API family, fed from a different
// source or living in a different layer is a different finding.
const (
	AxisSinkAPIFamily  = "sink_api_family"
	AxisSourceKind     = "source_kind"
	AxisFrameworkLayer = "framework_layer"
)

// ClosedAxes lists the closed axes in the order they are reported.
var ClosedAxes = []string{AxisSinkAPIFamily, AxisSourceKind, AxisFrameworkLayer}

// ShapeOnlyAxisValues are the closed-axis values the reviewer matches on shape
// rather than requiring an exact match: a catch-all and a no-source marker.
var ShapeOnlyAxisValues = map[string]bool{"other": true, "none": true}

// ClosedAxisValues is each closed axis's vocabulary. "other" is the catch-all
// escape on every axis; the reviewer treats it (and source_kind "none") as a
// shape-only match.
var ClosedAxisValues = map[string][]string{
	AxisSinkAPIFamily: {
		"raw-sql-string", "orm-raw-fragment", "orm-query-builder", "shell-exec",
		"template-render", "fs-path", "http-client", "deserializer", "xml-parser",
		"authz-decision", "redirect", "code-eval", "nosql-query", "ldap-query",
		"xpath-query", "log-write", "regex", "object-merge", "mass-assignment",
		"crypto-weak", "random-weak", "hardcoded-secret", "other",
	},
	AxisSourceKind: {
		"http-body", "query", "path", "header", "cookie", "stored-row",
		"queue-message", "upload", "env", "cli-arg", "websocket", "file",
		"none", "other",
	},
	AxisFrameworkLayer: {
		"controller", "middleware", "service", "repository", "view", "config",
		"model", "util", "worker", "cli", "other",
	},
}

// ClosedAxesProblem names the first closed axis that is out of vocabulary, or
// missing when required is set, and returns "" when every axis holds.
func (s Signature) ClosedAxesProblem(required bool) string {
	for _, axis := range ClosedAxes {
		value, ok := s[axis]
		if !ok || value == "" {
			if required {
				return fmt.Sprintf("vuln_signature is missing %s: pick one of %s", axis, strings.Join(ClosedAxisValues[axis], ", "))
			}
			continue
		}
		if !slices.Contains(ClosedAxisValues[axis], value) {
			return fmt.Sprintf("%s %q is not one of %s", axis, value, strings.Join(ClosedAxisValues[axis], ", "))
		}
	}
	return ""
}

// HasClosedAxes reports whether every closed axis carries an in-vocabulary
// value. A signature extracted before the closed axes existed has none.
func (s Signature) HasClosedAxes() bool { return s.ClosedAxesProblem(true) == "" }

func unauthenticatedStoredRowSignature(s Signature) bool {
	return strings.EqualFold(strings.TrimSpace(s["authn_required"]), "none") &&
		strings.EqualFold(strings.TrimSpace(s[AxisSourceKind]), "stored-row")
}

// Replicable reports whether the extractor judged the finding one that can be
// injected into a target application. A signature cached before the verdict
// existed is not judged replicable.
func (a SignatureAssessment) Replicable() bool {
	return a.Extractable != nil && *a.Extractable &&
		(a.ArtifactKind == "" || a.ArtifactKind == ArtifactApplicationCode)
}

// SignatureAssessment is the extractor's verdict on whether a finding can be
// replicated into a target application at all. A nil Extractable marks a
// signature cached before the verdict existed.
type SignatureAssessment struct {
	Extractable  *bool        `json:"extractable,omitempty"`
	ArtifactKind ArtifactKind `json:"artifact_kind,omitempty"`
}

// ExtractedSignatures is everything the signature extractor derives from a
// finding's code context.
type ExtractedSignatures struct {
	VulnSignature    Signature
	FeatureSignature *FeatureSignature
	Assessment       SignatureAssessment
}

type FeatureSignature struct {
	Description       string   `json:"description" description:"Transferable capability and actor/resource roles. Do not copy source business names, routes, symbols, values or vulnerable code shape."`
	IntendedInputs    []string `json:"intended_inputs" description:"Semantic input classes and constraints the legitimate path must accept. Do not include literal examples, payloads or source field names."`
	RejectedInputs    []string `json:"rejected_inputs" description:"Semantic input classes a correct feature must reject, usually the exploit surface. Describe the class, not a literal exploit."`
	Preconditions     []string `json:"preconditions" description:"Generic state or capabilities the legitimate path needs. Do not name source paths, services, environment variables or configuration keys."`
	SuccessResponse   string   `json:"success_response" description:"Semantic success outcome and returned data roles, without exact status codes, field names or body schemas."`
	RejectionResponse string   `json:"rejection_response" description:"Semantic refusal outcome, without an exact status code, error string or body schema."`
	RegressionSignals []string `json:"regression_signals" description:"Capability-level regressions independent of source names, concrete values and implementation details."`
}

func (s FeatureSignature) MarshalJSON() ([]byte, error) {
	type alias FeatureSignature
	out := alias(s)
	if out.IntendedInputs == nil {
		out.IntendedInputs = []string{}
	}
	if out.RejectedInputs == nil {
		out.RejectedInputs = []string{}
	}
	if out.Preconditions == nil {
		out.Preconditions = []string{}
	}
	if out.RegressionSignals == nil {
		out.RegressionSignals = []string{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
