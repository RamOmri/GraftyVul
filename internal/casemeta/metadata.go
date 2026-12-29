// Package casemeta defines graftyvul_metadata.json, the generator record that
// ships beside every generated benchmark case, and the allowlist that keeps
// customer identifiers out of it.
//
// The record is public once a case merges, so it is built field by field from
// typed values. Nothing reaches it by copying a map: a deployment id, a raw
// finding id, reviewer prose or an object-store key never survives Sanitize.
package casemeta

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
)

// FileName is the name of the record inside a case directory.
const FileName = "graftyvul_metadata.json"

// Injection modes. DefaultInjectionMode is the mode of every case generated
// before injection modes were recorded: the injector added a new feature
// carrying the bug. InjectionModeSeam edits an existing handler in place.
const (
	DefaultInjectionMode = "feature"
	InjectionModeFeature = "feature"
	InjectionModeSeam    = "seam"
)

const findingKeySalt = "graftyvul-finding:"

// CaseMetadata is the allowlisted content of graftyvul_metadata.json.
type CaseMetadata struct {
	Status           string `json:"status"`
	GraftyVulVersion string `json:"graftyvul_version,omitempty"`
	TargetRepo       string `json:"target_repo"`
	FindingKey       string `json:"finding_key,omitempty"`
	RequestedCWE     string `json:"requested_cwe,omitempty"`
	RealisedCWE      string `json:"realised_cwe,omitempty"`
	InjectionMode    string `json:"injection_mode"`

	VulnSignature         map[string]string      `json:"vuln_signature,omitempty"`
	FeatureSignature      *FeatureSignature      `json:"feature_signature,omitempty"`
	StructuredDescription *StructuredDescription `json:"structured_description,omitempty"`
	NetworkTopology       json.RawMessage        `json:"network_topology,omitempty"`
	// Exposure is the exposure generation labelled the case with, reconciled
	// from NetworkTopology and the repository's deployment. Create-PR refuses
	// a case whose published graph reconciles a different one.
	Exposure       string          `json:"exposure,omitempty"`
	TestAssertions *TestAssertions `json:"test_assertions,omitempty"`

	Usage        Usage         `json:"usage"`
	FailureModes *FailureModes `json:"failure_modes,omitempty"`
	GateOutcomes []GateOutcome `json:"gate_outcomes,omitempty"`
	Provenance   *Provenance   `json:"provenance,omitempty"`
}

// FeatureSignature is the legitimate-feature contract the case's tests hold a
// fix to. Its fields mirror benchmarkgen.FeatureSignature so either converts to
// the other.
type FeatureSignature struct {
	Description       string   `json:"description"`
	IntendedInputs    []string `json:"intended_inputs"`
	RejectedInputs    []string `json:"rejected_inputs"`
	Preconditions     []string `json:"preconditions"`
	SuccessResponse   string   `json:"success_response"`
	RejectionResponse string   `json:"rejection_response"`
	RegressionSignals []string `json:"regression_signals"`
}

// TestAssertions counts the checks the test writer's own content makes in
// test.sh. It mirrors benchmarkgen.AssertionCounts.
type TestAssertions struct {
	Positive        int `json:"positive"`
	NegativeControl int `json:"negative_control"`
	Rejected        int `json:"rejected"`
}

// StructuredDescription mirrors benchmarkgen.StructuredDescription.
type StructuredDescription struct {
	Feature       string `json:"feature"`
	VulnSink      string `json:"vuln_sink"`
	VulnMechanism string `json:"vuln_mechanism"`
}

// Usage is what generating the case cost. A zero value means not recorded.
type Usage struct {
	InjectionCostUSD         float64 `json:"injection_cost_usd,omitempty"`
	InjectionDurationSeconds float64 `json:"injection_duration_seconds,omitempty"`
	GenerationCostUSD        float64 `json:"generation_cost_usd,omitempty"`
	GenerationTokens         *Tokens `json:"generation_tokens,omitempty"`
}

// Tokens is the model usage of the benchmark-generation stage.
type Tokens struct {
	Input      int64 `json:"input"`
	Output     int64 `json:"output"`
	CacheRead  int64 `json:"cache_read"`
	CacheWrite int64 `json:"cache_write"`
	Thinking   int64 `json:"thinking"`
	Total      int64 `json:"total"`
}

// FailureModes counts the injection attempts each injection gate rejected.
type FailureModes struct {
	FeatureTests      int `json:"feature_tests,omitempty"`
	ExploitWriter     int `json:"exploit_writer"`
	Review            int `json:"review"`
	FeatureValidation int `json:"feature_validation"`
	Total             int `json:"total"`
}

// Provenance pins what produced the case. Empty fields were not available to
// the run that wrote the record; they are omitted, never guessed.
type Provenance struct {
	GeneratorCommit    string                     `json:"generator_commit,omitempty"`
	Agents             map[string]AgentProvenance `json:"agents,omitempty"`
	PromptSHA256       string                     `json:"prompt_sha256,omitempty"`
	HarnessImageDigest string                     `json:"harness_image_digest,omitempty"`
	TargetRepoSHA      string                     `json:"target_repo_sha,omitempty"`
	PatchSHA256        string                     `json:"patch_sha256,omitempty"`
}

// AgentProvenance is the model configuration one agent ran with.
type AgentProvenance struct {
	Model       string   `json:"model"`
	Temperature *float64 `json:"temperature,omitempty"`
	Thinking    *bool    `json:"thinking,omitempty"`
}

// deniedSignatureAxes are vuln_signature keys that carry free prose about the
// source finding rather than a closed-vocabulary axis value.
var deniedSignatureAxes = map[string]struct{}{"notes": {}}

// FindingKey is the stable, non-reversible identifier a case records in place
// of the production finding id it was generated from.
func FindingKey(findingID string) string {
	id := strings.TrimSpace(findingID)
	if id == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(findingKeySalt + id))
	return hex.EncodeToString(sum[:])[:16]
}

// SHA256 is the hex sha256 of s, the digest form provenance fields record.
func SHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// NormalizeCWE reduces "CWE-89", "89" or 89 to "89". Anything else is "".
func NormalizeCWE(v any) string {
	var s string
	switch t := v.(type) {
	case string:
		s = t
	case float64:
		s = strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		s = strconv.Itoa(t)
	case json.Number:
		s = t.String()
	default:
		return ""
	}
	s = strings.TrimSpace(s)
	if len(s) >= 4 && strings.EqualFold(s[:4], "CWE-") {
		s = strings.TrimSpace(s[4:])
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// SignatureAxes keeps the string-valued axes of a vulnerability signature and
// drops the free-prose ones.
func SignatureAxes(sig map[string]any) map[string]string {
	out := map[string]string{}
	for k, v := range sig {
		if _, denied := deniedSignatureAxes[k]; denied {
			continue
		}
		s, ok := v.(string)
		if !ok || strings.TrimSpace(s) == "" {
			continue
		}
		out[k] = s
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// stored is every shape graftyvul_metadata.json has been written in: the
// allowlisted record and the raw injection-result dump that preceded it.
type stored struct {
	Status           string          `json:"status"`
	GraftyVulVersion string          `json:"graftyvul_version"`
	TargetRepo       string          `json:"target_repo"`
	FindingKey       string          `json:"finding_key"`
	FindingID        string          `json:"finding_id"`
	FindingIDCamel   string          `json:"findingId"`
	RequestedCWE     any             `json:"requested_cwe"`
	RealisedCWE      any             `json:"realised_cwe"`
	CWE              json.RawMessage `json:"cwe"`
	InjectionMode    string          `json:"injection_mode"`

	VulnSignature         map[string]any         `json:"vuln_signature"`
	FeatureSignature      *FeatureSignature      `json:"feature_signature"`
	StructuredDescription *StructuredDescription `json:"structured_description"`
	NetworkTopology       json.RawMessage        `json:"network_topology"`
	Exposure              string                 `json:"exposure"`
	TestAssertions        *TestAssertions        `json:"test_assertions"`

	Usage        *Usage        `json:"usage"`
	FailureModes *FailureModes `json:"failure_modes"`
	GateOutcomes []GateOutcome `json:"gate_outcomes"`
	Provenance   *Provenance   `json:"provenance"`

	TotalCost        float64 `json:"total_cost"`
	Duration         float64 `json:"duration"`
	TotalCostUSD     float64 `json:"total_cost_usd"`
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	CacheReadTokens  int64   `json:"cache_read_tokens"`
	CacheWriteTokens int64   `json:"cache_write_tokens"`
	ThinkingTokens   int64   `json:"thinking_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
}

// Sanitize re-reads any recorded graftyvul_metadata.json through the allowlist.
// A legacy raw finding id becomes its FindingKey; every key the allowlist does
// not name is dropped.
func Sanitize(raw []byte) (CaseMetadata, error) {
	var in stored
	if err := json.Unmarshal(raw, &in); err != nil {
		return CaseMetadata{}, err
	}

	out := CaseMetadata{
		Status:                in.Status,
		GraftyVulVersion:      in.GraftyVulVersion,
		TargetRepo:            in.TargetRepo,
		FindingKey:            in.FindingKey,
		RequestedCWE:          NormalizeCWE(in.RequestedCWE),
		RealisedCWE:           NormalizeCWE(in.RealisedCWE),
		InjectionMode:         in.InjectionMode,
		VulnSignature:         SignatureAxes(in.VulnSignature),
		FeatureSignature:      in.FeatureSignature,
		StructuredDescription: in.StructuredDescription,
		NetworkTopology:       Topology(in.NetworkTopology),
		Exposure:              in.Exposure,
		TestAssertions:        in.TestAssertions,
		FailureModes:          in.FailureModes,
		GateOutcomes:          in.GateOutcomes,
		Provenance:            in.Provenance,
	}

	if out.FindingKey == "" {
		out.FindingKey = FindingKey(firstNonEmpty(in.FindingID, in.FindingIDCamel))
	}
	if out.RequestedCWE == "" {
		out.RequestedCWE = cweFromRaw(in.CWE)
	}
	if out.InjectionMode == "" {
		out.InjectionMode = DefaultInjectionMode
	}

	if in.Usage != nil {
		out.Usage = *in.Usage
	} else {
		out.Usage = legacyUsage(in)
	}

	return out, nil
}

// Topology normalises a recorded network topology to compact JSON. An absent
// or null value is nil, so the record omits the key rather than declaring a
// null topology.
func Topology(raw json.RawMessage) json.RawMessage {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return raw
	}
	return compact.Bytes()
}

// Encode renders the record as the corpus stores it.
func (m CaseMetadata) Encode() ([]byte, error) {
	body, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(body, '\n'), nil
}

func legacyUsage(in stored) Usage {
	u := Usage{
		InjectionCostUSD:         in.TotalCost,
		InjectionDurationSeconds: in.Duration,
		GenerationCostUSD:        in.TotalCostUSD,
	}
	tokens := Tokens{
		Input:      in.InputTokens,
		Output:     in.OutputTokens,
		CacheRead:  in.CacheReadTokens,
		CacheWrite: in.CacheWriteTokens,
		Thinking:   in.ThinkingTokens,
		Total:      in.TotalTokens,
	}
	if tokens != (Tokens{}) {
		u.GenerationTokens = &tokens
	}
	return u
}

func cweFromRaw(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return ""
	}
	return NormalizeCWE(v)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
