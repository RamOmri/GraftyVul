package casepipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	injagents "graftyvul/internal/agents/vulninjection"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/logger"
)

type signatureStore interface {
	GetText(ctx context.Context, key string) (string, error)
	PutText(ctx context.Context, key, contentType, body string) error
}

type Signatures struct {
	blobs signatureStore
	deps  injagents.PlanningDeps
	model core.ModelID
}

// NewSignaturesWithStore binds signature caching to a workflow artifact store.
func NewSignaturesWithStore(blobs signatureStore, deps injagents.PlanningDeps) *Signatures {
	return &Signatures{blobs: blobs, deps: deps}
}

// WithModel runs the extractor on model instead of its default, so it matches the run's other agents.
func (s *Signatures) WithModel(model core.ModelID) *Signatures {
	s.model = model
	return s
}

const featureSignatureContractVersion = 1

type cachedSignatures struct {
	VulnSignature           injagents.Signature         `json:"vuln_signature"`
	FeatureSignature        *injagents.FeatureSignature `json:"feature_signature"`
	FeatureSignatureVersion int                         `json:"feature_signature_version,omitempty"`
	injagents.SignatureAssessment
	ContextDigest string `json:"context_digest,omitempty"`
	Model         string `json:"model,omitempty"`
}

// usableFor reports whether a cached entry can stand in for a fresh
// extraction. An entry cached before the extractor reported its
// extractable/artifact_kind verdict is a miss, so the feasibility gate never
// runs on a signature it cannot judge. A replicable entry is also a miss when
// it predates the closed axes or current feature contract. This rule ensures
// that downstream agents always receive the current contract.
func (c cachedSignatures) usableFor(digest string) bool {
	if c.Extractable == nil {
		return false
	}
	if c.Replicable() && !c.VulnSignature.HasClosedAxes() {
		return false
	}
	if c.Replicable() && c.FeatureSignatureVersion != featureSignatureContractVersion {
		return false
	}
	if c.ContextDigest == "" || digest == "" {
		return true
	}
	return c.ContextDigest == digest
}

func contextDigest(codeContext []byte) string {
	if len(codeContext) == 0 {
		return ""
	}
	sum := sha256.Sum256(codeContext)
	return hex.EncodeToString(sum[:])
}

func digestPrefix(digest string) string {
	const width = 12
	if len(digest) <= width {
		return digest
	}
	return digest[:width]
}

func SignatureKey(deploymentID, findingID string) string {
	return fmt.Sprintf("vuln-injection/signatures/%s_%s.json", deploymentID, findingID)
}

func (s *Signatures) Extract(ctx context.Context, deploymentID, findingID string, codeContext []byte) (injagents.ExtractedSignatures, *core.RunResult, error) {
	log := logger.L(ctx)
	cacheable := deploymentID != "" && findingID != ""
	key := SignatureKey(deploymentID, findingID)

	digest := contextDigest(codeContext)
	if cacheable {
		if cached, ok := s.load(ctx, key); ok {
			switch {
			case cached.Extractable == nil:
				log.Info("re-extracting signatures cached before the feasibility verdict existed",
					logger.String("key", key))
			case cached.Replicable() && !cached.VulnSignature.HasClosedAxes():
				log.Info("re-extracting signatures cached before the closed axes existed",
					logger.String("key", key))
			case cached.Replicable() && cached.FeatureSignatureVersion != featureSignatureContractVersion:
				log.Info("re-extracting signatures cached with an outdated feature signature contract",
					logger.String("key", key),
					logger.Int("cached_version", cached.FeatureSignatureVersion),
					logger.Int("current_version", featureSignatureContractVersion))
			case !cached.usableFor(digest):
				log.Warn("discarding signatures extracted from a superseded code context",
					logger.String("key", key),
					logger.String("cached_context", digestPrefix(cached.ContextDigest)),
					logger.String("current_context", digestPrefix(digest)))
			case s.model != "" && cached.Model != string(s.model):
				log.Info("re-extracting signatures cached from another model",
					logger.String("key", key),
					logger.String("cached_model", cached.Model),
					logger.String("model", string(s.model)))
			default:
				log.Info("signature cache hit", logger.String("key", key))
				return injagents.ExtractedSignatures{
					VulnSignature:    cached.VulnSignature,
					FeatureSignature: cached.FeatureSignature,
					Assessment:       cached.SignatureAssessment,
				}, nil, nil
			}
		}
	}

	parsed, err := injagents.ParseCodeContext(codeContext)
	if err != nil {
		return injagents.ExtractedSignatures{}, nil, err
	}

	extracted, run, err := injagents.RunSignatureExtractor(ctx, s.deps, injagents.SignatureExtractorInput{CodeContext: parsed, Model: s.model})
	if err != nil {
		return injagents.ExtractedSignatures{}, run, err
	}
	if run != nil {
		log.Info("signatures extracted",
			logger.Any("signature_extractor_cost_usd", run.CostUSD),
			logger.Int("signature_axes", len(extracted.VulnSignature)),
			logger.String("artifact_kind", string(extracted.Assessment.ArtifactKind)))
	}

	if cacheable {
		if err := s.save(ctx, key, cachedSignatures{
			VulnSignature:           extracted.VulnSignature,
			FeatureSignature:        extracted.FeatureSignature,
			FeatureSignatureVersion: featureSignatureContractVersion,
			SignatureAssessment:     extracted.Assessment,
			ContextDigest:           digest,
			Model:                   string(s.model),
		}); err != nil {
			log.Warn("could not cache the extracted signatures", logger.Err(err))
		}
	}
	return extracted, run, nil
}

func (s *Signatures) load(ctx context.Context, key string) (cachedSignatures, bool) {
	body, err := s.blobs.GetText(ctx, key)
	if err != nil {
		return cachedSignatures{}, false
	}
	var cached cachedSignatures
	if err := json.Unmarshal([]byte(body), &cached); err != nil {
		return cachedSignatures{}, false
	}
	if len(cached.VulnSignature) == 0 {
		return cachedSignatures{}, false
	}
	return cached, true
}

func (s *Signatures) save(ctx context.Context, key string, cached cachedSignatures) error {
	body, err := json.Marshal(cached)
	if err != nil {
		return err
	}
	return s.blobs.PutText(ctx, key, "application/json", string(body))
}
