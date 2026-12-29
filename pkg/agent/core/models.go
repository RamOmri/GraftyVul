package core

// ModelID names a model independently of the endpoint that serves it.
type ModelID string

const (
	ModelGLM53      ModelID = "glm-5.3"
	ModelGLM53Flash ModelID = "glm-5.3-flash"
)

const tokensPerMillion = 1e6

// Pricing holds rates in US dollars per million tokens.
type Pricing struct {
	Input      float64
	Output     float64
	CacheRead  float64
	CacheWrite float64
}

// Cost returns the price of usage in US dollars.
func (p Pricing) Cost(usage Usage) float64 {
	cost := float64(usage.InputTokens)*p.Input +
		float64(usage.OutputTokens)*p.Output +
		float64(usage.CacheReadTokens)*p.CacheRead +
		float64(usage.CacheWriteTokens)*p.CacheWrite
	return cost / tokensPerMillion
}

// ModelInfo describes a model as one endpoint serves it.
type ModelInfo struct {
	Neutral  ModelID
	Provider ProviderID

	// WireID is the model name in the endpoint's requests.
	WireID string

	ContextWindow    int
	MaxOutput        int
	DefaultMaxTokens int
	Pricing          Pricing
}
