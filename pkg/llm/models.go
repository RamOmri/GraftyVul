package llm

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"graftyvul/pkg/agent/core"
)

const (
	otherContextWindow    = 128_000
	otherMaxOutput        = 16_384
	otherDefaultMaxTokens = 8_192

	compatMaxOutput = 8_192
)

// openRouterRow is one entry of GRAFTYVUL_OPENROUTER_MODELS. The rates are US
// dollars per million tokens.
type openRouterRow struct {
	ID            string   `json:"id"`
	Input         float64  `json:"in"`
	Output        float64  `json:"out"`
	CacheRead     *float64 `json:"cache_read"`
	ContextWindow int      `json:"context_window"`
	MaxOutput     int      `json:"max_output"`
}

// openRouterModels returns the models of GRAFTYVUL_OPENROUTER_MODELS, or GLM
// 5.3 when it is not set.
func openRouterModels() ([]core.ModelInfo, error) {
	rows := []openRouterRow{{
		ID: "z-ai/glm-5.3", Input: 0.07, Output: 1.40, CacheRead: new(0.07), ContextWindow: 1_048_576, MaxOutput: 32_768,
	}}
	if raw := setting(OpenRouterModelsEnv); raw != "" {
		rows = nil
		if err := json.Unmarshal([]byte(raw), &rows); err != nil {
			return nil, fmt.Errorf("%s: %w", OpenRouterModelsEnv, err)
		}
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%s holds no model", OpenRouterModelsEnv)
	}

	served := make([]core.ModelInfo, len(rows))
	for i, row := range rows {
		if row.ID == "" {
			return nil, fmt.Errorf("%s: entry %d has no id", OpenRouterModelsEnv, i+1)
		}
		maxOutput := cmp.Or(row.MaxOutput, otherMaxOutput)
		served[i] = core.ModelInfo{
			Neutral: core.ModelID(row.ID), WireID: row.ID,
			ContextWindow: cmp.Or(row.ContextWindow, otherContextWindow), MaxOutput: maxOutput,
			DefaultMaxTokens: min(otherDefaultMaxTokens, maxOutput),
			Pricing: core.Pricing{
				Input: row.Input, Output: row.Output,
				CacheRead: *cmp.Or(row.CacheRead, &row.Input), CacheWrite: row.Input,
			},
		}
	}
	return served, nil
}

// fireworksModels returns the Fireworks models. GLM 5.3 is the default.
func fireworksModels() ([]core.ModelInfo, error) {
	const contextWindow = 1_040_000
	return []core.ModelInfo{
		{
			Neutral: core.ModelGLM53, WireID: "accounts/fireworks/models/glm-5p3",
			ContextWindow: contextWindow, MaxOutput: otherMaxOutput, DefaultMaxTokens: otherDefaultMaxTokens,
			Pricing: core.Pricing{Input: 1.40, Output: 4.40, CacheRead: 0.26, CacheWrite: 1.40},
		},
		{
			Neutral: core.ModelGLM53Flash, WireID: "accounts/fireworks/models/glm-5p3-flash",
			ContextWindow: contextWindow, MaxOutput: otherMaxOutput, DefaultMaxTokens: otherDefaultMaxTokens,
			Pricing: core.Pricing{Input: 0.15, Output: 0.50, CacheRead: 0.03, CacheWrite: 0.15},
		},
	}, nil
}

// compatModels returns the model that LLM_COMPAT_MODEL names. Its rates are not
// known, so its runs cost nothing in the records and reach no cost limit.
func compatModels() ([]core.ModelInfo, error) {
	name := setting(CompatModelEnv)
	model := core.ModelInfo{
		Neutral: core.ModelID(name), WireID: name,
		ContextWindow: otherContextWindow, MaxOutput: compatMaxOutput, DefaultMaxTokens: compatMaxOutput / 2,
	}
	if raw := setting(compatMaxTokensEnv); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err == nil && limit <= 0 {
			err = errors.New("it must be above zero")
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", compatMaxTokensEnv, err)
		}
		model.MaxOutput, model.DefaultMaxTokens = limit, limit
	}
	return []core.ModelInfo{model}, nil
}
