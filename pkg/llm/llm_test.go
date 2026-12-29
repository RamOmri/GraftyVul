package llm

import (
	"testing"

	"github.com/stretchr/testify/require"

	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/agent/registry"
)

// setOnly clears every variable of this package and sets those in values.
func setOnly(t *testing.T, values map[string]string) {
	t.Helper()
	for _, name := range []string{
		BackendEnv, OpenRouterModelsEnv, CompatBaseURLEnv, CompatModelEnv,
		openRouterKeyEnv, fireworksKeyEnv, compatKeyEnv, compatMaxTokensEnv,
	} {
		t.Setenv(name, values[name])
	}
}

func TestSelectedBackend(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		want    core.ProviderID
		wantErr string
	}{
		{name: "nothing set", want: core.ProviderFireworks},
		{name: "a named backend", env: map[string]string{BackendEnv: " OpenRouter "}, want: core.ProviderOpenRouter},
		{name: "auto takes the first with credentials", env: map[string]string{BackendEnv: "auto", fireworksKeyEnv: "k", openRouterKeyEnv: "k"}, want: core.ProviderFireworks},
		{name: "auto skips a backend without credentials", env: map[string]string{BackendEnv: "auto", openRouterKeyEnv: "k"}, want: core.ProviderOpenRouter},
		{name: "auto needs both compat variables", env: map[string]string{BackendEnv: "auto", CompatBaseURLEnv: "http://localhost"}, wantErr: "LLM_COMPAT_BASE_URL and LLM_COMPAT_MODEL"},
		{name: "the removed anthropic backend", env: map[string]string{BackendEnv: "anthropic"}, wantErr: `LLM_BACKEND is "anthropic". It must be fireworks, openrouter, compat or auto`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setOnly(t, tt.env)

			got, err := SelectedBackend()

			require.Equal(t, tt.want, got)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestRegisterNamesTheMissingVariable(t *testing.T) {
	setOnly(t, nil)
	for id, want := range map[core.ProviderID]string{
		core.ProviderOpenRouter: "the openrouter backend needs OPENROUTER_API_KEY",
		core.ProviderFireworks:  "the fireworks backend needs FIREWORKS_API_KEY",
		core.ProviderCompat:     "the compat backend needs LLM_COMPAT_BASE_URL and LLM_COMPAT_MODEL",
		"anthropic":             `there is no backend called "anthropic"`,
	} {
		models := registry.New()
		require.EqualError(t, Register(models, id), want)
		require.Empty(t, models.Catalog())
	}
}

func TestRegisterDefaultServesUnknownModels(t *testing.T) {
	setOnly(t, map[string]string{
		openRouterKeyEnv: "k", fireworksKeyEnv: "k", CompatBaseURLEnv: "http://localhost", CompatModelEnv: "local/coder",
	})
	for id, want := range map[core.ProviderID]string{
		core.ProviderOpenRouter: "z-ai/glm-5.3",
		core.ProviderFireworks:  "accounts/fireworks/models/glm-5p3",
		core.ProviderCompat:     "local/coder",
	} {
		models := registry.New()
		require.NoError(t, RegisterDefault(models, id))
		provider, model, err := models.Resolve("unknown")
		require.NoError(t, err)
		require.Equal(t, id, provider.Name())
		require.Equal(t, want, model.WireID)
	}

	models := registry.New()
	require.NoError(t, RegisterDefault(models, core.ProviderFireworks))
	_, model, err := models.Resolve(core.ModelGLM53)
	require.NoError(t, err)
	require.Equal(t, "accounts/fireworks/models/glm-5p3", model.WireID)
	_, model, err = models.Resolve("glm-5.3-flash")
	require.NoError(t, err)
	require.Equal(t, "accounts/fireworks/models/glm-5p3-flash", model.WireID)
}

func TestOpenRouterModels(t *testing.T) {
	tests := []struct {
		name    string
		models  string
		want    []core.ModelInfo
		wantErr string
	}{
		{
			name: "the default",
			want: []core.ModelInfo{{
				Neutral: "z-ai/glm-5.3", WireID: "z-ai/glm-5.3", ContextWindow: 1_048_576, MaxOutput: 32_768, DefaultMaxTokens: 8_192,
				Pricing: core.Pricing{Input: 0.07, Output: 1.40, CacheRead: 0.07, CacheWrite: 0.07},
			}},
		},
		{
			name:   "a short and a full entry",
			models: `[{"id":"a/b","in":1,"out":2},{"id":"c/d","in":1,"out":2,"cache_read":0,"context_window":9000,"max_output":4000}]`,
			want: []core.ModelInfo{
				{
					Neutral: "a/b", WireID: "a/b", ContextWindow: 128_000, MaxOutput: 16_384, DefaultMaxTokens: 8_192,
					Pricing: core.Pricing{Input: 1, Output: 2, CacheRead: 1, CacheWrite: 1},
				},
				{
					Neutral: "c/d", WireID: "c/d", ContextWindow: 9000, MaxOutput: 4000, DefaultMaxTokens: 4000,
					Pricing: core.Pricing{Input: 1, Output: 2, CacheWrite: 1},
				},
			},
		},
		{name: "no JSON", models: "a/b", wantErr: "GRAFTYVUL_OPENROUTER_MODELS: "},
		{name: "an empty list", models: "[]", wantErr: "GRAFTYVUL_OPENROUTER_MODELS holds no model"},
		{name: "an entry without an id", models: `[{"id":"a/b"},{"in":1}]`, wantErr: "entry 2 has no id"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setOnly(t, map[string]string{OpenRouterModelsEnv: tt.models})

			got, err := openRouterModels()
			first, firstErr := DefaultOpenRouterModel()

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				require.Equal(t, err, firstErr)
				return
			}
			require.NoError(t, err)
			require.NoError(t, firstErr)
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.want[0].Neutral, first)
		})
	}
}

func TestCompatModel(t *testing.T) {
	setOnly(t, map[string]string{CompatModelEnv: "local/coder"})
	got, err := compatModels()
	require.NoError(t, err)
	require.Equal(t, []core.ModelInfo{{
		Neutral: "local/coder", WireID: "local/coder", ContextWindow: 128_000, MaxOutput: 8_192, DefaultMaxTokens: 4_096,
	}}, got)

	t.Setenv(compatMaxTokensEnv, "32000")
	got, err = compatModels()
	require.NoError(t, err)
	require.Equal(t, 32_000, got[0].MaxOutput)
	require.Equal(t, 32_000, got[0].DefaultMaxTokens)

	for _, wrong := range []string{"many", "0", "-5"} {
		t.Setenv(compatMaxTokensEnv, wrong)
		_, err = compatModels()
		require.ErrorContains(t, err, "LLM_COMPAT_MAX_TOKENS", wrong)
	}
}

func TestEveryModelCanBeRegistered(t *testing.T) {
	setOnly(t, map[string]string{
		openRouterKeyEnv: "k", fireworksKeyEnv: "k", CompatBaseURLEnv: "http://localhost", CompatModelEnv: "local/coder",
	})
	models := registry.New()
	for _, candidate := range backends {
		require.NoError(t, Register(models, candidate.id))
	}
	for _, model := range models.Catalog() {
		require.LessOrEqual(t, model.DefaultMaxTokens, model.MaxOutput, model.Neutral)
		require.Less(t, model.MaxOutput, model.ContextWindow, model.Neutral)
	}
}
