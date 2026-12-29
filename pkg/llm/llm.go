// Package llm connects the agents to the model endpoint that the environment
// selects.
package llm

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"strings"

	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/agent/messages"
	"graftyvul/pkg/agent/registry"
)

const (
	BackendEnv          = "LLM_BACKEND"
	OpenRouterModelsEnv = "GRAFTYVUL_OPENROUTER_MODELS"
	CompatBaseURLEnv    = "LLM_COMPAT_BASE_URL"
	CompatModelEnv      = "LLM_COMPAT_MODEL"

	openRouterKeyEnv   = "OPENROUTER_API_KEY"
	fireworksKeyEnv    = "FIREWORKS_API_KEY"
	compatKeyEnv       = "LLM_COMPAT_API_KEY"
	compatMaxTokensEnv = "LLM_COMPAT_MAX_TOKENS"

	// automatic selects the first backend whose variables are set.
	automatic = "auto"
)

// backend is one way to reach models.
type backend struct {
	id core.ProviderID

	// needs names the variables that the backend cannot run without.
	needs string
	ready func() bool

	endpoint func() messages.Endpoint

	// models returns the served models. The first one is the default.
	models func() ([]core.ModelInfo, error)
}

// backends holds every backend in the order in which LLM_BACKEND=auto tries
// them.
var backends = []backend{
	{
		id:    core.ProviderFireworks,
		needs: fireworksKeyEnv,
		ready: func() bool { return setting(fireworksKeyEnv) != "" },
		endpoint: func() messages.Endpoint {
			return messages.Endpoint{BaseURL: "https://api.fireworks.ai/inference", APIKey: setting(fireworksKeyEnv)}
		},
		models: fireworksModels,
	},
	{
		id:    core.ProviderOpenRouter,
		needs: openRouterKeyEnv,
		ready: func() bool { return setting(openRouterKeyEnv) != "" },
		endpoint: func() messages.Endpoint {
			return messages.Endpoint{BaseURL: "https://openrouter.ai/api", Token: setting(openRouterKeyEnv)}
		},
		models: openRouterModels,
	},
	{
		id:    core.ProviderCompat,
		needs: CompatBaseURLEnv + " and " + CompatModelEnv,
		ready: func() bool { return setting(CompatBaseURLEnv) != "" && setting(CompatModelEnv) != "" },
		endpoint: func() messages.Endpoint {
			return messages.Endpoint{BaseURL: setting(CompatBaseURLEnv), APIKey: setting(compatKeyEnv)}
		},
		models: compatModels,
	},
}

func setting(name string) string { return strings.TrimSpace(os.Getenv(name)) }

// SelectedBackend returns the backend that LLM_BACKEND names. The default is
// Fireworks.
func SelectedBackend() (core.ProviderID, error) {
	name := cmp.Or(strings.ToLower(setting(BackendEnv)), string(core.ProviderFireworks))
	var known, needs []string
	for _, candidate := range backends {
		if name == string(candidate.id) || name == automatic && candidate.ready() {
			return candidate.id, nil
		}
		known = append(known, string(candidate.id))
		needs = append(needs, candidate.needs)
	}
	if name == automatic {
		return "", fmt.Errorf("%s is %s, and the credentials of no backend are set. Set %s", BackendEnv, automatic, strings.Join(needs, ", or "))
	}
	return "", fmt.Errorf("%s is %q. It must be %s or %s", BackendEnv, name, strings.Join(known, ", "), automatic)
}

// Register makes registered serve the models of the backend called id. The
// error names the variables that are not set.
func Register(registered *registry.Registry, id core.ProviderID) error {
	index := slices.IndexFunc(backends, func(candidate backend) bool { return candidate.id == id })
	if index < 0 {
		return fmt.Errorf("there is no backend called %q", id)
	}
	selected := backends[index]
	if !selected.ready() {
		return fmt.Errorf("the %s backend needs %s", id, selected.needs)
	}
	served, err := selected.models()
	if err != nil {
		return err
	}
	endpoint := selected.endpoint()
	endpoint.Provider = id
	if err := registered.Register(messages.New(endpoint)); err != nil {
		return err
	}
	for _, model := range served {
		model.Provider = id
		if err := registered.RegisterModel(model); err != nil {
			return err
		}
	}
	return nil
}

// RegisterDefault registers the backend called id, and serves each unknown
// model with the default model of that backend.
func RegisterDefault(registered *registry.Registry, id core.ProviderID) error {
	if err := Register(registered, id); err != nil {
		return err
	}
	registered.ServeUnknownWith(registered.Catalog()[0].Neutral)
	return nil
}

// DefaultOpenRouterModel returns the model that OpenRouter runs use when the
// configuration names none.
func DefaultOpenRouterModel() (core.ModelID, error) {
	served, err := openRouterModels()
	if err != nil {
		return "", err
	}
	return served[0].Neutral, nil
}
