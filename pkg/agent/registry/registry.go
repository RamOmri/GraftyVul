// Package registry maps model names to the endpoints that serve them.
package registry

import (
	"fmt"
	"slices"
	"sync"

	"graftyvul/pkg/agent/core"
)

// Default is the registry of the process.
var Default = New()

// Registry holds providers and the models they serve. It is safe for
// concurrent use.
type Registry struct {
	mu        sync.RWMutex
	providers map[core.ProviderID]core.Provider
	models    []core.ModelInfo
	fallback  core.ModelID
}

func New() *Registry {
	return &Registry{providers: map[core.ProviderID]core.Provider{}}
}

func (r *Registry) Register(provider core.Provider) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.providers[provider.Name()]; ok {
		return fmt.Errorf("provider %s is already registered", provider.Name())
	}
	r.providers[provider.Name()] = provider
	return nil
}

func (r *Registry) RegisterModel(model core.ModelInfo) error {
	if model.Neutral == "" || model.WireID == "" || model.Provider == "" {
		return fmt.Errorf("model %q needs a name, a wire id and a provider", model.Neutral)
	}
	if model.MaxOutput <= 0 || model.DefaultMaxTokens <= 0 || model.ContextWindow <= 0 {
		return fmt.Errorf("model %q needs a context window, a maximum output and a default output size", model.Neutral)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if slices.ContainsFunc(r.models, func(present core.ModelInfo) bool { return present.Neutral == model.Neutral }) {
		return fmt.Errorf("model %q is already registered", model.Neutral)
	}
	r.models = append(r.models, model)
	return nil
}

// ServeUnknownWith makes Resolve return model for each name that no endpoint
// serves.
func (r *Registry) ServeUnknownWith(model core.ModelID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fallback = model
}

// Resolve returns the model called name and the provider that serves it.
func (r *Registry) Resolve(name core.ModelID) (core.Provider, core.ModelInfo, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	model, ok := r.find(name)
	if !ok && r.fallback != "" {
		model, ok = r.find(r.fallback)
	}
	if !ok {
		return nil, core.ModelInfo{}, fmt.Errorf("%w: %s", core.ErrUnknownModel, name)
	}
	return r.providers[model.Provider], model, nil
}

// Knows reports whether an endpoint serves the model called name.
func (r *Registry) Knows(name core.ModelID) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.find(name)
	return ok
}

func (r *Registry) Provider(id core.ProviderID) (core.Provider, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	provider, ok := r.providers[id]
	return provider, ok
}

// Catalog returns every model whose provider is registered.
func (r *Registry) Catalog() []core.ModelInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.DeleteFunc(slices.Clone(r.models), func(model core.ModelInfo) bool {
		return r.providers[model.Provider] == nil
	})
}

func (r *Registry) find(name core.ModelID) (core.ModelInfo, bool) {
	index := slices.IndexFunc(r.models, func(model core.ModelInfo) bool {
		return model.Neutral == name && r.providers[model.Provider] != nil
	})
	if index < 0 {
		return core.ModelInfo{}, false
	}
	return r.models[index], true
}
