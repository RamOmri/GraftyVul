package modelalias

import (
	"errors"
	"fmt"
	"strings"

	"graftyvul/pkg/agent/core"
)

var ErrUnknownModel = errors.New("unknown model")

// Resolve maps a model id from a job config to a core.ModelID, returning
// fallback when the config leaves it empty. An unrecognised id is an error
// rather than a silent default, so a typo fails the job instead of quietly
// running it on another model.
//
// An id holding a slash names a gateway-routed model, for example
// "qwen/qwen3-coder-next" on OpenRouter, and passes through unchanged. The
// gateway's provider registers the row under that same string, so an id no
// provider serves still fails, at the registry rather than here.
func Resolve(model string, fallback core.ModelID) (core.ModelID, error) {
	if model == "" {
		return fallback, nil
	}
	if id := core.ModelID(model); id == core.ModelGLM53 || id == core.ModelGLM53Flash {
		return id, nil
	}
	if strings.Contains(model, "/") {
		return core.ModelID(model), nil
	}
	return "", fmt.Errorf("%w %q", ErrUnknownModel, model)
}
