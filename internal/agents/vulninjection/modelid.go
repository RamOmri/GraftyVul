package vulninjection

import (
	"graftyvul/internal/agents/modelalias"
	"graftyvul/pkg/agent/core"
)

func ResolveModelID(model string) (core.ModelID, error) {
	return modelalias.Resolve(model, DefaultModel)
}
