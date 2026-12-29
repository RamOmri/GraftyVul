package vulninjection

import (
	"errors"

	"graftyvul/pkg/agent/core"
)

// providerRejection reports the provider error behind a run that stopped
// without submitting. The loop returns a nil error for a request it rejects
// before sending, so the stop reason is the only signal the caller gets.
func providerRejection(res *core.RunResult) (string, bool) {
	if res == nil || res.StopReason != core.StopReasonProviderRejected {
		return "", false
	}
	if res.ProviderError == "" {
		return "the provider rejected the request", true
	}
	return res.ProviderError, true
}

func isProviderOverflow(res *core.RunResult) bool {
	msg, ok := providerRejection(res)
	return ok && core.IsContextOverflow(errors.New(msg))
}
