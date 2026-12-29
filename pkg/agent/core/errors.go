package core

import (
	"errors"
	"strings"
)

var (
	ErrUnknownModel    = errors.New("no registered endpoint serves the model")
	ErrProviderAuth    = errors.New("the provider refused the credentials")
	ErrInvalidRequest  = errors.New("the provider rejected the request")
	ErrProviderRefusal = errors.New("the model refused the request")
	ErrContextOverflow = errors.New("the request exceeds the context window")
)

// overflowPhrases are the texts with which endpoints report a prompt that does
// not fit the model.
var overflowPhrases = []string{
	ErrContextOverflow.Error(),
	"prompt is too long",
	"context window",
	"context length",
	"context_length_exceeded",
	"maximum context",
	"input length and `max_tokens` exceed",
}

// IsContextOverflow reports whether err says that a prompt does not fit the
// model, as ErrContextOverflow or in the text of an endpoint.
func IsContextOverflow(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrContextOverflow) {
		return true
	}
	text := strings.ToLower(err.Error())
	for _, phrase := range overflowPhrases {
		if strings.Contains(text, phrase) {
			return true
		}
	}
	return false
}
