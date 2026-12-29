package core

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIsContextOverflow(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "no error"},
		{name: "the wrapped error", err: fmt.Errorf("agent: %w", ErrContextOverflow), want: true},
		{name: "the text of the error alone", err: errors.New(ErrContextOverflow.Error()), want: true},
		{name: "a prompt over the window", err: errors.New("400: Prompt is too long: 210000 tokens > 200000 maximum"), want: true},
		{name: "an error code", err: errors.New(`{"code":"context_length_exceeded"}`), want: true},
		{name: "a prompt and an output over the window", err: errors.New("input length and `max_tokens` exceed context limit"), want: true},
		{name: "another wrong request", err: errors.New("max_tokens: must be above 0")},
		{name: "a timeout", err: errors.New("context deadline exceeded")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, IsContextOverflow(tt.err))
		})
	}
}
