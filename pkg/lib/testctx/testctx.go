// Package testctx makes contexts for tests.
package testctx

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"graftyvul/pkg/logger"
)

// GetTestLogger returns the context of t with a logger that writes to the test
// output.
func GetTestLogger(t *testing.T) context.Context {
	t.Helper()
	ctx, err := logger.Configure(t.Context(), "debug", t.Output())
	require.NoError(t, err)
	return ctx
}
