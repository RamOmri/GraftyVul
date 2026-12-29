package core

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCost(t *testing.T) {
	rates := Pricing{Input: 1, Output: 10, CacheRead: 0.1, CacheWrite: 2}
	usage := Usage{InputTokens: 500_000, OutputTokens: 100_000, CacheReadTokens: 400_000, CacheWriteTokens: 100_000}

	require.InDelta(t, 0.5+1+0.04+0.2, rates.Cost(usage), 1e-9)
}
