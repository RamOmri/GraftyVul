package cwe

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	for text, want := range map[string]int{
		"CWE-89": 89, "cwe-089": 89, "CWE89": 89, " CWE_79 ": 79, "89": 89, "CWE-22: Path Traversal": 22,
		"": 0, "SQL injection": 0, "CWE-": 0, "CWE-0": 0, "89abc": 0, "99999999999999999999": 0,
	} {
		got, ok := Parse(text)
		require.Equal(t, want != 0, ok, text)
		if ok {
			require.Equal(t, want, got, text)
		}
	}
}

func TestExhaustsResources(t *testing.T) {
	require.True(t, ExhaustsResources(1333))
	require.False(t, ExhaustsResources(89))
}
