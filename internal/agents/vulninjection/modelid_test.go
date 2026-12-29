package vulninjection

import (
	"testing"

	"graftyvul/pkg/agent/core"
)

func TestResolveModelIDAcceptsConfiguredAndNativeIDs(t *testing.T) {
	cases := []struct {
		in   string
		want core.ModelID
	}{
		{"", DefaultModel},
		{"glm-5.3", core.ModelGLM53},
		{"z-ai/glm-5.3", core.ModelID("z-ai/glm-5.3")},
	}
	for _, tc := range cases {
		got, err := ResolveModelID(tc.in)
		if err != nil {
			t.Errorf("ResolveModelID(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ResolveModelID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestResolveModelIDRejectsUnknownInsteadOfDefaulting(t *testing.T) {
	for _, model := range []string{"gpt-9-turbo", "sonnet-4.5", "MODEL_SONNET_4_5"} {
		if _, err := ResolveModelID(model); err == nil {
			t.Errorf("ResolveModelID(%q) returned nil error: an unrecognised model must fail loudly, never silently fall back to the default", model)
		}
	}
}
