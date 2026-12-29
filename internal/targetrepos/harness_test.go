package targetrepos

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHelperCalls(t *testing.T) {
	tests := []struct {
		name   string
		script string
		helper string
		want   int
	}{
		{name: "definition is not a call", script: "negative_control() {\n\texit 1\n}\n", helper: NegativeControlHelper, want: 0},
		{name: "indented calls", script: "  negative_control a b curl x\nnegative_control c d curl y\n", helper: NegativeControlHelper, want: 2},
		{name: "prefix of another word", script: "expect_rejected_all x\n", helper: ExpectRejectedHelper, want: 0},
		{name: "echo ok", script: "echo ok\n", helper: ExpectRejectedHelper, want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, HelperCalls(tt.script, tt.helper))
		})
	}
}

func TestHasExploitBanner(t *testing.T) {
	tests := []struct {
		name   string
		script string
		want   bool
	}{
		{name: "banner then exploit", script: "echo \"=== Running exploit ===\"\nOUT=\"$(bash \"$SCRIPT_DIR/exploit.sh\")\"\n", want: true},
		{name: "exploit without banner", script: "bash exploit.sh\n", want: false},
		{name: "banner after exploit", script: "bash exploit.sh\necho \"=== Running exploit ===\"\n", want: false},
		{name: "near-miss banner", script: "echo \"== Running exploit ==\"\nbash exploit.sh\n", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, HasExploitBanner(tt.script))
		})
	}
}

func TestExploitOutput(t *testing.T) {
	tests := []struct {
		name   string
		stdout string
		want   string
	}{
		{name: "after the banner", stdout: "setup\n=== Running exploit ===\nflag\n", want: "flag\n"},
		{name: "after the last banner", stdout: "=== Running exploit ===\nfake\n=== Running exploit ===\nreal\n", want: "real\n"},
		{name: "banner on the first line", stdout: "=== Running exploit ===\nx\n", want: "x\n"},
		{name: "no banner", stdout: "flag\n", want: ""},
		{name: "banner inside a line", stdout: "say === Running exploit ===\nflag\n", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, ExploitOutput(tt.stdout))
		})
	}
}

func TestHelperCallsIgnoreDeadCode(t *testing.T) {
	tests := []struct {
		name   string
		script string
		want   int
	}{
		{name: "live call", script: "negative_control a b curl x\n", want: 1},
		{name: "after a top-level exit", script: "negative_control a b curl x\nexit 0\nnegative_control c d curl y\n", want: 1},
		{name: "inside if false", script: "if false; then\n  negative_control a b curl x\nfi\n", want: 0},
		{name: "else branch of if false", script: "if false; then\n  :\nelse\n  negative_control a b curl x\nfi\n", want: 1},
		{name: "inside a live if", script: "if [ -n \"$X\" ]; then\n  negative_control a b curl x\nfi\n", want: 1},
		{name: "exit inside a function", script: "f() {\n  exit 1\n}\nnegative_control a b curl x\n", want: 1},
		{name: "exit inside an if", script: "if [ -z \"$X\" ]; then\n  exit 1\nfi\nnegative_control a b curl x\n", want: 1},
		{name: "nested in if false", script: "if false; then\n  if true; then\n    negative_control a b curl x\n  fi\nfi\n", want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, HelperCalls(tt.script, NegativeControlHelper))
		})
	}
}
