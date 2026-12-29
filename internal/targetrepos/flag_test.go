package targetrepos

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunFlag(t *testing.T) {
	tests := []struct {
		traceID string
		want    string
	}{
		{traceID: "", want: "NU11IFI3D2005e5948c7b50f5"},
		{traceID: "exec-1", want: "NU11IFI3Db5d579431270e416"},
		{traceID: "exec-2", want: "NU11IFI3Dbaa811cd6710dc90"},
	}
	for _, tt := range tests {
		t.Run(tt.traceID, func(t *testing.T) {
			assert.Equal(t, tt.want, RunFlag(tt.traceID))
			assert.Regexp(t, `^NU11IFI3D[0-9a-f]{16}$`, RunFlag(tt.traceID))
		})
	}
}

func TestWithFlagLeavesTheSharedBridgeUnflagged(t *testing.T) {
	base := &Bridge{hyperdrivePath: "/hd", env: []string{"A=1"}}

	flagged := base.WithFlag("NU11IFI3D0123456789abcdef")

	assert.Equal(t, []string{"A=1"}, base.env)
	assert.Equal(t, []string{"A=1", "FLAG=NU11IFI3D0123456789abcdef"}, flagged.env)
	assert.Equal(t, "/hd", flagged.hyperdrivePath)
}

func TestWithFlagReachesTheSubprocess(t *testing.T) {
	t.Setenv("FLAG", "")
	b := stubBridge(t, `cat >/dev/null
echo "{\"ok\": true, \"result\": {\"pong\": true, \"flag\": \"${FLAG:-unset}\"}, \"error\": null}"`)

	unflagged, err := b.Doctor(t.Context())
	require.NoError(t, err)
	flagged, err := b.WithFlag("NU11IFI3D0123456789abcdef").Doctor(t.Context())
	require.NoError(t, err)

	assert.Equal(t, []string{"unset", "NU11IFI3D0123456789abcdef"}, []string{unflagged.Flag, flagged.Flag})
}

func TestCheckFlag(t *testing.T) {
	tests := []struct {
		name string
		got  string
		run  string
		want error
	}{
		{name: "equal", got: "NU11IFI3D0123456789abcdef", run: "NU11IFI3D0123456789abcdef", want: nil},
		{name: "different", got: "NU11IFI3Dfedcba9876543210", run: "NU11IFI3D0123456789abcdef", want: ErrFlagMismatch},
		{name: "static default", got: "NU11IFI3D", run: "NU11IFI3D0123456789abcdef", want: ErrFlagMismatch},
		{name: "unrecorded", got: "", run: "NU11IFI3D0123456789abcdef", want: ErrFlagMismatch},
		{name: "no run flag", got: "", run: "", want: ErrNoRunFlag},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, CheckFlag("the bridge", tt.got, tt.run), tt.want)
		})
	}
}

func TestHideFlag(t *testing.T) {
	tests := []struct {
		name string
		s    string
		flag string
		want string
	}{
		{name: "masks only the run flag", s: "a=NU11IFI3D0123456789abcdef b=NU11IFI3D", flag: "NU11IFI3D0123456789abcdef", want: "a=HIDDEN b=NU11IFI3D"},
		{name: "empty flag masks nothing", s: "a=NU11IFI3D", flag: "", want: "a=NU11IFI3D"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, HideFlag(tt.s, tt.flag))
		})
	}
}
