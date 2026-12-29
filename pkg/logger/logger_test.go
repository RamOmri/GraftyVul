package logger

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfigure(t *testing.T) {
	var output bytes.Buffer
	ctx, err := Configure(t.Context(), "warn", &output)
	require.NoError(t, err)

	L(ctx).Info("left out")
	L(ctx).Warn("kept", String("case", "a"), Int("turns", 3), Bool("done", true), Strings("files", []string{"b"}), Err(errors.New("broken")))

	var line map[string]any
	require.NoError(t, json.Unmarshal(output.Bytes(), &line))
	delete(line, "time")
	require.Equal(t, map[string]any{
		"level": "WARN", "msg": "kept", "case": "a", "turns": 3.0, "done": true, "files": []any{"b"}, "error": "broken",
	}, line)

	_, err = Configure(t.Context(), "loud", &output)
	require.ErrorContains(t, err, `log level "loud"`)
}
