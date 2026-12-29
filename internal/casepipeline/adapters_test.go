package casepipeline

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"graftyvul/pkg/lib/testctx"
)

func TestDirBlobsRoundTrip(t *testing.T) {
	tests := []struct {
		name     string
		key      string
		body     string
		wantFile string
	}{
		{
			name:     "nested key",
			key:      "vuln-injection/results/fw-local-1.patch",
			body:     "diff --git a/main.go b/main.go\n",
			wantFile: "vuln-injection__results__fw-local-1.patch",
		},
		{
			name:     "flat key",
			key:      "summary.json",
			body:     "{}",
			wantFile: "summary.json",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testctx.GetTestLogger(t)
			root := filepath.Join(t.TempDir(), "artifacts")
			blobs := DirBlobs{Root: root}

			require.NoError(t, blobs.PutText(ctx, tt.key, "text/plain", tt.body))

			got, err := blobs.GetText(ctx, tt.key)
			require.NoError(t, err)
			require.Equal(t, tt.body, got)

			onDisk, err := os.ReadFile(filepath.Join(root, tt.wantFile))
			require.NoError(t, err)
			require.Equal(t, tt.body, string(onDisk))
		})
	}
}

func TestDirBlobsMissingKey(t *testing.T) {
	_, err := DirBlobs{Root: t.TempDir()}.GetText(testctx.GetTestLogger(t), "vuln-injection/results/absent.json")

	require.ErrorIs(t, err, os.ErrNotExist)
}
