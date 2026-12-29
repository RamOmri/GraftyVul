package casemeta

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func writeCase(t *testing.T, metadata, test string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, FileName), []byte(metadata), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, testFile), []byte(test), 0o644))
	return dir
}

func TestScrubCase(t *testing.T) {
	const test = `{"baseRepo": "eshop-onweb", "expectedFindings": [{"cwe": 79}]}`
	tests := []struct {
		name        string
		metadata    string
		dryRun      bool
		wantChanged bool
		want        string
	}{
		{
			name:        "legacy record is rewritten with the graded cwe",
			metadata:    `{"status": "success", "cwe": "116", "finding_id": "01KEBERZSD749Q2XZTZZ83X02V", "deployment_id": "customer-slug"}`,
			wantChanged: true,
			want: `{
  "status": "success",
  "target_repo": "eshop-onweb",
  "finding_key": "e2e2489e6d5addbb",
  "requested_cwe": "116",
  "realised_cwe": "79",
  "injection_mode": "feature",
  "usage": {}
}
`,
		},
		{
			name:        "dry run reports the change and writes nothing",
			metadata:    `{"status": "success", "deployment_id": "customer-slug"}`,
			dryRun:      true,
			wantChanged: true,
			want:        `{"status": "success", "deployment_id": "customer-slug"}`,
		},
		{
			name: "scrubbed record is left byte-identical",
			metadata: `{
  "status": "success",
  "target_repo": "eshop-onweb",
  "realised_cwe": "79",
  "injection_mode": "feature",
  "usage": {}
}
`,
			want: `{
  "status": "success",
  "target_repo": "eshop-onweb",
  "realised_cwe": "79",
  "injection_mode": "feature",
  "usage": {}
}
`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := writeCase(t, tt.metadata, test)

			changed, err := ScrubCase(dir, tt.dryRun)
			require.NoError(t, err)
			require.Equal(t, tt.wantChanged, changed)

			got, err := os.ReadFile(filepath.Join(dir, FileName))
			require.NoError(t, err)
			require.Equal(t, tt.want, string(got))
		})
	}
}

func TestScrubCaseWithoutMetadata(t *testing.T) {
	_, err := ScrubCase(t.TempDir(), true)
	require.ErrorIs(t, err, os.ErrNotExist)
}
