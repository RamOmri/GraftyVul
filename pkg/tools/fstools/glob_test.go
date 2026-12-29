package fstools

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestGlob(t *testing.T) {
	names := []string{"a.ts", "src/b.ts", "src/deep/c.ts", "src/c.js", ".github/d.ts", ".git/e.ts", "src/node_modules/f.ts"}
	files := map[string]string{}
	for _, name := range names {
		files[name] = ""
	}
	root := repository(t, files)
	start := time.Now()
	for age, name := range names {
		changed := start.Add(-time.Duration(age) * time.Hour)
		require.NoError(t, os.Chtimes(filepath.Join(root, name), changed, changed))
	}
	tests := []struct {
		name    string
		args    GlobToolArgs
		want    string
		wantErr string
	}{
		{name: "every folder", args: GlobToolArgs{Pattern: "**/*.ts"}, want: "a.ts\nsrc/b.ts\nsrc/deep/c.ts\n.github/d.ts"},
		{name: "one level", args: GlobToolArgs{Pattern: "*.ts"}, want: "a.ts"},
		{name: "two file types", args: GlobToolArgs{Pattern: "./src/*.{js,ts}"}, want: "src/b.ts\nsrc/c.js"},
		{name: "a folder", args: GlobToolArgs{Pattern: "*.ts", Path: "src"}, want: "src/b.ts"},
		{name: "an absolute pattern", args: GlobToolArgs{Pattern: root + "/src/*.ts"}, want: "src/b.ts"},
		{name: "no match", args: GlobToolArgs{Pattern: "*.go"}, want: "No files found"},
		{name: "a wrong pattern", args: GlobToolArgs{Pattern: "[a"}, wantErr: `the pattern "[a" is not valid`},
		{name: "no folder", args: GlobToolArgs{Pattern: "*", Path: "absent"}, wantErr: "no such file"},
		{name: "a folder outside", args: GlobToolArgs{Pattern: "*", Path: ".."}, wantErr: ErrOutsideRoot.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CreateGlobTool(root).Call(t.Context(), tt.args)

			require.Equal(t, tt.want, got)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestGlobReturnsAtMostTwoHundredFiles(t *testing.T) {
	files := map[string]string{}
	for i := range 203 {
		files[fmt.Sprintf("%d.txt", i)] = ""
	}

	got, err := CreateGlobTool(repository(t, files)).Call(t.Context(), GlobToolArgs{Pattern: "*"})

	require.NoError(t, err)
	require.Equal(t, 200, strings.Count(got, ".txt"))
	require.True(t, strings.HasSuffix(got, "[3 more files match. Use a narrower pattern.]"))
}
