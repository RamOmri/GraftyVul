package fstools

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGrep(t *testing.T) {
	root := repository(t, map[string]string{
		"a.go":              "package a\n\nfunc Pay() {\n\treturn\n}\n",
		"src/b.py":          "def pay():\n    pass\n\npay()\n",
		".env":              "PAY=1\n",
		".ignore":           "ignored.py\n",
		"ignored.py":        "pay\n",
		".git/config":       "pay\n",
		"node_modules/x.py": "pay\n",
	})
	tests := []struct {
		name    string
		args    GrepToolArgs
		want    string
		wantErr string
	}{
		{name: "the files", args: GrepToolArgs{Pattern: "pay"}, want: "src/b.py"},
		{name: "any case and hidden files", args: GrepToolArgs{Pattern: "pay", IgnoreCase: true}, want: ".env\na.go\nsrc/b.py"},
		{name: "the lines", args: GrepToolArgs{Pattern: `pay\(`, OutputMode: "content"}, want: "src/b.py:1:def pay():\nsrc/b.py:4:pay()"},
		{
			name: "the lines around", args: GrepToolArgs{Pattern: "Pay", OutputMode: "content", Context: 1},
			want: "a.go-2-\na.go:3:func Pay() {\na.go-4-\treturn",
		},
		{
			name: "more lines after than before", args: GrepToolArgs{Pattern: "Pay", OutputMode: "content", After: 2, Before: -1},
			want: "a.go:3:func Pay() {\na.go-4-\treturn\na.go-5-}",
		},
		{name: "the number of lines", args: GrepToolArgs{Pattern: "pay", OutputMode: "count"}, want: "src/b.py:2"},
		{name: "a file type", args: GrepToolArgs{Pattern: "pay", IgnoreCase: true, Type: "go"}, want: "a.go"},
		{name: "a path pattern", args: GrepToolArgs{Pattern: "pay", IgnoreCase: true, Glob: "src/**"}, want: "src/b.py"},
		{name: "a path pattern for a skipped folder", args: GrepToolArgs{Pattern: "pay", Glob: "node_modules/**"}, want: "No files found"},
		{name: "one file", args: GrepToolArgs{Pattern: "pay", IgnoreCase: true, Path: "a.go"}, want: "a.go"},
		{name: "one folder", args: GrepToolArgs{Pattern: "pay", Path: "src"}, want: "src/b.py"},
		{name: "a pattern over two lines", args: GrepToolArgs{Pattern: `Pay.*return`, Multiline: true}, want: "a.go"},
		{name: "a look ahead", args: GrepToolArgs{Pattern: `Pay(?=\()`}, want: "a.go"},
		{name: "a pattern that looks like an option", args: GrepToolArgs{Pattern: "--files"}, want: "No files found"},
		{
			name: "a limit", args: GrepToolArgs{Pattern: "pay", OutputMode: "content", HeadLimit: 1},
			want: "src/b.py:1:def pay():\n[More lines match. Use a narrower pattern or path, or a higher head_limit.]",
		},
		{name: "a limit that fits", args: GrepToolArgs{Pattern: "pay", OutputMode: "content", HeadLimit: 2}, want: "src/b.py:1:def pay():\nsrc/b.py:4:pay()"},
		{name: "a wrong pattern", args: GrepToolArgs{Pattern: "("}, wantErr: `search for "("`},
		{name: "no file", args: GrepToolArgs{Pattern: "a", Path: "absent"}, wantErr: "absent"},
		{name: "a path outside", args: GrepToolArgs{Pattern: "a", Path: "../"}, wantErr: ErrOutsideRoot.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CreateGrepTool(root).Call(t.Context(), tt.args)

			require.Equal(t, tt.want, got)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestGrepCutsLongOutput(t *testing.T) {
	root := repository(t, map[string]string{
		"wide.txt": "pay" + strings.Repeat("x", 5000) + "\n",
		"long.txt": strings.Repeat("pay "+strings.Repeat("y", 400)+"\n", 1000),
	})
	tool := CreateGrepTool(root)

	wide, err := tool.Call(t.Context(), GrepToolArgs{Pattern: "pay", Path: "wide.txt", OutputMode: "content"})
	require.NoError(t, err)
	require.Less(t, len(wide), 700)

	long, err := tool.Call(t.Context(), GrepToolArgs{Pattern: "pay", Path: "long.txt", OutputMode: "content", HeadLimit: 1000})
	require.NoError(t, err)
	require.Less(t, len(long), maxGrepBytes+200)
	require.Contains(t, long, "[More lines match.")
}

func TestFilesWithText(t *testing.T) {
	root := repository(t, map[string]string{"a.txt": "f(x)", "b.txt": "f(x)", "c.txt": "fx"})

	files, err := FilesWithText(t.Context(), root, "f(x)", 10)
	require.NoError(t, err)
	require.Equal(t, []string{"a.txt", "b.txt"}, files)

	files, err = FilesWithText(t.Context(), root, "f(x)", 1)
	require.NoError(t, err)
	require.Equal(t, []string{"a.txt"}, files)

	files, err = FilesWithText(t.Context(), root, "absent", 1)
	require.NoError(t, err)
	require.Empty(t, files)
}
