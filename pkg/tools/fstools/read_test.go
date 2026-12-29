package fstools

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRead(t *testing.T) {
	root := repository(t, map[string]string{
		"three.txt":   "one\r\ntwo\nthree",
		"empty.txt":   "",
		"binary":      "PNG\x00\x01",
		"long.txt":    strings.Repeat("x\n", 2500),
		"heavy.txt":   strings.Repeat(strings.Repeat("y", 999)+"\n", 200),
		"wide.txt":    strings.Repeat("é", 3000) + "\nnext\n",
		"folder/file": "",
	})
	require.NoError(t, syscall.Mkfifo(filepath.Join(root, "pipe"), 0o600))
	tests := []struct {
		name    string
		args    ReadFileToolArgs
		want    string
		wantErr string
	}{
		{name: "a whole file", args: ReadFileToolArgs{FilePath: "three.txt"}, want: "     1\tone\n     2\ttwo\n     3\tthree\n"},
		{
			name: "a part of a file", args: ReadFileToolArgs{FilePath: "three.txt", Offset: 2, Limit: 1},
			want: "     2\ttwo\n[The file goes on. Read it with offset 3 to continue.]\n",
		},
		{name: "the last lines", args: ReadFileToolArgs{FilePath: "three.txt", Offset: 3, Limit: 1}, want: "     3\tthree\n"},
		{name: "values below zero", args: ReadFileToolArgs{FilePath: "three.txt", Offset: -4, Limit: -1}, want: "     1\tone\n     2\ttwo\n     3\tthree\n"},
		{name: "an empty file", args: ReadFileToolArgs{FilePath: "empty.txt"}, want: "The file is empty."},
		{name: "an offset after the end", args: ReadFileToolArgs{FilePath: "three.txt", Offset: 9}, wantErr: "the file has only 3 lines"},
		{name: "a binary file", args: ReadFileToolArgs{FilePath: "binary"}, wantErr: "binary is a binary file"},
		{name: "a folder", args: ReadFileToolArgs{FilePath: "folder"}, wantErr: "folder is a directory. List it with get_directory_tree or Glob"},
		{name: "a named pipe", args: ReadFileToolArgs{FilePath: "pipe"}, wantErr: "pipe is not a regular file"},
		{name: "no file", args: ReadFileToolArgs{FilePath: "absent"}, wantErr: "no such file"},
		{name: "a file outside", args: ReadFileToolArgs{FilePath: "../x"}, wantErr: ErrOutsideRoot.Error()},
	}
	tool := CreateReadFileTool(root)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tool.Call(t.Context(), tt.args)

			require.Equal(t, tt.want, got)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}

	long, err := tool.Call(t.Context(), ReadFileToolArgs{FilePath: "long.txt", Limit: 9000})
	require.NoError(t, err)
	require.True(t, strings.HasSuffix(long, "  2000\tx\n[The file goes on. Read it with offset 2001 to continue.]\n"))

	heavy, err := tool.Call(t.Context(), ReadFileToolArgs{FilePath: "heavy.txt"})
	require.NoError(t, err)
	require.Less(t, len(heavy), maxReadBytes+2000)
	require.True(t, strings.HasSuffix(heavy, "[The file goes on. Read it with offset 101 to continue.]\n"), heavy[len(heavy)-100:])

	wide, err := tool.Call(t.Context(), ReadFileToolArgs{FilePath: "wide.txt"})
	require.NoError(t, err)
	require.Contains(t, wide, "é... [cut: this line has 6000 bytes]\n     2\tnext\n")
}
