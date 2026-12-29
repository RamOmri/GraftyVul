package fstools

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGetDirectoryTree(t *testing.T) {
	root := repository(t, map[string]string{
		"README.md": "", ".env": "", "node_modules/a/b.js": "", "src/api/deep/x.go": "", "src/main.go": "",
	})
	require.NoError(t, os.Mkdir(filepath.Join(root, "void"), 0o755))
	tests := []struct {
		name    string
		args    GetDirectoryTreeToolArgs
		want    string
		wantErr string
	}{
		{name: "two levels", want: "README.md\nnode_modules/ (not listed)\nsrc/\n  api/\n  main.go\nvoid/\n"},
		{name: "one level", args: GetDirectoryTreeToolArgs{Depth: 1}, want: "README.md\nnode_modules/ (not listed)\nsrc/\nvoid/\n"},
		{name: "a folder with more levels", args: GetDirectoryTreeToolArgs{Path: "src", Depth: 5}, want: "api/\n  deep/\n    x.go\nmain.go\n"},
		{name: "a generated folder by name", args: GetDirectoryTreeToolArgs{Path: "node_modules"}, want: "a/\n  b.js\n"},
		{name: "hidden files", args: GetDirectoryTreeToolArgs{Depth: 1, ShowHidden: true}, want: ".env\nREADME.md\nnode_modules/ (not listed)\nsrc/\nvoid/\n"},
		{name: "an empty folder", args: GetDirectoryTreeToolArgs{Path: "void"}, want: "The folder is empty."},
		{name: "a file", args: GetDirectoryTreeToolArgs{Path: "README.md"}, wantErr: "not a directory"},
		{name: "a folder outside", args: GetDirectoryTreeToolArgs{Path: ".."}, wantErr: ErrOutsideRoot.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CreateGetDirectoryTreeTool(root).Call(t.Context(), tt.args)

			require.Equal(t, tt.want, got)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestGetDirectoryTreeListsAtMostFiveHundredEntries(t *testing.T) {
	files := map[string]string{}
	for i := range 600 {
		files[fmt.Sprintf("%d/%d.txt", i%10, i)] = ""
	}

	got, err := CreateGetDirectoryTreeTool(repository(t, files)).Call(t.Context(), GetDirectoryTreeToolArgs{})

	require.NoError(t, err)
	require.Equal(t, 501, strings.Count(got, "\n"))
	require.True(t, strings.HasSuffix(got, "[Only the first 500 entries are listed. List one of the folders to see more.]\n"))
}
