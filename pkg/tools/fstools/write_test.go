package fstools

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWrite(t *testing.T) {
	root := repository(t, map[string]string{"run.sh": "old and longer"})
	require.NoError(t, os.Chmod(filepath.Join(root, "run.sh"), 0o755))
	tool := CreateWriteFileTool(root)

	got, err := tool.Call(t.Context(), WriteFileToolArgs{FilePath: "run.sh", Content: "new"})
	require.NoError(t, err)
	require.Equal(t, "Updated run.sh.", got)
	info, err := os.Stat(filepath.Join(root, "run.sh"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o755), info.Mode().Perm())

	got, err = tool.Call(t.Context(), WriteFileToolArgs{FilePath: "a/b/c.txt", Content: "c\n"})
	require.NoError(t, err)
	require.Equal(t, "Created a/b/c.txt.", got)

	for name, want := range map[string]string{"run.sh": "new", "a/b/c.txt": "c\n"} {
		content, err := os.ReadFile(filepath.Join(root, name))
		require.NoError(t, err)
		require.Equal(t, want, string(content))
	}

	_, err = tool.Call(t.Context(), WriteFileToolArgs{FilePath: ".git/hooks/post-commit", Content: "x"})
	require.ErrorIs(t, err, ErrGitDirectory)
	require.NoDirExists(t, filepath.Join(root, ".git"))
	_, err = tool.Call(t.Context(), WriteFileToolArgs{FilePath: "a", Content: "x"})
	require.ErrorContains(t, err, "is a directory")
}

func TestEdit(t *testing.T) {
	const present = "a := 1\nb := 1\n"
	tests := []struct {
		name    string
		content string
		args    EditFilesToolArgs
		want    string
		wantErr string
	}{
		{name: "one place", content: present, args: EditFilesToolArgs{OldString: "a := 1", NewString: "a := 2"}, want: "a := 2\nb := 1\n"},
		{name: "every place", content: present, args: EditFilesToolArgs{OldString: ":= 1", NewString: "= 3", ReplaceAll: true}, want: "a = 3\nb = 3\n"},
		{name: "a deletion", content: present, args: EditFilesToolArgs{OldString: "b := 1\n"}, want: "a := 1\n"},
		{name: "a new file", args: EditFilesToolArgs{NewString: "new"}, want: "new"},
		{
			name: "a file with carriage returns", content: "a\r\nb\r\nc\r\n",
			args: EditFilesToolArgs{OldString: "a\nb", NewString: "x\ny\r\nz"}, want: "x\r\ny\r\nz\r\nc\r\n",
		},
		{name: "mixed line ends", content: "a\r\nb\nc", args: EditFilesToolArgs{OldString: "b\nc", NewString: "d\ne"}, want: "a\r\nd\ne"},
		{name: "two places", content: present, args: EditFilesToolArgs{OldString: ":= 1", NewString: "= 3"}, want: present, wantErr: "file.txt holds old_string 2 times"},
		{name: "no place", content: present, args: EditFilesToolArgs{OldString: "c", NewString: "d"}, want: present, wantErr: "file.txt does not hold old_string"},
		{name: "no change", content: present, args: EditFilesToolArgs{OldString: "a", NewString: "a"}, want: present, wantErr: "nothing to change"},
		{name: "no text to replace", content: present, args: EditFilesToolArgs{NewString: "a"}, want: present, wantErr: "old_string is empty, and file.txt has content"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string]string{}
			if tt.content != "" {
				files["file.txt"] = tt.content
			}
			root := repository(t, files)
			tt.args.FilePath = "file.txt"

			_, err := CreateEditFilesTool(root).Call(t.Context(), tt.args)

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			content, err := os.ReadFile(filepath.Join(root, "file.txt"))
			require.NoError(t, err)
			require.Equal(t, tt.want, string(content))
		})
	}

	_, err := CreateEditFilesTool(t.TempDir()).Call(t.Context(), EditFilesToolArgs{FilePath: "absent", OldString: "a", NewString: "b"})
	require.ErrorIs(t, err, os.ErrNotExist)
}
