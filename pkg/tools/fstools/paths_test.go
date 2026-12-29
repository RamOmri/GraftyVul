package fstools

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// repository writes files to a new folder and returns the folder.
func repository(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		full := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o644))
	}
	return root
}

func TestResolvePathWithinRoot(t *testing.T) {
	outside := repository(t, map[string]string{"secret": "s"})
	root := repository(t, map[string]string{"src/a.go": "a", ".git/config": "c", "sub/.git/config": "c", ".github/ci.yml": "y"})
	for link, target := range map[string]string{
		"inside": filepath.Join(root, "src"), "outside": outside, "git": filepath.Join(root, ".git"), "dangling": filepath.Join(root, "absent"),
	} {
		require.NoError(t, os.Symlink(target, filepath.Join(root, link)))
	}
	tests := []struct {
		name, path string
		want       string
		wantErr    error
		wantText   string
	}{
		{name: "the root", path: "", want: ""},
		{name: "a relative path", path: "src/a.go", want: "src/a.go"},
		{name: "an absolute path", path: filepath.Join(root, "src/a.go"), want: "src/a.go"},
		{name: "a path that goes up and comes back", path: "src/../src/a.go", want: "src/a.go"},
		{name: "a leading slash", path: "/src/a.go", want: "src/a.go"},
		{name: "a file that does not exist", path: "new/folder/b.go", want: "new/folder/b.go"},
		{name: "a link to a folder inside", path: "inside/a.go", want: "inside/a.go"},
		{name: "a folder whose name starts with .git", path: ".github/ci.yml", want: ".github/ci.yml"},
		{name: "a path above the root", path: "../secret", wantErr: ErrOutsideRoot},
		{name: "a link to a folder outside", path: "outside/secret", wantErr: ErrOutsideRoot},
		{name: "a new file behind a link to the outside", path: "outside/new", wantErr: ErrOutsideRoot},
		{name: "the .git directory", path: ".git/config", wantErr: ErrGitDirectory},
		{name: "a .git directory in other letters", path: ".GIT/hooks/new", wantErr: ErrGitDirectory},
		{name: "the .git directory of a folder", path: "sub/.git/config", wantErr: ErrGitDirectory},
		{name: "a link to the .git directory", path: "git/config", wantErr: ErrGitDirectory},
		{name: "a link to nothing", path: "dangling", wantText: "is a link to a file that does not exist"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ResolvePathWithinRoot(root, tt.path)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				require.Empty(t, got)
				return
			}
			if tt.wantText != "" {
				require.ErrorContains(t, err, tt.wantText)
				require.Empty(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, filepath.Join(root, tt.want), got)
		})
	}
}

func TestResolvePathWithinALinkedRoot(t *testing.T) {
	root := repository(t, map[string]string{"a.go": "a"})
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(root, link))

	got, err := ResolvePathWithinRoot(link, "a.go")

	require.NoError(t, err)
	require.Equal(t, filepath.Join(link, "a.go"), got)
}
