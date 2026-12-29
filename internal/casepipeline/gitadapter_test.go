package casepipeline

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"graftyvul/pkg/lib/testctx"
	"graftyvul/pkg/tools/fstools"
)

func brokenCheckout(t *testing.T, dir string) {
	t.Helper()
	writeFile(t, dir, "main.go", "package main\n")
	gitInRepo(t, dir, "init", "-q")
	gitInRepo(t, dir, "config", "user.email", "t@t")
	gitInRepo(t, dir, "config", "user.name", "t")
	gitInRepo(t, dir, "add", "-A")
	gitInRepo(t, dir, "commit", "-q", "-m", "base")
	require.NoError(t, os.Remove(filepath.Join(dir, ".git", "HEAD")))
}

func TestGitStaysInsideABrokenCheckout(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, outer string) string
	}{
		{
			name: "a checkout folder",
			setup: func(t *testing.T, outer string) string {
				checkout := filepath.Join(outer, ".local-repo", "app")
				brokenCheckout(t, checkout)
				return checkout
			},
		},
		{
			name: "a link to a checkout folder",
			setup: func(t *testing.T, outer string) string {
				target := filepath.Join(outer, "scratch", "app")
				brokenCheckout(t, target)
				link := filepath.Join(outer, ".local-repo", "app")
				require.NoError(t, os.MkdirAll(filepath.Dir(link), 0o755))
				require.NoError(t, os.Symlink(target, link))
				return link
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outer := newRepoWithBase(t)
			writeFile(t, outer, "app.go", "uncommitted\n")
			checkout := tt.setup(t, outer)

			err := (&Repos{}).Reset(t.Context(), checkout, nil)

			require.Error(t, err)
			got, readErr := os.ReadFile(filepath.Join(outer, "app.go"))
			require.NoError(t, readErr)
			require.Equal(t, "uncommitted\n", string(got))
		})
	}
}

func TestGitAdapterRestoreCheckoutTakesThePathLiterally(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{name: "a named file goes back to the commit", path: "svc/orders_test.go", want: "base\n"},
		{name: "a wildcard names no file", path: "svc/*_test.go", want: "changed\n"},
		{name: "a pathspec for the whole tree names no file", path: ":/", want: "changed\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := newRepoWithBase(t)
			writeFile(t, repo, "svc/orders_test.go", "base\n")
			gitInRepo(t, repo, "add", "-A")
			gitInRepo(t, repo, "commit", "-q", "-m", "tests")
			writeFile(t, repo, "svc/orders_test.go", "changed\n")

			_ = (GitAdapter{}).RestoreCheckout(t.Context(), repo, "HEAD", tt.path)

			got, err := os.ReadFile(filepath.Join(repo, "svc", "orders_test.go"))
			require.NoError(t, err)
			require.Equal(t, tt.want, string(got))
		})
	}
}

func TestGitAdapterResetRevertsStagedInjection(t *testing.T) {
	repo := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	run("init", "-q")
	run("config", "user.email", "t@t")
	run("config", "user.name", "t")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("clean\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "-A")
	run("commit", "-q", "-m", "base")

	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("VULN\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "vuln_extra.go"), []byte("VULN2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")

	if err := (GitAdapter{}).Reset(t.Context(), repo); err != nil {
		t.Fatalf("Reset: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(repo, "app.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "clean\n" {
		t.Fatalf("tracked file not reverted to HEAD despite staged index: got %q, want %q", got, "clean\n")
	}
	if _, err := os.Stat(filepath.Join(repo, "vuln_extra.go")); !os.IsNotExist(err) {
		t.Fatalf("untracked injected file survived Reset (stat err=%v)", err)
	}
}

func TestGitAdapterDiffIncludesStagedToolWritesAndUnstagedEdits(t *testing.T) {
	t.Parallel()
	repo := newRepoWithBase(t)
	writeFile(t, repo, "go.mod", "module example.invalid/app\n")
	gitInRepo(t, repo, "add", "-A")
	gitInRepo(t, repo, "commit", "-qm", "module")
	ctx := testctx.GetTestLogger(t)
	_, err := fstools.CreateWriteFileTool(repo).Handle(ctx, &fstools.WriteFileToolArgs{
		FilePath: "go.mod", Content: "module example.invalid/changed\n",
	})
	require.NoError(t, err)
	writeFile(t, repo, "app.go", "package changed\n")
	diff, err := (GitAdapter{}).Diff(ctx, repo)

	require.NoError(t, err)
	require.Contains(t, diff, "+++ b/go.mod")
	require.Contains(t, diff, "+module example.invalid/changed")
	require.Contains(t, diff, "+++ b/app.go")
	require.Contains(t, diff, "+package changed")
}
