package casepipeline

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func gitInRepo(t *testing.T, repo string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = repo
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
}

func writeFile(t *testing.T, repo, rel, body string) {
	t.Helper()
	path := filepath.Join(repo, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDiffKeepsSourceTrackedUnderABuildDirName(t *testing.T) {
	ctx := t.Context()
	repo := newRepoWithBase(t)
	writeFile(t, repo, "bin/handler.go", "package bin\n")
	gitInRepo(t, repo, "add", "-A")
	gitInRepo(t, repo, "commit", "-q", "-m", "source under bin")

	writeFile(t, repo, "bin/handler.go", "package bin\n\nfunc Vulnerable() {}\n")

	diff, err := (&Repos{}).Diff(ctx, repo)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if !strings.Contains(diff, "bin/handler.go") {
		t.Fatalf("diff dropped source the repo tracks under bin/:\n%s", diff)
	}
}

func TestDiffKeepsANamedFileTheRepositoryIgnores(t *testing.T) {
	const (
		test   = "tests/UnitTests/ApplicationCore/Services/BackupRestoreServiceTests/Restore.cs"
		output = "tests/UnitTests/ApplicationCore/Services/BackupRestoreServiceTests/Restore.log"
	)
	tests := []struct {
		name string
		keep []string
		want bool
	}{
		{name: "git add leaves an ignored test file out", want: false},
		{name: "a kept test file is in the patch", keep: []string{test}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := newRepoWithBase(t)
			writeFile(t, repo, ".gitignore", "Backup*/\n")
			gitInRepo(t, repo, "add", "-A")
			gitInRepo(t, repo, "commit", "-q", "-m", "ignore backups")
			writeFile(t, repo, "app.go", "vulnerable\n")
			writeFile(t, repo, test, "public class Restore {}\n")
			writeFile(t, repo, output, "build output\n")

			diff, err := (&Repos{}).Diff(t.Context(), repo, tt.keep...)

			require.NoError(t, err)
			require.Contains(t, diff, "+++ b/app.go\n")
			require.Equal(t, tt.want, strings.Contains(diff, "+++ b/"+test+"\n"))
			require.NotContains(t, diff, output)
		})
	}
}

func TestDiffDropsGeneratedBuildOutput(t *testing.T) {
	ctx := t.Context()
	repo := newRepoWithBase(t)
	writeFile(t, repo, "app.go", "vulnerable\n")
	writeFile(t, repo, "bin/generated.txt", "build output\n")
	writeFile(t, repo, "target/generated.txt", "build output\n")

	diff, err := (&Repos{}).Diff(ctx, repo)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if !strings.Contains(diff, "app.go") {
		t.Fatalf("diff dropped the source edit:\n%s", diff)
	}
	for _, unwanted := range []string{"bin/generated.txt", "target/generated.txt"} {
		if strings.Contains(diff, unwanted) {
			t.Errorf("diff captured build output %s:\n%s", unwanted, diff)
		}
	}
}

func TestDiffDropsHarnessPlantedSecrets(t *testing.T) {
	ctx := t.Context()
	repo := newRepoWithBase(t)
	writeFile(t, repo, "app.go", "vulnerable\n")
	planted := []string{"secrets.txt", ".env.bak", "secret_backup.db", "backup.tar", "secret_backup.png"}
	for _, name := range planted {
		writeFile(t, repo, name, "SECRET_TOKEN=NU11IFI3D\n")
	}

	diff, err := (&Repos{}).Diff(ctx, repo)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if !strings.Contains(diff, "app.go") {
		t.Fatalf("diff dropped the source edit:\n%s", diff)
	}
	for _, name := range planted {
		if strings.Contains(diff, name) {
			t.Errorf("diff captured harness-planted secret %s, which would reach the reviewer and the committed case:\n%s", name, diff)
		}
	}
}
