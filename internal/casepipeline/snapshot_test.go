package casepipeline

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func newRepoWithBase(t *testing.T) string {
	t.Helper()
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
	return repo
}

func TestSnapshotRestoreSurvivesTheCausalRevert(t *testing.T) {
	ctx := t.Context()
	repo := newRepoWithBase(t)
	a := GitAdapter{}

	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("VULN\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "vuln_extra.go"), []byte("VULN2\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tree, err := a.Snapshot(ctx, repo)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if tree == "" {
		t.Fatal("Snapshot returned an empty tree hash")
	}

	if err := a.Reset(ctx, repo); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(repo, "app.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "clean\n" {
		t.Fatalf("revert did not reach the base tree: got %q", got)
	}

	if err := a.RestoreSnapshot(ctx, repo, tree); err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}

	got, err = os.ReadFile(filepath.Join(repo, "app.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "VULN\n" {
		t.Fatalf("tracked injection not restored: got %q, want %q", got, "VULN\n")
	}
	if body, err := os.ReadFile(filepath.Join(repo, "vuln_extra.go")); err != nil {
		t.Fatalf("untracked injected file not restored: %v", err)
	} else if string(body) != "VULN2\n" {
		t.Fatalf("untracked injected file corrupted: got %q", body)
	}
}

func TestDiffStillRendersThePatchAfterRestore(t *testing.T) {
	ctx := t.Context()
	repo := newRepoWithBase(t)
	a := GitAdapter{}
	r := &Repos{}

	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("VULN\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tree, err := a.Snapshot(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Reset(ctx, repo); err != nil {
		t.Fatal(err)
	}
	if err := a.RestoreSnapshot(ctx, repo, tree); err != nil {
		t.Fatal(err)
	}

	diff, err := r.Diff(ctx, repo)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if diff == "" {
		t.Fatal("Diff is empty after a snapshot round-trip: the saved patch would be empty")
	}
	if !strings.Contains(diff, "VULN") {
		t.Fatalf("Diff lost the injection: %q", diff)
	}
}
