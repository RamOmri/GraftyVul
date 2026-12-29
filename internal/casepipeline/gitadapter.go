package casepipeline

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type GitAdapter struct{}

func (GitAdapter) Diff(ctx context.Context, repoPath string) (string, error) {
	out, err := git(ctx, repoPath, "diff", "HEAD")
	if err != nil {
		return "", fmt.Errorf("git diff: %w: %s", err, out)
	}
	return out, nil
}

// WorkingTreeDigest identifies the whole working tree against HEAD, so two
// rounds can be compared for having produced the same thing.
//
// It includes tracked and untracked files without changing the index.
func (GitAdapter) WorkingTreeDigest(ctx context.Context, repoPath string) (string, error) {
	tracked, err := git(ctx, repoPath, "diff", "HEAD")
	if err != nil {
		return "", fmt.Errorf("git diff HEAD: %w: %s", err, tracked)
	}

	listed, err := git(ctx, repoPath, "ls-files", "--others", "--exclude-standard")
	if err != nil {
		return "", fmt.Errorf("git ls-files --others: %w: %s", err, listed)
	}

	sum := sha256.New()
	sum.Write([]byte(tracked))

	names := strings.Fields(listed)
	sort.Strings(names)
	for _, name := range names {
		body, err := os.ReadFile(filepath.Join(repoPath, name))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", fmt.Errorf("read untracked %s: %w", name, err)
		}
		sum.Write([]byte("\x00" + name + "\x00"))
		sum.Write(body)
	}

	return hex.EncodeToString(sum.Sum(nil)), nil
}

func (GitAdapter) RestoreCheckout(ctx context.Context, repoPath, ref, path string) error {
	out, err := git(ctx, repoPath, "--literal-pathspecs", "checkout", ref, "--", path)
	if err != nil {
		return fmt.Errorf("git checkout %s -- %s: %w: %s", ref, path, err, out)
	}
	return nil
}

func (GitAdapter) Reset(ctx context.Context, repoPath string) error {
	if out, err := git(ctx, repoPath, "reset", "--hard"); err != nil {
		return fmt.Errorf("git reset --hard: %w: %s", err, out)
	}
	if out, err := git(ctx, repoPath, "clean", "-fd"); err != nil {
		return fmt.Errorf("git clean -fd: %w: %s", err, out)
	}
	return nil
}

func (GitAdapter) Snapshot(ctx context.Context, repoPath string) (string, error) {
	if out, err := git(ctx, repoPath, "add", "-A"); err != nil {
		return "", fmt.Errorf("git add -A: %w: %s", err, out)
	}
	out, err := git(ctx, repoPath, "write-tree")
	if err != nil {
		return "", fmt.Errorf("git write-tree: %w: %s", err, out)
	}
	tree := strings.TrimSpace(out)
	if tree == "" {
		return "", fmt.Errorf("git write-tree returned no hash")
	}
	return tree, nil
}

func (GitAdapter) RestoreSnapshot(ctx context.Context, repoPath, tree string) error {
	if out, err := git(ctx, repoPath, "read-tree", "-u", "--reset", tree); err != nil {
		return fmt.Errorf("git read-tree %s: %w: %s", tree, err, out)
	}
	return nil
}

func (GitAdapter) ApplyPatch(ctx context.Context, repoPath, patch string) error {
	cmd := gitCommand(ctx, repoPath, "apply", "--reject")
	cmd.Stdin = strings.NewReader(patch)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git apply: %w: %s", err, stderr.String())
	}
	return nil
}
