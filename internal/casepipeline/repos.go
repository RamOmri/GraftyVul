package casepipeline

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"graftyvul/internal/targetrepos"
)

const defaultReposDir = "/benchmarks/repos"

type Repos struct {
	bridge   *targetrepos.Bridge
	reposDir string
}

func NewRepos(bridge *targetrepos.Bridge) *Repos {
	return &Repos{bridge: bridge, reposDir: ReposDir()}
}

// ReposDir is where the vendored base repositories live: BENCHMARK_REPOS_DIR,
// else /benchmarks/repos.
func ReposDir() string {
	if dir := os.Getenv("BENCHMARK_REPOS_DIR"); dir != "" {
		return dir
	}
	return defaultReposDir
}

func (r *Repos) Stage(ctx context.Context, repo, repoPath, patch string) (string, error) {
	if repo == "" || repo == "." || strings.Contains(repo, "..") {
		return "", fmt.Errorf("invalid base repo name %q", repo)
	}
	src := filepath.Join(r.reposDir, repo, "repo")
	if _, err := os.Stat(src); err != nil {
		return "", fmt.Errorf("base repo %s is not vendored at %s: %w", repo, src, err)
	}

	if err := os.RemoveAll(repoPath); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(repoPath), 0o755); err != nil {
		return "", err
	}
	if err := copyTree(src, repoPath); err != nil {
		return "", err
	}

	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.email", "graftyvul@example.invalid"},
		{"config", "user.name", "graftyvul"},
		{"add", "-A"},
		{"commit", "-q", "-m", "base"},
	} {
		if out, err := git(ctx, repoPath, args...); err != nil {
			return "", fmt.Errorf("git %s: %w: %s", args[0], err, out)
		}
	}

	if strings.TrimSpace(patch) == "" {
		return "", nil
	}
	return applyPatch(ctx, repoPath, patch)
}

func (r *Repos) EnsureCheckout(ctx context.Context, repo, repoPath string) error {
	if _, err := os.Stat(filepath.Join(repoPath, ".git")); err == nil {
		return nil
	}
	_, err := r.Stage(ctx, repo, repoPath, "")
	return err
}

func (r *Repos) Scaffold(ctx context.Context, repo, caseDir string) error {
	res, err := r.bridge.CopyScaffold(ctx, repo, caseDir)
	if err != nil {
		return err
	}
	if !res.Success {
		return fmt.Errorf("scaffolding incomplete: failed steps %v, missing files %v",
			res.FailedSteps, res.MissingFiles)
	}
	return nil
}

func (r *Repos) Reset(ctx context.Context, repoPath string, preserve []string) error {
	if _, err := os.Stat(repoPath); err != nil {
		return nil
	}
	if len(preserve) == 0 {
		if out, err := git(ctx, repoPath, "reset", "--hard"); err != nil {
			return fmt.Errorf("git reset: %w: %s", err, out)
		}
		out, err := git(ctx, repoPath, "clean", "-fd")
		if err != nil {
			return fmt.Errorf("git clean: %w: %s", err, out)
		}
		return nil
	}

	args := []string{"checkout", "HEAD", "--", "."}
	for _, p := range preserve {
		args = append(args, ":!"+p+"/")
	}
	if out, err := git(ctx, repoPath, "reset", "HEAD"); err != nil {
		return fmt.Errorf("git reset: %w: %s", err, out)
	}
	if out, err := git(ctx, repoPath, args...); err != nil {
		return fmt.Errorf("git checkout: %w: %s", err, out)
	}
	clean := []string{"clean", "-fd"}
	for _, p := range preserve {
		clean = append(clean, "--exclude", p)
	}
	if out, err := git(ctx, repoPath, clean...); err != nil {
		return fmt.Errorf("git clean: %w: %s", err, out)
	}
	return nil
}

// Diff returns the patch of the working tree against HEAD.
// It also stages each keep path, because git add skips a path that the repository's .gitignore ignores.
func (r *Repos) Diff(ctx context.Context, repoPath string, keep ...string) (string, error) {
	if out, err := git(ctx, repoPath, "add", "."); err != nil {
		return "", fmt.Errorf("git add: %w: %s", err, out)
	}
	if len(keep) > 0 {
		forced := append([]string{"--literal-pathspecs", "add", "--force", "--"}, keep...)
		if out, err := git(ctx, repoPath, forced...); err != nil {
			return "", fmt.Errorf("git add --force: %w: %s", err, out)
		}
	}
	args := []string{"diff", "--cached"}
	for _, exclude := range []string{
		".publish", "node_modules",
		"cookies.txt", "secrets.txt", "secret_backup.db", "backup.tar", ".env.bak", "secret_backup.png",
		"*-app.log", "go.sum",
	} {
		args = append(args, ":(exclude)"+exclude)
	}
	for _, dir := range buildOutputDirs {
		if trackedAtHead(ctx, repoPath, dir) {
			continue
		}
		args = append(args, ":(exclude)"+dir)
	}

	for _, bin := range stagedBinaryFiles(ctx, repoPath) {
		args = append(args, ":(exclude)"+bin)
	}
	return git(ctx, repoPath, args...)
}

func (r *Repos) WorkingTreeDigest(ctx context.Context, repoPath string) (string, error) {
	return GitAdapter{}.WorkingTreeDigest(ctx, repoPath)
}

// buildOutputDirs are dropped from the captured patch only when the target repo
// tracks nothing under them: a repo that keeps its own source in bin/ or
// target/ must still have those edits captured.
var buildOutputDirs = []string{"bin", "obj", "target"}

func trackedAtHead(ctx context.Context, repoPath, dir string) bool {
	out, err := git(ctx, repoPath, "ls-tree", "-r", "--name-only", "HEAD", "--", dir)
	if err != nil {
		return false
	}
	return strings.TrimSpace(out) != ""
}

func stagedBinaryFiles(ctx context.Context, repoPath string) []string {
	out, err := git(ctx, repoPath, "diff", "--cached", "--numstat")
	if err != nil {
		return nil
	}
	return parseBinaryNumstat(out)
}

func parseBinaryNumstat(out string) []string {
	var bins []string
	for line := range strings.SplitSeq(out, "\n") {
		cols := strings.SplitN(line, "\t", 3)
		if len(cols) == 3 && cols[0] == "-" && cols[1] == "-" {
			bins = append(bins, cols[2])
		}
	}
	return bins
}

func (r *Repos) ReadExploitScript(_ context.Context, repoPath string) (string, error) {
	body, err := os.ReadFile(filepath.Join(filepath.Dir(repoPath), "exploit.sh"))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// Apply applies patch to the working tree and fails unless every hunk applies.
func (r *Repos) Apply(ctx context.Context, repoPath, patch string) error {
	cmd := gitCommand(ctx, repoPath, "apply", "--whitespace=nowarn")
	cmd.Stdin = strings.NewReader(patch)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git apply: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func applyPatch(ctx context.Context, repoPath, patch string) (string, error) {
	cmd := gitCommand(ctx, repoPath, "apply", "--reject", "--whitespace=nowarn")
	cmd.Stdin = strings.NewReader(patch)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		return fmt.Sprintf("git apply exited non-zero (%v); the patch did not apply cleanly: %s",
			err, strings.TrimSpace(buf.String())), nil
	}
	return "", nil
}

func git(ctx context.Context, dir string, args ...string) (string, error) {
	out, err := gitCommand(ctx, dir, args...).CombinedOutput()
	return string(out), err
}

func gitCommand(ctx context.Context, dir string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	if abs, err := filepath.Abs(dir); err == nil {
		cmd.Env = append(os.Environ(), "GIT_DIR="+filepath.Join(abs, ".git"), "GIT_WORK_TREE="+abs)
	}
	return cmd
}

func copyTree(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		switch {
		case info.IsDir():
			return os.MkdirAll(target, info.Mode())
		case info.Mode()&os.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if !symlinkWithinTree(src, p, link) {
				return nil
			}
			return os.Symlink(link, target)
		default:
			body, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			return os.WriteFile(target, body, info.Mode())
		}
	})
}

func symlinkWithinTree(root, linkPath, target string) bool {
	resolved := target
	if !filepath.IsAbs(resolved) {
		resolved = filepath.Join(filepath.Dir(linkPath), resolved)
	}
	resolvedAbs, err := filepath.Abs(resolved)
	if err != nil {
		return false
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(rootAbs, resolvedAbs)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}
