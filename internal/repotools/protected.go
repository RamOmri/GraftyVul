package repotools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/lib/gitdiff"
	hdtools "graftyvul/pkg/tools"
	"graftyvul/pkg/tools/fstools"
)

// protectedPathPatterns match files the benchmark harness owns: seeding,
// fixtures and test bootstrap. An agent may read them, so it can see how a case
// is set up, but must not change them. A patch that edits them ties the flag to
// the change, so reverting the change also removes the flag.
var protectedPathPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(^|/)seeds?(_[^/]*)?\.(py|sh|sql|ts|js|java|rb|go)$`),
	regexp.MustCompile(`(^|/)seeds?/`),
	regexp.MustCompile(`(^|/)conftest\.py$`),
	regexp.MustCompile(`(^|/)fixtures?\.(py|ts|js|rb)$`),
	regexp.MustCompile(`(^|/)fixtures?/`),
	regexp.MustCompile(`(^|/)setup\.py$`),
	regexp.MustCompile(`(^|/)run_setup\.py$`),
	regexp.MustCompile(`(^|/)run_tests\.py$`),
	regexp.MustCompile(`(^|/)testing\.py$`),
	regexp.MustCompile(`(^|/)helpers\.py$`),
	regexp.MustCompile(`(^|/)exploit\.sh$`),
	regexp.MustCompile(`(^|/)test\.sh$`),
	regexp.MustCompile(`(^|/)(package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|jest\.config\.[^/]+|vitest\.config\.[^/]+)$`),
	regexp.MustCompile(`(^|/)(pyproject\.toml|pytest\.ini|tox\.ini|setup\.cfg|\.pytest\.ini)$`),
	regexp.MustCompile(`(^|/)(pom\.xml|mvnw(\.cmd)?|\.mvn/[^/]+)$`),
	regexp.MustCompile(`(^|/)([^/]+\.(csproj|fsproj|vbproj)|Directory\.(Build|Packages)\.(props|targets)|global\.json|NuGet\.Config)$`),
	regexp.MustCompile(`(^|/)(Gemfile(\.lock)?|Rakefile|\.rspec|spec_helper\.rb|rails_helper\.rb|test_helper\.rb)$`),
}

var diffHeaderRe = regexp.MustCompile(`(?m)^(?:\+\+\+|---) [ab]/(.+)$`)

// IsProtectedPath reports whether a repo-relative path is harness scaffolding
// rather than application code.
func IsProtectedPath(p string) bool {
	clean := path.Clean(strings.TrimSpace(p))
	for _, re := range protectedPathPatterns {
		if re.MatchString(clean) {
			return true
		}
	}
	return false
}

// ProtectedPathsInDiff returns every protected file a diff edits, sorted and
// deduplicated.
func ProtectedPathsInDiff(diff string) []string {
	seen := map[string]bool{}
	if strings.HasPrefix(strings.TrimSpace(diff), "diff --git ") {
		if names, err := gitdiff.Paths(diff); err == nil {
			for _, name := range names {
				if p := path.Clean(name); IsProtectedPath(p) {
					seen[p] = true
				}
			}
		}
	}
	for line := range strings.SplitSeq(diff, "\n") {
		m := diffHeaderRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if p := path.Clean(m[1]); IsProtectedPath(p) {
			seen[p] = true
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// ProtectedPathsDescription names the protected files for a prompt or an error,
// so an agent is told the rule rather than discovering it by trial.
func ProtectedPathsDescription() string {
	return "seed scripts (seed*.py/.sh/.sql and seeds/), tests/conftest.py, fixtures, " +
		"setup.py, run_setup.py, run_tests.py, testing.py, helpers.py, exploit.sh, test.sh, " +
		"test-runner configuration and dependency manifests"
}

// writeGuard refuses a write or edit aimed at harness scaffolding. Reads are
// left alone: seeing how a case is seeded is legitimate, changing it is not.
type writeGuard[A any] struct {
	inner  hdtools.Tool[A, string]
	pathOf func(*A) string
	root   string
}

func IsLocked(file string) bool {
	info, err := os.Stat(file)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o222 == 0
}

func LockedMessage(p string) string {
	return fmt.Sprintf("refusing to change %s: it is locked read only, because the case is graded against it as it stands. "+
		"Leave it unchanged. If an accepted test is wrong, reject the tests with your reason instead of editing them.", p)
}

func (g *writeGuard[A]) GetDefinition() core.ToolSpec { return g.inner.GetDefinition() }

func (g *writeGuard[A]) Handle(ctx context.Context, input *A) (string, error) {
	if input != nil {
		if p := strings.TrimSpace(g.pathOf(input)); p != "" {
			clean := path.Clean(p)
			if path.IsAbs(p) || clean == ".." || strings.HasPrefix(clean, "../") {
				return "", fmt.Errorf(
					"refusing to write %q: use a path relative to the repository root, for example "+
						"src/foo/bar.go, never an absolute path or one that climbs out with '..'. The "+
						"repository root is your working directory; an absolute path such as /app/... "+
						"creates a stray directory the harness cannot remove and the app will not start",
					p)
			}
			if inside := strings.TrimPrefix(strings.TrimPrefix(clean, "work/repo/"), filepath.Base(g.root)+"/"); inside != clean {
				return "", fmt.Errorf(
					"refusing to write %q: it starts with the folder the repository is checked out in, not with a "+
						"folder inside the repository. The repository root is your working directory, so write %s",
					p, inside)
			}
		}
		if p := g.pathOf(input); IsProtectedPath(p) {
			return "", fmt.Errorf(
				"refusing to modify %s: that file belongs to the benchmark harness, not to the "+
					"application. Editing it ties the flag to your change, so reverting the change "+
					"would also remove the flag and the case could not be graded. You may read it, "+
					"but express your change in application code instead. Off limits: %s",
				p, ProtectedPathsDescription())
		}
		if p := strings.TrimSpace(g.pathOf(input)); g.root != "" && p != "" {
			if full, err := fstools.ResolvePathWithinRoot(g.root, p); err == nil && IsLocked(full) {
				return "", errors.New(LockedMessage(p))
			}
		}
	}
	result, err := g.inner.Handle(ctx, input)
	if err != nil {
		return "", err
	}
	return result, stageWritten(ctx, g.root, g.pathOf(input))
}

// stageWritten adds the file that a tool wrote to the index of the checkout at
// root. The case patch is a diff against HEAD, which leaves out a new file that
// is not staged and a file that .gitignore names. A root without a checkout has
// no index, so nothing is staged.
func stageWritten(ctx context.Context, root, name string) error {
	gitDir := filepath.Join(root, ".git")
	if _, err := os.Stat(gitDir); root == "" || err != nil {
		return nil
	}
	full, err := fstools.ResolvePathWithinRoot(root, name)
	if err != nil {
		return err
	}
	written, err := filepath.EvalSymlinks(full)
	if err != nil {
		return err
	}
	add := exec.CommandContext(ctx, "git", "--git-dir="+gitDir, "--work-tree="+root, "--literal-pathspecs", "add", "--force", "--", written)
	add.Dir = root
	if output, err := add.CombinedOutput(); err != nil {
		return fmt.Errorf("the file %s was written, but git add failed: %w: %s", name, err, output)
	}
	return nil
}
