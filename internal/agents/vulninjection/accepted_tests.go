package vulninjection

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"graftyvul/pkg/lib/gitdiff"
)

// LockedAcceptedTests records the sha256 of every accepted feature test file as
// it stands on disk, keyed by the repository-relative path. The workflow calls
// it once the reviewer has accepted the files, so a later submission can be
// compared against the exact bytes the case is graded against.
func LockedAcceptedTests(repoPath string, files []WrittenTestFile) (map[string]string, error) {
	hashes := make(map[string]string, len(files))
	for _, file := range files {
		body, err := os.ReadFile(acceptedTestPath(repoPath, file.Path))
		if err != nil {
			return nil, fmt.Errorf("hash accepted feature test %s: %w", file.Path, err)
		}
		hashes[file.Path] = hex.EncodeToString(hashOf(body))
	}
	return hashes, nil
}

// ChangedAcceptedTests returns the repository-relative paths whose contents no
// longer match the digest LockedAcceptedTests recorded, sorted. A file that
// cannot be read counts as changed.
//
// File permissions cannot enforce this on their own: the case pipeline
// container has no USER, so the injector's write tools run as root and a
// cleared write bit does not stop them.
func ChangedAcceptedTests(repoPath string, hashes map[string]string) []string {
	var changed []string
	for rel, want := range hashes {
		body, err := os.ReadFile(acceptedTestPath(repoPath, rel))
		if err != nil || hex.EncodeToString(hashOf(body)) != want {
			changed = append(changed, rel)
		}
	}
	sort.Strings(changed)
	return changed
}

func acceptedTestPath(repoPath, rel string) string {
	return filepath.Join(repoPath, filepath.FromSlash(rel))
}

func hashOf(body []byte) []byte {
	sum := sha256.Sum256(body)
	return sum[:]
}

// ChangedAcceptedGoTestPackages returns changes to the accepted Go test execution context.
func ChangedAcceptedGoTestPackages(diff string, files []WrittenTestFile, hashes map[string]string) ([]string, error) {
	return changedAcceptedGoTestPackages(diff, files, hashes)
}

func changedAcceptedGoTestPackages(diff string, files []WrittenTestFile, hashes map[string]string) ([]string, error) {
	packages := map[string]bool{}
	accepted := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file.Path, "_test.go") {
			packages[path.Dir(path.Clean(file.Path))] = true
		}
	}
	for name := range hashes {
		name = path.Clean(name)
		if strings.HasSuffix(name, "_test.go") {
			packages[path.Dir(name)] = true
			accepted[name] = true
		}
	}
	if len(packages) == 0 {
		return nil, nil
	}
	names, err := gitdiff.Paths(diff)
	if err != nil {
		return nil, fmt.Errorf("parse accepted Go test execution context: %w", err)
	}
	if strings.TrimSpace(diff) != "" && len(names) == 0 {
		return nil, fmt.Errorf("working-tree diff has no parsed file paths")
	}
	changed := map[string]bool{}
	for _, name := range names {
		name = path.Clean(name)
		switch path.Base(name) {
		case "go.mod", "go.sum", "go.work", "go.work.sum":
			changed[name] = true
		default:
			if packages[path.Dir(name)] && strings.HasSuffix(name, "_test.go") && !accepted[name] {
				changed[name] = true
			}
		}
	}
	out := make([]string, 0, len(changed))
	for name := range changed {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}
