// Package fstools holds the tools with which an agent reads, searches and
// changes the files of one repository.
package fstools

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	ReadToolName             = "Read"
	WriteToolName            = "Write"
	EditToolName             = "Edit"
	GlobToolName             = "Glob"
	GrepToolName             = "Grep"
	GetDirectoryTreeToolName = "get_directory_tree"
)

var (
	ErrOutsideRoot  = errors.New("the path is outside the repository")
	ErrGitDirectory = errors.New("the path is inside a .git directory")
)

// ResolvePathWithinRoot returns the absolute path of a file that an agent
// names. The name is relative to root, or an absolute path below root.
func ResolvePathWithinRoot(root, name string) (string, error) {
	full := filepath.Join(root, name)
	if below, err := filepath.Rel(root, name); err == nil && filepath.IsLocal(below) {
		full = filepath.Join(root, below)
	}
	if err := ValidatePathWithinRoot(root, full); err != nil {
		return "", fmt.Errorf("resolve path %q: %w", name, err)
	}
	return full, nil
}

// ValidatePathWithinRoot returns an error when destination, with its symbolic
// links followed, is outside root or inside a .git directory. The destination
// does not have to exist.
func ValidatePathWithinRoot(root, destination string) error {
	realRoot, err := followLinks(root)
	if err != nil {
		return err
	}
	realDestination, err := followLinks(destination)
	if err != nil {
		return err
	}
	below, err := filepath.Rel(realRoot, realDestination)
	if err != nil || !filepath.IsLocal(below) {
		return ErrOutsideRoot
	}
	if slices.ContainsFunc(strings.Split(below, string(filepath.Separator)), isGitDirectory) {
		return ErrGitDirectory
	}
	return nil
}

func isGitDirectory(name string) bool { return strings.EqualFold(name, ".git") }

// followLinks returns path without symbolic links. The last parts of path do
// not have to exist.
func followLinks(path string) (string, error) {
	followed, err := filepath.EvalSymlinks(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return followed, err
	}
	if _, err := os.Lstat(path); err == nil {
		return "", fmt.Errorf("%s is a link to a file that does not exist", path)
	}
	parent, err := followLinks(filepath.Dir(path))
	return filepath.Join(parent, filepath.Base(path)), err
}
