// Package gitdiff reads the output of git diff.
package gitdiff

import (
	"fmt"
	"slices"
	"strings"

	"github.com/bluekeyes/go-gitdiff/gitdiff"
)

// Paths returns every path that diff names, sorted and without duplicates. A
// renamed file counts with its old and its new path.
func Paths(diff string) ([]string, error) {
	files, _, err := gitdiff.Parse(strings.NewReader(diff))
	if err != nil {
		return nil, fmt.Errorf("parse the diff: %w", err)
	}
	var paths []string
	for _, file := range files {
		for _, name := range []string{file.OldName, file.NewName} {
			if name != "" {
				paths = append(paths, name)
			}
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths), nil
}
