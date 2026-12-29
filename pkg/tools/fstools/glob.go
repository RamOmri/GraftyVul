package fstools

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"

	"graftyvul/pkg/tools"
)

const (
	maxGlobFiles = 200
	noFiles      = "No files found"
)

type GlobToolArgs struct {
	Pattern string `json:"pattern" description:"Pattern of the path, for example **/*.ts or src/**/*_test.go. ** stands for any number of folders."`
	Path    string `json:"path,omitempty" description:"Folder to search in, relative to the repository root. The default is the root."`
}

// CreateGlobTool returns the tool that finds files below root by their path.
func CreateGlobTool(root string) tools.Func[GlobToolArgs, string] {
	return tools.Func[GlobToolArgs, string]{
		Name: GlobToolName,
		Description: "Find files of the repository by a pattern of their path. The result lists the newest files first. " +
			"The folders .git and node_modules are not searched.",
		Call: func(ctx context.Context, args GlobToolArgs) (string, error) { return glob(ctx, root, args) },
	}
}

func glob(ctx context.Context, root string, args GlobToolArgs) (string, error) {
	folder, err := ResolvePathWithinRoot(root, args.Path)
	if err != nil {
		return "", err
	}
	pattern := strings.TrimPrefix(strings.TrimPrefix(args.Pattern, folder+"/"), "./")
	if !doublestar.ValidatePattern(pattern) {
		return "", fmt.Errorf("the pattern %q is not valid", args.Pattern)
	}

	type match struct {
		name    string
		changed time.Time
	}
	var matches []match
	err = filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			if path == folder {
				return err
			}
			return nil
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "node_modules" {
				return fs.SkipDir
			}
			return ctx.Err()
		}
		below, err := filepath.Rel(folder, path)
		if err != nil || !doublestar.MatchUnvalidated(pattern, filepath.ToSlash(below)) {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return nil
		}
		name, err := filepath.Rel(root, path)
		matches = append(matches, match{name: name, changed: info.ModTime()})
		return err
	})
	if err != nil {
		return "", err
	}
	if len(matches) == 0 {
		return noFiles, nil
	}

	slices.SortStableFunc(matches, func(a, b match) int { return b.changed.Compare(a.changed) })
	names := make([]string, 0, len(matches))
	for _, found := range matches[:min(len(matches), maxGlobFiles)] {
		names = append(names, found.name)
	}
	if rest := len(matches) - maxGlobFiles; rest > 0 {
		names = append(names, fmt.Sprintf("[%d more files match. Use a narrower pattern.]", rest))
	}
	return strings.Join(names, "\n"), nil
}
