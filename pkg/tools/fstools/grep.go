package fstools

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"graftyvul/pkg/tools"
)

const (
	defaultGrepLines = 200
	maxGrepBytes     = 40_000
	maxGrepColumns   = 500

	grepFiles   = "files_with_matches"
	grepContent = "content"
	grepCount   = "count"

	// ripgrepNoMatch is the exit code of rg when nothing matches.
	ripgrepNoMatch = 1
)

type GrepToolArgs struct {
	Pattern    string `json:"pattern" description:"Regular expression to search for."`
	Path       string `json:"path,omitempty" description:"File or folder to search in, relative to the repository root. The default is the root."`
	Glob       string `json:"glob,omitempty" description:"Search only files whose path matches this pattern, for example *.ts."`
	Type       string `json:"type,omitempty" description:"Search only files of this ripgrep type, for example py, go, ts, java, cs or ruby."`
	OutputMode string `json:"output_mode,omitempty" enum:"files_with_matches,content,count" description:"files_with_matches lists the files, which is the default. content shows the matching lines. count shows the number of matching lines for each file."`
	IgnoreCase bool   `json:"-i,omitempty" description:"Ignore the case of letters."`
	After      int    `json:"-A,omitempty" description:"Lines to show after each match, in content mode."`
	Before     int    `json:"-B,omitempty" description:"Lines to show before each match, in content mode."`
	Context    int    `json:"context,omitempty" description:"Lines to show before and after each match, in content mode."`
	Multiline  bool   `json:"multiline,omitempty" description:"Let the pattern match across lines, with . matching a line break."`
	HeadLimit  int    `json:"head_limit,omitempty" description:"Number of result lines to return. The default is 200."`
}

// CreateGrepTool returns the tool that searches the files below root with
// ripgrep.
func CreateGrepTool(root string) tools.Func[GrepToolArgs, string] {
	return tools.Func[GrepToolArgs, string]{
		Name: GrepToolName,
		Description: "Search the content of the repository's files with a regular expression. " +
			"Files that .gitignore names and the folders .git and node_modules are not searched.",
		Call: func(ctx context.Context, args GrepToolArgs) (string, error) { return grep(ctx, root, args) },
	}
}

func grep(ctx context.Context, root string, args GrepToolArgs) (string, error) {
	found, cut, err := ripgrep(ctx, root, args)
	if err != nil {
		return "", err
	}
	if len(found) == 0 {
		return noFiles, nil
	}
	if cut {
		found = append(found, "[More lines match. Use a narrower pattern or path, or a higher head_limit.]")
	}
	return strings.Join(found, "\n"), nil
}

// FilesWithText returns the paths, relative to root, of up to limit files that
// hold text.
func FilesWithText(ctx context.Context, root, text string, limit int) ([]string, error) {
	files, _, err := ripgrep(ctx, root, GrepToolArgs{Pattern: regexp.QuoteMeta(text), HeadLimit: limit})
	return files, err
}

// ripgrep returns the first lines that rg prints for args, and whether it
// prints more.
func ripgrep(ctx context.Context, root string, args GrepToolArgs) (found []string, cut bool, err error) {
	full, err := ResolvePathWithinRoot(root, args.Path)
	if err != nil {
		return nil, false, err
	}
	target, err := filepath.Rel(root, full)
	if err != nil {
		return nil, false, err
	}

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	command := exec.CommandContext(ctx, "rg", append(ripgrepOptions(args), "--regexp", args.Pattern, "--", target)...)
	command.Dir = root
	var problems bytes.Buffer
	command.Stderr = &problems
	output, err := command.StdoutPipe()
	if err != nil {
		return nil, false, err
	}
	if err := command.Start(); err != nil {
		return nil, false, err
	}
	found, cut, err = firstLines(output, cmp.Or(max(args.HeadLimit, 0), defaultGrepLines))
	if err != nil || cut {
		stop()
		_ = command.Wait()
		return found, cut, err
	}

	err = command.Wait()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == ripgrepNoMatch {
		return nil, false, nil
	}
	if err != nil && len(found) == 0 {
		return nil, false, fmt.Errorf("search for %q: %w: %s", args.Pattern, err, strings.TrimSpace(problems.String()))
	}
	return found, false, nil
}

func ripgrepOptions(args GrepToolArgs) []string {
	options := []string{
		"--no-config", "--hidden", "--engine", "auto", "--with-filename", "--sort", "path",
		"--max-columns", strconv.Itoa(maxGrepColumns), "--max-columns-preview",
	}
	if args.Glob != "" {
		options = append(options, "--glob", args.Glob)
	}
	options = append(options, "--glob", "!.git", "--glob", "!node_modules")
	if args.Type != "" {
		options = append(options, "--type", args.Type)
	}
	if args.IgnoreCase {
		options = append(options, "--ignore-case")
	}
	if args.Multiline {
		options = append(options, "--multiline", "--multiline-dotall")
	}
	switch cmp.Or(args.OutputMode, grepFiles) {
	case grepContent:
		return append(options, "--line-number", "--no-heading",
			"--after-context", strconv.Itoa(max(args.After, args.Context, 0)),
			"--before-context", strconv.Itoa(max(args.Before, args.Context, 0)))
	case grepCount:
		return append(options, "--count")
	}
	return append(options, "--files-with-matches")
}

// firstLines returns up to limit lines of output, and whether output holds more.
// It takes the "./" off each line, which ripgrep puts before a path.
func firstLines(output io.Reader, limit int) (lines []string, cut bool, err error) {
	reader := bufio.NewReader(output)
	for size := 0; ; {
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, false, err
		}
		if line == "" {
			return lines, false, nil
		}
		size += len(line)
		if len(lines) == limit || size > maxGrepBytes {
			return lines, true, nil
		}
		lines = append(lines, strings.TrimPrefix(strings.TrimSuffix(line, "\n"), "./"))
	}
}
