package fstools

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"graftyvul/pkg/tools"
)

type WriteFileToolArgs struct {
	FilePath string `json:"file_path" description:"Path of the file, relative to the repository root."`
	Content  string `json:"content" description:"The whole new content of the file."`
}

// CreateWriteFileTool returns the tool that writes one file below root.
func CreateWriteFileTool(root string) tools.Func[WriteFileToolArgs, string] {
	return tools.Func[WriteFileToolArgs, string]{
		Name: WriteToolName,
		Description: "Write a file of the repository. The content replaces the file when it exists. Missing folders are created. " +
			"Use " + EditToolName + " to change a part of a file.",
		Call: func(_ context.Context, args WriteFileToolArgs) (string, error) {
			return writeFile(root, args.FilePath, args.Content)
		},
	}
}

func writeFile(root, name, content string) (string, error) {
	full, err := ResolvePathWithinRoot(root, name)
	if err != nil {
		return "", err
	}
	verb := "Updated"
	if _, err := os.Stat(full); errors.Is(err, fs.ErrNotExist) {
		verb = "Created"
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s %s.", verb, name), nil
}

type EditFilesToolArgs struct {
	FilePath   string `json:"file_path" description:"Path of the file, relative to the repository root."`
	OldString  string `json:"old_string" description:"The text to replace, copied exactly from the file without the line numbers. Leave it empty to create a new file."`
	NewString  string `json:"new_string" description:"The text to put in its place."`
	ReplaceAll bool   `json:"replace_all,omitempty" description:"Replace every occurrence. By default old_string must occur once."`
}

// CreateEditFilesTool returns the tool that replaces text in one file below
// root.
func CreateEditFilesTool(root string) tools.Func[EditFilesToolArgs, string] {
	return tools.Func[EditFilesToolArgs, string]{
		Name: EditToolName,
		Description: "Replace text in a file of the repository. old_string must match the file exactly, with its whitespace, " +
			"and must occur once unless replace_all is set.",
		Call: func(_ context.Context, args EditFilesToolArgs) (string, error) { return editFile(root, args) },
	}
}

func editFile(root string, args EditFilesToolArgs) (string, error) {
	if args.OldString == args.NewString {
		return "", errors.New("old_string and new_string are the same, so there is nothing to change")
	}
	full, err := ResolvePathWithinRoot(root, args.FilePath)
	if err != nil {
		return "", err
	}
	content, err := os.ReadFile(full)
	if args.OldString == "" && (errors.Is(err, fs.ErrNotExist) || err == nil && len(content) == 0) {
		return writeFile(root, args.FilePath, args.NewString)
	}
	if err != nil {
		return "", err
	}
	if args.OldString == "" {
		return "", fmt.Errorf("old_string is empty, and %s has content. Give the text to replace", args.FilePath)
	}

	text, before, after := string(content), args.OldString, args.NewString
	if lines := strings.Count(text, "\n"); lines > 0 && strings.Count(text, "\r\n") == lines {
		before, after = withCarriageReturns(before), withCarriageReturns(after)
	}
	count := strings.Count(text, before)
	switch {
	case count == 0:
		return "", fmt.Errorf("%s does not hold old_string. Read the file again and copy the text exactly, without the line numbers", args.FilePath)
	case count > 1 && !args.ReplaceAll:
		return "", fmt.Errorf("%s holds old_string %d times. Add lines around it to name one place, or set replace_all", args.FilePath, count)
	}
	return writeFile(root, args.FilePath, strings.ReplaceAll(text, before, after))
}

func withCarriageReturns(text string) string {
	return strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")
}
