package fstools

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"graftyvul/pkg/tools"
)

const (
	maxReadLines = 2000
	maxReadBytes = 100_000
	maxLineBytes = 4000

	// sniffedBytes is the part of a file that is searched for a zero byte, which
	// marks a binary file.
	sniffedBytes = 8000
)

type ReadFileToolArgs struct {
	FilePath string `json:"file_path" description:"Path of the file, relative to the repository root."`
	Offset   int    `json:"offset,omitempty" description:"Number of the first line to return. The first line of a file is 1."`
	Limit    int    `json:"limit,omitempty" description:"Number of lines to return. At most 2000, which is also the default."`
}

// CreateReadFileTool returns the tool that reads one file below root.
func CreateReadFileTool(root string) tools.Func[ReadFileToolArgs, string] {
	return tools.Func[ReadFileToolArgs, string]{
		Name: ReadToolName,
		Description: "Read a text file of the repository. Each line of the result starts with its line number and a tab. " +
			"Use offset and limit to read a part of a long file.",
		Call: func(_ context.Context, args ReadFileToolArgs) (string, error) { return readFile(root, args) },
	}
}

func readFile(root string, args ReadFileToolArgs) (string, error) {
	full, err := ResolvePathWithinRoot(root, args.FilePath)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(full)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", fmt.Errorf("%s is a directory. List it with %s or %s", args.FilePath, GetDirectoryTreeToolName, GlobToolName)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", args.FilePath)
	}
	file, err := os.Open(full)
	if err != nil {
		return "", err
	}
	defer file.Close()

	reader := bufio.NewReaderSize(file, sniffedBytes)
	start, err := reader.Peek(sniffedBytes)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if bytes.IndexByte(start, 0) >= 0 {
		return "", fmt.Errorf("%s is a binary file", args.FilePath)
	}
	if len(start) == 0 {
		return "The file is empty.", nil
	}
	return numberedLines(reader, max(args.Offset, 1), min(cmp.Or(max(args.Limit, 0), maxReadLines), maxReadLines))
}

// numberedLines returns up to count lines of reader, from the line number first.
func numberedLines(reader *bufio.Reader, first, count int) (string, error) {
	var out strings.Builder
	for number := 1; ; number++ {
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if line == "" {
			if number <= first {
				return "", fmt.Errorf("the file has only %d lines", number-1)
			}
			return out.String(), nil
		}
		if number < first {
			continue
		}
		if number == first+count || out.Len() > maxReadBytes {
			fmt.Fprintf(&out, "[The file goes on. Read it with offset %d to continue.]\n", number)
			return out.String(), nil
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) > maxLineBytes {
			line = fmt.Sprintf("%s... [cut: this line has %d bytes]", strings.ToValidUTF8(line[:maxLineBytes], ""), len(line))
		}
		fmt.Fprintf(&out, "%6d\t%s\n", number, line)
	}
}
