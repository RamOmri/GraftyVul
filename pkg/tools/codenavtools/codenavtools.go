// Package codenavtools holds the tools with which an agent finds where a symbol
// of a repository is defined and used.
package codenavtools

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"graftyvul/pkg/tools"
	"graftyvul/pkg/tools/fstools"
)

const (
	maxSearchedFiles   = 1000
	maxParsedBytes     = 1 << 20
	maxDefinitions     = 5
	maxDefinitionLines = 150
	maxReferences      = 60
	maxReferenceBytes  = 200
)

type SymbolArgs struct {
	Symbol   string `json:"symbol" description:"Name of the function, method, class, type, constant or variable, for example createOrder."`
	FilePath string `json:"filePath,omitempty" description:"File that uses the symbol, relative to the repository root. Results from this file come first."`
}

// CreateContextualDefinitionTool returns the tool that shows the code of a
// symbol's definitions.
func CreateContextualDefinitionTool(root string) tools.Func[SymbolArgs, string] {
	return tools.Func[SymbolArgs, string]{
		Name:        "find_definition_with_context",
		Description: "Find where a symbol of the repository is defined. The result holds the code of each definition with its line numbers.",
		Call: func(ctx context.Context, args SymbolArgs) (string, error) {
			found, err := occurrences(ctx, root, args)
			if err != nil {
				return "", err
			}
			return definitionList(args.Symbol, found), nil
		},
	}
}

// CreateContextualReferencesTool returns the tool that lists the uses of a
// symbol.
func CreateContextualReferencesTool(root string) tools.Func[SymbolArgs, string] {
	return tools.Func[SymbolArgs, string]{
		Name:        "find_references_with_context",
		Description: "Find where a symbol of the repository is used. The result holds the line of each use and the function around it.",
		Call: func(ctx context.Context, args SymbolArgs) (string, error) {
			found, err := occurrences(ctx, root, args)
			if err != nil {
				return "", err
			}
			return referenceList(args.Symbol, found), nil
		},
	}
}

// occurrences returns the definitions and the uses of the symbol in every file
// with a known grammar.
func occurrences(ctx context.Context, root string, args SymbolArgs) ([]occurrence, error) {
	symbol := lastName(args.Symbol)
	if symbol == "" {
		return nil, fmt.Errorf("%q is not the name of a symbol", args.Symbol)
	}
	files, err := fstools.FilesWithText(ctx, root, symbol, maxSearchedFiles)
	if err != nil {
		return nil, err
	}
	asked := filepath.Clean(args.FilePath)
	slices.SortStableFunc(files, func(a, b string) int {
		return cmp.Compare(rank(a == asked), rank(b == asked))
	})

	var found []occurrence
	for _, file := range files {
		grammar, ok := grammars[strings.ToLower(filepath.Ext(file))]
		if !ok {
			continue
		}
		source, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			return nil, err
		}
		if len(source) > maxParsedBytes {
			continue
		}
		inFile, err := grammar.occurrences(ctx, source, symbol, file == asked)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", file, err)
		}
		for i := range inFile {
			inFile[i].file = file
		}
		found = append(found, inFile...)
	}
	return found, nil
}

func rank(first bool) int {
	if first {
		return 0
	}
	return 1
}

// lastName returns the last part of a qualified name such as orders.Create,
// Order::Create or Order#create.
func lastName(symbol string) string {
	parts := strings.FieldsFunc(symbol, func(r rune) bool { return strings.ContainsRune(".:#>- ()", r) })
	if len(parts) == 0 {
		return ""
	}
	return parts[len(parts)-1]
}

func definitionList(symbol string, found []occurrence) string {
	definitions := slices.DeleteFunc(slices.Clone(found), func(o occurrence) bool { return !o.definition })
	if len(definitions) == 0 {
		return fmt.Sprintf("The repository holds no definition of %s. It can come from a dependency.", symbol)
	}
	var out strings.Builder
	for i, definition := range definitions {
		if i == maxDefinitions {
			out.WriteString("More definitions:\n")
		}
		if i >= maxDefinitions {
			fmt.Fprintf(&out, "- %s\n", definition.place())
			continue
		}
		fmt.Fprintf(&out, "%s\n", definition.place())
		lines := strings.Split(definition.text, "\n")
		for offset, line := range lines[:min(len(lines), maxDefinitionLines)] {
			fmt.Fprintf(&out, "%6d\t%s\n", definition.line+offset, line)
		}
		if len(lines) > maxDefinitionLines {
			fmt.Fprintf(&out, "[The definition goes on to line %d.]\n", definition.line+len(lines)-1)
		}
		out.WriteString("\n")
	}
	return strings.TrimRight(out.String(), "\n")
}

func referenceList(symbol string, found []occurrence) string {
	references := slices.DeleteFunc(slices.Clone(found), func(o occurrence) bool { return o.definition })
	if len(references) == 0 {
		return fmt.Sprintf("The repository holds no use of %s.", symbol)
	}
	var out strings.Builder
	for _, reference := range references[:min(len(references), maxReferences)] {
		text := strings.TrimSpace(reference.text)
		if len(text) > maxReferenceBytes {
			text = strings.ToValidUTF8(text[:maxReferenceBytes], "") + "..."
		}
		fmt.Fprintf(&out, "%s: %s\n", reference.place(), text)
	}
	if rest := len(references) - maxReferences; rest > 0 {
		fmt.Fprintf(&out, "[%d more uses. Search with %s to see them.]\n", rest, fstools.GrepToolName)
	}
	return strings.TrimRight(out.String(), "\n")
}
