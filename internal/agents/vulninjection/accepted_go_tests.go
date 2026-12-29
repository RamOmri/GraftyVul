package vulninjection

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"graftyvul/internal/targetrepos"
)

func expectedGoTests(files []WrittenTestFile) ([]targetrepos.ExpectedTestFile, error) {
	if len(files) == 0 {
		return nil, fmt.Errorf("no accepted Go test files")
	}
	manifest := make([]targetrepos.ExpectedTestFile, 0, len(files))
	paths := make(map[string]bool, len(files))
	totalTests := 0
	for _, file := range files {
		if !filepath.IsLocal(file.Path) || !strings.HasSuffix(file.Path, "_test.go") {
			return nil, fmt.Errorf("%q must be a repository-relative _test.go file", file.Path)
		}
		path := filepath.ToSlash(filepath.Clean(file.Path))
		if paths[path] {
			return nil, fmt.Errorf("duplicate accepted Go test file %s", path)
		}
		paths[path] = true

		parsed, err := parser.ParseFile(token.NewFileSet(), path, file.Content, parser.AllErrors)
		if err != nil {
			return nil, fmt.Errorf("parse accepted Go test %s: %w", path, err)
		}
		tests := []string{}
		seen := make(map[string]bool)
		for _, declaration := range parsed.Decls {
			fn, ok := declaration.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Name.Name == "TestMain" || !strings.HasPrefix(fn.Name.Name, "Test") {
				continue
			}
			name := fn.Name.Name
			suffix, _ := utf8.DecodeRuneInString(strings.TrimPrefix(name, "Test"))
			if unicode.IsLower(suffix) {
				return nil, fmt.Errorf("%s: %s is not a discoverable Go test name", path, name)
			}
			if seen[name] {
				return nil, fmt.Errorf("%s declares %s more than once", path, name)
			}
			seen[name] = true
			tests = append(tests, name)
		}
		totalTests += len(tests)
		manifest = append(manifest, targetrepos.ExpectedTestFile{Path: path, Tests: tests})
	}
	if totalTests == 0 {
		return nil, fmt.Errorf("accepted Go files declare no Test functions")
	}
	return manifest, nil
}
