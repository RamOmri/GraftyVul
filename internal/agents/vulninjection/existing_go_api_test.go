package vulninjection

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func writeExistingGoFixture(t *testing.T, root, name, content string) {
	t.Helper()
	file := filepath.Join(root, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))
	require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
}

func TestExistingGoAssignmentError(t *testing.T) {
	const declarations = `package logger
type Logger struct{}
func NewLogger() (*Logger, error) { return nil, nil }
func Pair() (first, second int) { return }
func Triple() (int, string, error) { return 0, "", nil }
func Named() (value int, err error) { return }
func Flush() {}
func Generic[T any]() (T, error) { var value T; return value, nil }
var Callback = func() (*Logger, error) { return nil, nil }
func (*Logger) Method() (*Logger, error) { return nil, nil }
`
	tests := []struct {
		name       string
		importLine string
		body       string
		want       string
	}{
		{
			name: "constructor return error cannot be dropped",
			body: "instance := logger.NewLogger()",
			want: "feature_test.go:4:2: assignment mismatch: " +
				"1 values on the left but logger.NewLogger returns 2 values",
		},
		{
			name: "constructor error captured",
			body: "instance, err := logger.NewLogger()",
		},
		{
			name: "blank target counts",
			body: "instance, _ := logger.NewLogger()",
		},
		{
			name: "ordinary assignment",
			body: "var instance *logger.Logger; instance = logger.NewLogger()",
			want: "feature_test.go:4:31: assignment mismatch: " +
				"1 values on the left but logger.NewLogger returns 2 values",
		},
		{
			name: "variable declaration",
			body: "var instance = logger.NewLogger()",
			want: "feature_test.go:4:6: assignment mismatch: " +
				"1 values on the left but logger.NewLogger returns 2 values",
		},
		{
			name:       "explicit import alias",
			importLine: `import log "example.test/target/logger"`,
			body:       "instance := log.NewLogger()",
			want: "feature_test.go:4:2: assignment mismatch: " +
				"1 values on the left but log.NewLogger returns 2 values",
		},
		{
			name:       "declared package name differs from directory",
			importLine: `import "example.test/target/logging"`,
			body:       "instance := logger.NewLogger()",
			want: "feature_test.go:4:2: assignment mismatch: " +
				"1 values on the left but logger.NewLogger returns 2 values",
		},
		{
			name: "grouped named results",
			body: "value := logger.Pair()",
			want: "feature_test.go:4:2: assignment mismatch: " +
				"1 values on the left but logger.Pair returns 2 values",
		},
		{
			name: "separately named results",
			body: "value := logger.Named()",
			want: "feature_test.go:4:2: assignment mismatch: " +
				"1 values on the left but logger.Named returns 2 values",
		},
		{
			name: "unnamed results",
			body: "value, err := logger.Triple()",
			want: "feature_test.go:4:2: assignment mismatch: " +
				"2 values on the left but logger.Triple returns 3 values",
		},
		{
			name: "no result",
			body: "value := logger.Flush()",
			want: "feature_test.go:4:2: assignment mismatch: " +
				"1 values on the left but logger.Flush returns 0 values",
		},
		{
			name: "generic function",
			body: "value := logger.Generic[int]()",
			want: "feature_test.go:4:2: assignment mismatch: " +
				"1 values on the left but logger.Generic returns 2 values",
		},
		{
			name: "parenthesized call",
			body: "value := (logger.NewLogger)()",
			want: "feature_test.go:4:2: assignment mismatch: " +
				"1 values on the left but logger.NewLogger returns 2 values",
		},
		{
			name: "planned function does not exist yet",
			body: "value := logger.PlannedFunction()",
		},
		{
			name:       "planned package does not exist yet",
			importLine: `import "example.test/target/planned"`,
			body:       "value := planned.NewLogger()",
		},
		{
			name:       "external module not loaded",
			importLine: `import logger "external.test/logger"`,
			body:       "value := logger.NewLogger()",
		},
		{
			name:       "module prefix must end at path separator",
			importLine: `import "example.test/target-other/logger"`,
			body:       "value := logger.NewLogger()",
		},
		{
			name: "import shadowed by local variable",
			body: "logger := struct{ NewLogger func() int }{}; " +
				"value := logger.NewLogger()",
		},
		{
			name: "import shadowed by parameter",
			body: "_ = func(logger interface{ NewLogger() int }) { " +
				"value := logger.NewLogger() }",
		},
		{
			name: "methods not confused with functions",
			body: "value := logger.Method()",
		},
		{
			name: "function variables not inferred",
			body: "value := logger.Callback()",
		},
		{
			name: "multiple right hand expressions not inferred",
			body: "value, err := logger.NewLogger(), nil",
		},
		{
			name:       "dot import not inferred",
			importLine: `import . "example.test/target/logger"`,
			body:       "value := NewLogger()",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := t.TempDir()
			writeExistingGoFixture(t, repo, "go.mod",
				"module example.test/target\n")
			writeExistingGoFixture(t, repo, "logger/logger.go", declarations)
			writeExistingGoFixture(t, repo, "logging/logger.go", declarations)
			if tt.importLine == "" {
				tt.importLine = `import "example.test/target/logger"`
			}
			content := "package feature_test\n" + tt.importLine +
				"\nfunc test() {\n\t" + tt.body + "\n}\n"

			got := existingGoAssignmentError(repo, "feature_test.go", content)

			require.Equal(t, tt.want, got)
		})
	}
}

func TestExistingGoAssignmentErrorModuleBoundaries(t *testing.T) {
	tests := []struct {
		name       string
		files      map[string]string
		path       string
		importPath string
		want       string
	}{
		{
			name: "nearest nested module",
			files: map[string]string{
				"go.mod":         "module example.test/parent\n",
				"app/go.mod":     "module example.test/app\n",
				"app/api/api.go": "package api\nfunc New() (int, error) { return 0, nil }",
			},
			path:       "app/new/feature_test.go",
			importPath: "example.test/app/api",
			want: "app/new/feature_test.go:3:14: assignment mismatch: " +
				"1 values on the left but api.New returns 2 values",
		},
		{
			name: "parent module cannot claim nested module files",
			files: map[string]string{
				"go.mod":     "module example.test/parent\n",
				"api/go.mod": "module example.test/other\n",
				"api/api.go": "package api\nfunc New() (int, error) { return 0, nil }",
			},
			path:       "feature_test.go",
			importPath: "example.test/parent/api",
		},
		{
			name: "root package import",
			files: map[string]string{
				"go.mod": "module example.test/target\n",
				"api.go": "package api\nfunc New() (int, error) { return 0, nil }",
			},
			path:       "feature_test.go",
			importPath: "example.test/target",
			want: "feature_test.go:3:14: assignment mismatch: " +
				"1 values on the left but api.New returns 2 values",
		},
		{
			name: "no module available",
			files: map[string]string{
				"api/api.go": "package api\nfunc New() (int, error) { return 0, nil }",
			},
			path:       "feature_test.go",
			importPath: "example.test/target/api",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := t.TempDir()
			for name, content := range tt.files {
				writeExistingGoFixture(t, repo, name, content)
			}
			content := "package feature_test\nimport \"" + tt.importPath +
				"\"\nfunc test(){ value := api.New() }"

			got := existingGoAssignmentError(repo, tt.path, content)

			require.Equal(t, tt.want, got)
		})
	}
}

func TestExistingGoAssignmentErrorUncertainSignatures(t *testing.T) {
	tests := []struct {
		name  string
		base  string
		extra string
		body  string
		want  string
	}{
		{
			name:  "different platform return counts",
			extra: "api_windows.go",
			body:  "package api\nfunc New() int { return 0 }",
		},
		{
			name:  "build tag alternative return counts",
			extra: "tagged.go",
			body: "//go:build custom\n\npackage api\n" +
				"func New() (int, int, error) { return 0, 0, nil }",
		},
		{
			name:  "unconditional package names differ",
			base:  "api.go",
			extra: "other.go",
			body:  "package other\nfunc New() int { return 0 }",
		},
		{
			name:  "ambiguous function variable alternative",
			base:  "api.go",
			extra: "other.go",
			body:  "package api\nvar New = func() int { return 0 }",
		},
		{
			name:  "ambiguous type conversion alternative",
			base:  "api.go",
			extra: "other.go",
			body:  "package api\ntype New int",
		},
		{
			name:  "existing source cannot be parsed",
			base:  "api.go",
			extra: "broken.go",
			body:  "package api\nfunc New(",
		},
		{
			name:  "test file does not define production API",
			base:  "api.go",
			extra: "api_test.go",
			body:  "package api_test\nfunc New() int { return 0 }",
			want: "feature_test.go:3:14: assignment mismatch: " +
				"1 values on the left but api.New returns 2 values",
		},
		{
			name:  "identical platform return counts are still conditional",
			extra: "api_windows.go",
			body:  "package api\nfunc New() (int, error) { return 0, nil }",
		},
		{
			name:  "ambiguous unconditional return counts",
			base:  "api.go",
			extra: "other.go",
			body:  "package api\nfunc New() int { return 0 }",
		},
		{
			name:  "unconditional API with unrelated platform functions",
			base:  "api.go",
			extra: "api_windows.go",
			body:  "package api\nfunc Other() int { return 0 }",
			want: "feature_test.go:3:14: assignment mismatch: " +
				"1 values on the left but api.New returns 2 values",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := t.TempDir()
			writeExistingGoFixture(t, repo, "go.mod",
				"module example.test/target\n")
			if tt.base == "" {
				tt.base = "api_linux.go"
			}
			writeExistingGoFixture(t, repo, "api/"+tt.base,
				"package api\nfunc New() (int, error) { return 0, nil }")
			writeExistingGoFixture(t, repo, "api/"+tt.extra, tt.body)
			content := "package feature_test\n" +
				"import \"example.test/target/api\"\n" +
				"func test(){ value := api.New() }"

			got := existingGoAssignmentError(repo, "feature_test.go", content)

			require.Equal(t, tt.want, got)
		})
	}
}

func TestExistingGoAssignmentErrorLeavesConditionalAPIsUnknown(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		header  string
		imports string
	}{
		{name: "Windows only", file: "api_windows.go"},
		{name: "Linux only", file: "api_linux.go"},
		{name: "amd64 only", file: "api_amd64.go"},
		{name: "arm64 only", file: "api_arm64.go"},
		{name: "combined platform", file: "api_windows_amd64.go"},
		{
			name:   "positive build tag",
			file:   "api.go",
			header: "//go:build custom\n\n",
		},
		{
			name:   "negative build tag",
			file:   "api.go",
			header: "//go:build !windows\n\n",
		},
		{
			name:   "legacy positive build tag",
			file:   "api.go",
			header: "// +build custom\n\n",
		},
		{
			name:   "legacy negative build tag",
			file:   "api.go",
			header: "// +build !windows\n\n",
		},
		{
			name:    "implicit cgo requirement",
			file:    "api.go",
			imports: "import \"C\"\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := t.TempDir()
			writeExistingGoFixture(t, repo, "go.mod",
				"module example.test/target\n")
			writeExistingGoFixture(t, repo, "api/common.go", "package api\n")
			writeExistingGoFixture(t, repo, "api/"+tt.file,
				tt.header+"package api\n"+tt.imports+
					"func New() (int, error) { return 0, nil }")
			content := "package feature_test\n" +
				"import \"example.test/target/api\"\n" +
				"func test(){ value := api.New() }"

			got := existingGoAssignmentError(repo, "feature_test.go", content)

			require.Empty(t, got)
		})
	}
}

func TestExistingGoAssignmentErrorRejectsEscapingPaths(t *testing.T) {
	for _, target := range []string{"module", "package", "source"} {
		t.Run(target, func(t *testing.T) {
			repo, outside := t.TempDir(), t.TempDir()
			writeExistingGoFixture(t, repo, "go.mod",
				"module example.test/target\n")
			writeExistingGoFixture(t, outside, "go.mod",
				"module example.test/target\n")
			writeExistingGoFixture(t, outside, "api/api.go",
				"package api\nfunc New() (int, error) { return 0, nil }")
			switch target {
			case "module":
				writeExistingGoFixture(t, repo, "api/api.go",
					"package api\nfunc New() (int, error) { return 0, nil }")
				require.NoError(t, os.Remove(filepath.Join(repo, "go.mod")))
				require.NoError(t, os.Symlink(filepath.Join(outside, "go.mod"),
					filepath.Join(repo, "go.mod")))
			case "package":
				require.NoError(t, os.Symlink(filepath.Join(outside, "api"),
					filepath.Join(repo, "api")))
			case "source":
				require.NoError(t, os.Mkdir(filepath.Join(repo, "api"), 0o755))
				require.NoError(t, os.Symlink(filepath.Join(outside, "api/api.go"),
					filepath.Join(repo, "api/api.go")))
			}
			content := "package feature_test\n" +
				"import \"example.test/target/api\"\n" +
				"func test(){ value := api.New() }"

			got := existingGoAssignmentError(repo, "feature_test.go", content)

			require.Empty(t, got)
		})
	}
}

func TestExistingGoAssignmentErrorFollowsInternalSymlink(t *testing.T) {
	repo := t.TempDir()
	writeExistingGoFixture(t, repo, "go.mod", "module example.test/target\n")
	writeExistingGoFixture(t, repo, "shared/api.go",
		"package api\nfunc New() (int, error) { return 0, nil }")
	require.NoError(t, os.Symlink("shared", filepath.Join(repo, "api")))
	content := "package feature_test\n" +
		"import \"example.test/target/api\"\n" +
		"func test(){ value := api.New() }"

	got := existingGoAssignmentError(repo, "feature_test.go", content)

	require.Equal(t, "feature_test.go:3:14: assignment mismatch: "+
		"1 values on the left but api.New returns 2 values", got)
}

func TestGoRedeclarationError(t *testing.T) {
	const refusal = "Go refuses a package that declares a name twice, so the whole suite would fail to compile. " +
		"Reuse the existing declaration or rename yours, then write the file again."
	const buildFails = " Go would refuse to build the tests, so the whole suite would fail. Fix this, then write the file again."
	const testMainRule = "A package and its external test package build into one test binary, which takes one TestMain. " +
		"Delete your TestMain and do not rename it. "
	tests := []struct {
		name     string
		filePath string
		content  string
		staged   []WrittenTestFile
		want     string
	}{
		{
			name:     "a mock an existing test already declares is refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\ntype MockService struct{}\n",
			want:     "REJECTED: svc/search_test.go declares MockService, which the same package already declares in svc/handler_test.go. " + refusal,
		},
		{
			name:     "a function and a method the package already declares are refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc setupRouter() {}\n\nfunc (s *Server) Search() {}\n",
			want: "REJECTED: svc/search_test.go declares setupRouter, Server.Search, which the same package already declares in " +
				"svc/handler_test.go and svc/handler.go. " + refusal,
		},
		{
			name:     "a method on a parenthesized receiver the package already declares is refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc (s (*Server)) Search() {}\n",
			want:     "REJECTED: svc/search_test.go declares Server.Search, which the same package already declares in svc/handler.go. " + refusal,
		},
		{
			name:     "methods on generic receivers the package already declares are refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc (s *Store[T]) Get() {}\n\nfunc (p Pair[K, V]) Get() {}\n",
			want:     "REJECTED: svc/search_test.go declares Store.Get, Pair.Get, which the same package already declares in svc/generic.go. " + refusal,
		},
		{
			name:     "methods with the same name on different parenthesized receivers are allowed",
			filePath: "svc/search_test.go",
			content:  "package svc\n\ntype Builder struct{}\n\nfunc (b (*Builder)) Get() {}\n",
		},
		{
			name:     "a method named init the package already declares is refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc (s *Server) init() {}\n",
			want:     "REJECTED: svc/search_test.go declares Server.init, which the same package already declares in svc/handler.go. " + refusal,
		},
		{
			name:     "a name only the external test package declares is allowed",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc helper() {}\n",
		},
		{
			name:     "a name only a build constrained file declares is allowed",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc constrained() {}\n",
		},
		{
			name:     "a name only a file for another system declares is allowed",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc onlyWindowsByName() {}\n",
		},
		{
			name:     "replacing the file that declares the name is allowed",
			filePath: "svc/handler_test.go",
			content:  "package svc\n\ntype MockService struct{}\n",
		},
		{
			name:     "a staged rewrite of the file that declares the name is allowed",
			filePath: "svc/search_test.go",
			content:  "package svc\n\ntype MockService struct{}\n",
			staged:   []WrittenTestFile{{Path: "svc/handler_test.go", Content: "package svc\n"}},
		},
		{
			name:     "init and blank names may repeat",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc init() {}\n\nfunc _() {}\n\nvar _ = 1\n\ntype _ struct{}\n",
		},
		{
			name:     "a name another staged file declares is refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc newFixture() {}\n",
			staged:   []WrittenTestFile{{Path: "svc/fixture_test.go", Content: "package svc\n\nfunc newFixture() {}\n"}},
			want:     "REJECTED: svc/search_test.go declares newFixture, which the same package already declares in svc/fixture_test.go. " + refusal,
		},
		{
			name:     "a name the file declares twice is refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc newFixture() {}\n\nfunc newFixture() {}\n",
			want:     "REJECTED: svc/search_test.go declares newFixture more than once. Keep one declaration." + buildFails,
		},
		{
			name:     "a standard library name a sibling imports is refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc http() {}\n",
			want:     "REJECTED: svc/search_test.go declares http, but svc/client.go imports \"net/http\" under that name. Rename your declaration." + buildFails,
		},
		{
			name:     "a standard library name with a major version a sibling imports is refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc rand() {}\n",
			want:     "REJECTED: svc/search_test.go declares rand, but svc/random.go imports \"math/rand/v2\" under that name. Rename your declaration." + buildFails,
		},
		{
			name:     "a module package name a sibling imports is refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nvar logger = 1\n",
			want:     "REJECTED: svc/search_test.go declares logger, but svc/client.go imports \"example.test/target/logging\" under that name. Rename your declaration." + buildFails,
		},
		{
			name:     "a name a third party import could hold is not guessed",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nvar client = 1\n",
		},
		{
			name:     "a name a dotless module outside the standard library could hold is not guessed",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nvar logging = 1\n",
		},
		{
			name:     "a module root package name a sibling imports is refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nvar rootpkg = 1\n",
			want:     "REJECTED: svc/search_test.go declares rootpkg, but svc/rooted.go imports \"example.test/target\" under that name. Rename your declaration." + buildFails,
		},
		{
			name:     "two blank imports are allowed",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nimport (\n\t_ \"embed\"\n\t_ \"net/http/pprof\"\n)\n",
		},
		{
			name:     "a name a linux only file declares is refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc onlyLinux() {}\n",
			want:     "REJECTED: svc/search_test.go declares onlyLinux, which the same package already declares in svc/onlylinux_linux_test.go. " + refusal,
		},
		{
			name:     "a name a staged linux only file declares is refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc stagedLinux() {}\n",
			staged:   []WrittenTestFile{{Path: "svc/staged_linux_test.go", Content: "package svc\n\nfunc stagedLinux() {}\n"}},
			want:     "REJECTED: svc/search_test.go declares stagedLinux, which the same package already declares in svc/staged_linux_test.go. " + refusal,
		},
		{
			name:     "a name only a staged file for another system declares is allowed",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nfunc stagedWindows() {}\n",
			staged:   []WrittenTestFile{{Path: "svc/staged_windows_test.go", Content: "package svc\n\nfunc stagedWindows() {}\n"}},
		},
		{
			name:     "a written file for another system is not checked",
			filePath: "svc/search_windows_test.go",
			content:  "package svc\n\ntype MockService struct{}\n",
		},
		{
			name:     "a written file in a folder Go ignores for its leading underscore is not checked",
			filePath: "svc/_old/search_test.go",
			content:  "package svc\n\ntype MockService struct{}\n",
		},
		{
			name:     "a written file built for this Go release is checked",
			filePath: "svc/b_test.go",
			content:  "//go:build go1.21\n\npackage svc\n\ntype MockService struct{}\n",
			want:     "REJECTED: svc/b_test.go declares MockService, which the same package already declares in svc/handler_test.go. " + refusal,
		},
		{
			name:     "a written file built only before this Go release is not checked",
			filePath: "svc/b_test.go",
			content:  "//go:build !go1.21\n\npackage svc\n\ntype MockService struct{}\n",
		},
		{
			name:     "a written file built without cgo is checked",
			filePath: "svc/b_test.go",
			content:  "//go:build !cgo\n\npackage svc\n\ntype MockService struct{}\n",
			want:     "REJECTED: svc/b_test.go declares MockService, which the same package already declares in svc/handler_test.go. " + refusal,
		},
		{
			name:     "a written file built only with cgo is not checked",
			filePath: "svc/b_test.go",
			content:  "//go:build cgo\n\npackage svc\n\ntype MockService struct{}\n",
		},
		{
			name:     "a written file in a folder Go ignores for its leading dot is not checked",
			filePath: "svc/.old/search_test.go",
			content:  "package svc\n\ntype MockService struct{}\n",
		},
		{
			name:     "written content replaces an ignored file on disk and is checked",
			filePath: "svc/disk_test.go",
			content:  "package svc\n\ntype MockService struct{}\n",
			want:     "REJECTED: svc/disk_test.go declares MockService, which the same package already declares in svc/handler_test.go. " + refusal,
		},
		{
			name:     "a written file under testdata is not checked",
			filePath: "svc/testdata/b.go",
			content:  "package main\n\nfunc main() {}\n",
		},
		{
			name:     "an import named like a sibling's declaration is refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nimport setupRouter \"strings\"\n\nvar _ = setupRouter.ToUpper\n",
			want:     "REJECTED: svc/search_test.go imports \"strings\" as setupRouter, but svc/handler_test.go declares setupRouter. Import it under another name." + buildFails,
		},
		{
			name:     "a file whose own import and declaration share a name is refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nimport \"strings\"\n\nvar strings = 1\n",
			want:     "REJECTED: svc/search_test.go imports \"strings\" as strings and also declares strings. Import it under another name." + buildFails,
		},
		{
			name:     "two imports under one name are refused",
			filePath: "svc/search_test.go",
			content:  "package svc\n\nimport (\n\t\"crypto/rand\"\n\t\"math/rand\"\n)\n\nvar _ = rand.Read\n",
			want:     "REJECTED: svc/search_test.go imports both \"crypto/rand\" and \"math/rand\" as rand. Import one of them under another name." + buildFails,
		},
		{
			name:     "a TestMain beside a staged external test TestMain is refused",
			filePath: "svc/main_test.go",
			content:  "package svc\n\nimport \"testing\"\n\nfunc TestMain(m *testing.M) {}\n",
			staged:   []WrittenTestFile{{Path: "svc/setup_test.go", Content: "package svc_test\n\nimport \"testing\"\n\nfunc TestMain(m *testing.M) {}\n"}},
			want: "REJECTED: svc/main_test.go declares TestMain, and svc/setup_test.go declares one for the same test binary. " +
				testMainRule + "Move its setup into the TestMain in svc/setup_test.go." + buildFails,
		},
		{
			name:     "an external TestMain beside a staged package TestMain is refused",
			filePath: "svc/setup_test.go",
			content:  "package svc_test\n\nimport \"testing\"\n\nfunc TestMain(m *testing.M) {}\n",
			staged:   []WrittenTestFile{{Path: "svc/main_test.go", Content: "package svc\n\nimport \"testing\"\n\nfunc TestMain(m *testing.M) {}\n"}},
			want: "REJECTED: svc/setup_test.go declares TestMain, and svc/main_test.go declares one for the same test binary. " +
				testMainRule + "Move its setup into the TestMain in svc/main_test.go." + buildFails,
		},
		{
			name:     "a TestMain beside a repository TestMain is refused",
			filePath: "other/setup_test.go",
			content:  "package other_test\n\nimport \"testing\"\n\nfunc TestMain(m *testing.M) {}\n",
			want: "REJECTED: other/setup_test.go declares TestMain, and other/main_test.go declares one for the same test binary. " +
				testMainRule + "Do the setup inside each test or in a helper the tests call." + buildFails,
		},
		{
			name:     "a TestMain beside an ordinary test named TestMain is allowed",
			filePath: "svc/setup_test.go",
			content:  "package svc_test\n\nimport \"testing\"\n\nfunc TestMain(m *testing.M) {}\n",
			staged:   []WrittenTestFile{{Path: "svc/main_test.go", Content: "package svc\n\nimport \"testing\"\n\nfunc TestMain(t *testing.T) {}\n"}},
		},
		{
			name:     "a TestMain beside a non test file's TestMain is allowed",
			filePath: "svc/setup_test.go",
			content:  "package svc_test\n\nimport \"testing\"\n\nfunc TestMain(m *testing.M) {}\n",
			staged:   []WrittenTestFile{{Path: "svc/testmain.go", Content: "package svc\n\nimport \"testing\"\n\nfunc TestMain(m *testing.M) {}\n"}},
		},
		{
			name:     "a non test file's TestMain beside an external test TestMain is allowed",
			filePath: "svc/testmain.go",
			content:  "package svc\n\nimport \"testing\"\n\nfunc TestMain(m *testing.M) {}\n",
			staged:   []WrittenTestFile{{Path: "svc/setup_test.go", Content: "package svc_test\n\nimport \"testing\"\n\nfunc TestMain(m *testing.M) {}\n"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			writeExistingGoFixture(t, root, "go.mod", "module example.test/target\n")
			writeExistingGoFixture(t, root, "logging/logger.go", "package logger\n")
			writeExistingGoFixture(t, root, "other/main_test.go", "package other\n\nimport \"testing\"\n\nfunc TestMain(m *testing.M) {}\n")
			writeExistingGoFixture(t, root, "svc/handler.go", "package svc\n\ntype Server struct{}\n\nfunc (s *Server) Search() {}\n\nfunc (s *Server) init() {}\n\nfunc init() {}\n")
			writeExistingGoFixture(t, root, "svc/handler_test.go", "package svc\n\ntype MockService struct{}\n\nfunc setupRouter() {}\n\nfunc _() {}\n\nvar _ = 2\n\ntype _ struct{}\n")
			writeExistingGoFixture(t, root, "svc/client.go", "package svc\n\nimport (\n\t\"net/http\"\n\n\t\"example.test/target/logging\"\n)\n\n"+
				"type Client struct{}\n\nfunc (c (*Client)) Get() {}\n\nvar _, _ = http.Get, logger.Name\n")
			writeExistingGoFixture(t, root, "svc/random.go", "package svc\n\nimport \"math/rand/v2\"\n\nvar _ = rand.IntN\n")
			writeExistingGoFixture(t, root, "svc/store.go", "package svc\n\nimport \"go.etcd.io/etcd/client/v3\"\n\nvar _ = clientv3.New\n")
			writeExistingGoFixture(t, root, "svc/generic.go", "package svc\n\ntype Store[T any] struct{}\n\nfunc (s *Store[T]) Get() {}\n\n"+
				"type Pair[K comparable, V any] struct{}\n\nfunc (p Pair[K, V]) Get() {}\n")
			writeExistingGoFixture(t, root, "svc/external_test.go", "package svc_test\n\nfunc helper() {}\n")
			writeExistingGoFixture(t, root, "svc/constrained_test.go", "//go:build !windows\n\npackage svc\n\nfunc constrained() {}\n")
			writeExistingGoFixture(t, root, "svc/onlywin_windows_test.go", "package svc\n\nfunc onlyWindowsByName() {}\n")
			writeExistingGoFixture(t, root, "svc/onlylinux_linux_test.go", "package svc\n\nfunc onlyLinux() {}\n")
			writeExistingGoFixture(t, root, "svc/shared.go", "package svc\n\nimport \"shared/logging\"\n\nvar _ = logger.Info\n")
			writeExistingGoFixture(t, root, "root.go", "package rootpkg\n")
			writeExistingGoFixture(t, root, "svc/rooted.go", "package svc\n\nimport \"example.test/target\"\n\nvar _ = rootpkg.Version\n")
			writeExistingGoFixture(t, root, "svc/testdata/a.go", "package main\n\nfunc main() {}\n")
			writeExistingGoFixture(t, root, "svc/_old/handler_test.go", "package svc\n\ntype MockService struct{}\n")
			writeExistingGoFixture(t, root, "svc/.old/handler_test.go", "package svc\n\ntype MockService struct{}\n")
			writeExistingGoFixture(t, root, "svc/disk_test.go", "//go:build ignore\n\npackage svc\n\nfunc diskOnly() {}\n")

			require.Equal(t, tt.want, goRedeclarationError(root, tt.filePath, tt.content, tt.staged))
		})
	}
}
