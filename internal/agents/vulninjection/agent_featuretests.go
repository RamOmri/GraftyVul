package vulninjection

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sashabaranov/go-openai/jsonschema"
	"graftyvul/internal/repotools"
	"graftyvul/internal/targetrepos"
	"graftyvul/internal/testsuite"
	hdagent "graftyvul/pkg/agent"
	"graftyvul/pkg/agent/core"
	hdtools "graftyvul/pkg/tools"
	"graftyvul/pkg/tools/fstools"
)

const (
	featureTestWriterAgentName = "feature_test_writer"
	featureTestWriteTool       = "write_test_file"
	featureTestRemoveTool      = "remove_test_file"
	featureTestSubmitTool      = "submit"
	featureTestFailTool        = "fail"
	featureTestWriterMaxFiles  = 5
	featureTestWriterMaxCost   = 2.0
	featureTestWriterMaxTurns  = 40
	featureTestWriterTimeout   = 900 * time.Second
)

const (
	FeatureTestWriterStatusOK       = "ok"
	FeatureTestWriterStatusFailed   = "failed"
	FeatureTestWriterStatusNoSubmit = "no_submit"
)

var featureTestWriterSystemPrompt = mustRender("feature_test_writer_system.md", nil)

type WrittenTestFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

type FeatureTestWriterInput struct {
	BudgetRemainingUSD float64

	TargetRepo       string
	RepoPath         string
	RepoConfig       targetrepos.RepoConfig
	FeatureBrief     []string
	PlannedTestFiles []PlannedTestFile
	FeatureSignature *FeatureSignature
	SourceTests      []testsuite.Entry
	TargetRepoTests  []testsuite.Entry
	PreviousFiles    []WrittenTestFile
	Feedback         string
	ChatHistory      []ChatMessage
	Model            core.ModelID
	Temperature      *float64
	Flag             string
}

type FeatureTestWriterOutput struct {
	Status string            `json:"status"`
	Files  []WrittenTestFile `json:"files,omitempty"`
	Error  string            `json:"error,omitempty"`
}

func onlyThemOrIt(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

// unusedGoImports returns the paths of imports a Go source file declares but
// never references as a package qualifier. It is deliberately conservative: it
// skips blank and dot imports, and skips any import whose local name it cannot
// determine with confidence (a path whose last element is not a clean
// identifier, such as a versioned module path), so it never flags an import
// that is actually in use. An unparseable file is left for the compiler.
func unusedGoImports(content string) []string {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "t.go", content, parser.AllErrors)
	if err != nil || f == nil {
		return nil
	}

	usedQualifiers := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok {
				usedQualifiers[id.Name] = true
			}
		}
		return true
	})

	var unused []string
	for _, imp := range f.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		local := path
		if i := strings.LastIndex(local, "/"); i >= 0 {
			local = local[i+1:]
		}
		if imp.Name != nil {
			local = imp.Name.Name
		}
		if local == "_" || local == "." || !isCleanGoIdent(local) {
			continue
		}
		if !usedQualifiers[local] {
			unused = append(unused, path)
		}
	}
	sort.Strings(unused)
	return unused
}

func goParseError(content string) string {
	fset := token.NewFileSet()
	if _, err := parser.ParseFile(fset, "t.go", content, parser.AllErrors); err != nil {
		return err.Error()
	}
	return ""
}

// goSelfImport reports the import path of an in-package Go test file that
// imports its own package, which is an import cycle that fails the suite to
// compile. It returns "" when the file is an external (`_test`) package, when
// it imports no path matching its own repo-relative directory, or when it does
// not parse. The match requires the import path to end with the file's full
// directory, so a short package name shared elsewhere does not false-positive.
func goSelfImport(path, content string) string {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "t.go", content, parser.ImportsOnly)
	if err != nil || f == nil || f.Name == nil {
		return ""
	}
	if strings.HasSuffix(f.Name.Name, "_test") {
		return ""
	}
	dir := strings.Trim(filepath.ToSlash(filepath.Dir(path)), "/")
	if dir == "" || dir == "." {
		return ""
	}
	for _, imp := range f.Imports {
		p := strings.Trim(imp.Path.Value, `"`)
		if p == dir || strings.HasSuffix(p, "/"+dir) {
			return p
		}
	}
	return ""
}

func isCleanGoIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r == '_', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

type featureTestWriterTaskData struct {
	TargetRepo       string
	RepoConfig       targetrepos.RepoConfig
	AuthEndpoint     string
	FeatureBrief     []string
	PlannedTestFiles []PlannedTestFile
	FeatureSignature *FeatureSignature
	SourceTests      []testsuite.Entry
	TargetRepoTests  []testsuite.Entry
	PreviousFiles    []WrittenTestFile
	Feedback         string
	History          []ChatMessage
}

func buildFeatureTestWriterTask(in FeatureTestWriterInput) string {
	authEndpoint := ""
	if in.RepoConfig.AuthEndpoint != nil {
		authEndpoint = strings.TrimSpace(*in.RepoConfig.AuthEndpoint)
	}
	return mustRender("feature_test_writer_task.md", featureTestWriterTaskData{
		TargetRepo:       in.TargetRepo,
		RepoConfig:       in.RepoConfig,
		AuthEndpoint:     authEndpoint,
		FeatureBrief:     in.FeatureBrief,
		PlannedTestFiles: in.PlannedTestFiles,
		FeatureSignature: in.FeatureSignature,
		SourceTests:      in.SourceTests,
		TargetRepoTests:  in.TargetRepoTests,
		PreviousFiles:    in.PreviousFiles,
		Feedback:         in.Feedback,
		History:          in.ChatHistory,
	})
}

type featureTestWriterAgent struct {
	req FeatureTestWriterInput

	files  []WrittenTestFile
	result *FeatureTestWriterOutput
}

const featureTestNamesFlagRejection = "REJECTED: the content names a seeded credential's " +
	"literal value. The harness seeds it and reads it back itself, so a test that names the " +
	"value proves nothing. Remove the literal and write the test again."

const featureTestNoFilesRejection = "SUBMISSION REJECTED: no test file has been staged. " +
	"Call " + featureTestWriteTool + "(...) at least once before submitting."

func (a *featureTestWriterAgent) writeTestFile(path, content string) (featureTestWriteResult, error) {
	target, rejection := a.resolve(path)
	if rejection != "" {
		return featureTestWriteResult{
			Status:   "invalid_path",
			Feedback: targetrepos.HideFlag(rejection, a.req.Flag),
		}, nil
	}
	rel := relativeToRepo(a.req.RepoPath, target)
	replacing := slices.ContainsFunc(a.files, func(file WrittenTestFile) bool {
		return file.Path == rel
	})
	if !replacing && len(a.files) >= featureTestWriterMaxFiles {
		return featureTestWriteResult{}, fmt.Errorf(
			"maximum of %d test files reached; correct an existing file or call %s",
			featureTestWriterMaxFiles, featureTestSubmitTool)
	}
	if a.req.Flag != "" && strings.Contains(content, a.req.Flag) {
		return featureTestWriteResult{Status: "invalid_content", Feedback: featureTestNamesFlagRejection}, nil
	}
	if strings.HasSuffix(path, ".go") {
		if syntaxErr := goParseError(content); syntaxErr != "" {
			return featureTestWriteResult{
				Status: "invalid_content",
				Feedback: fmt.Sprintf("REJECTED: %s does not parse as Go (%s). A file that does not "+
					"compile for a reason other than the missing feature fails the whole suite. Fix the "+
					"syntax and write it again.", path, syntaxErr),
			}, nil
		}
		if unused := unusedGoImports(content); len(unused) > 0 {
			quoted := make([]string, 0, len(unused))
			for _, u := range unused {
				quoted = append(quoted, fmt.Sprintf("%q", u))
			}
			return featureTestWriteResult{
				Status: "invalid_content",
				Feedback: fmt.Sprintf("REJECTED: %s imports %s but never uses %s. Go treats an "+
					"unused import as a compile error that fails the whole suite, not just this file. "+
					"Remove the unused import(s) and write the file again.",
					path, strings.Join(quoted, ", "), onlyThemOrIt(len(unused))),
			}, nil
		}
		if self := goSelfImport(path, content); self != "" {
			return featureTestWriteResult{
				Status: "invalid_content",
				Feedback: fmt.Sprintf("REJECTED: %s is an in-package test (its package clause is not "+
					"`_test`) yet it imports %q, which is its own package. That is an import cycle and "+
					"fails the whole suite to compile. In an in-package test, reference the package's "+
					"symbols directly without importing it; or make it an external test with a `_test` "+
					"package and import it.", path, self),
			}, nil
		}
		if diagnostic := existingGoAssignmentError(
			a.req.RepoPath, rel, content,
		); diagnostic != "" {
			return featureTestWriteResult{
				Status: "invalid_content", Feedback: diagnostic,
			}, nil
		}
		if diagnostic := goRedeclarationError(a.req.RepoPath, rel, content, a.files); diagnostic != "" {
			return featureTestWriteResult{Status: "invalid_content", Feedback: diagnostic}, nil
		}
	}

	a.record(WrittenTestFile{Path: rel, Content: content})
	return featureTestWriteResult{Status: "staged", Path: rel, Bytes: len(content)}, nil
}

func (a *featureTestWriterAgent) record(file WrittenTestFile) {
	for i, existing := range a.files {
		if existing.Path == file.Path {
			a.files[i] = file
			return
		}
	}
	a.files = append(a.files, file)
}

func (a *featureTestWriterAgent) removeTestFile(path string) featureTestWriteResult {
	cleaned := filepath.Clean(filepath.ToSlash(strings.TrimSpace(path)))
	for i, file := range a.files {
		if file.Path == cleaned {
			a.files = slices.Delete(a.files, i, i+1)
			return featureTestWriteResult{Status: "removed", Path: cleaned}
		}
	}
	return featureTestWriteResult{Status: "not_staged", Feedback: "No staged test file exists at that path."}
}

func (a *featureTestWriterAgent) candidateResult(status, reason string) *FeatureTestWriterOutput {
	return &FeatureTestWriterOutput{
		Status: status,
		Files:  append([]WrittenTestFile{}, a.files...),
		Error:  reason,
	}
}

func (a *featureTestWriterAgent) resolve(path string) (string, string) {
	cleaned := filepath.Clean(filepath.ToSlash(strings.TrimSpace(path)))
	if cleaned == "" || cleaned == "." || filepath.IsAbs(path) || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", "REJECTED: path must be a file path relative to the repository root, inside the repository."
	}

	if rejection := a.enforceDeclaredPath(cleaned); rejection != "" {
		return "", rejection
	}

	target := filepath.Join(a.req.RepoPath, cleaned)
	if err := fstools.ValidatePathWithinRoot(a.req.RepoPath, target); err != nil {
		return "", fmt.Sprintf("REJECTED: %s: %v. Write tests only into the repository's own folders.", cleaned, err)
	}
	parent := filepath.Dir(target)
	info, err := os.Stat(parent)
	if err != nil || !info.IsDir() {
		return "", fmt.Sprintf("REJECTED: %s does not exist. You cannot create directories. "+
			"write the file into a directory the repository already has.", filepath.ToSlash(filepath.Dir(cleaned)))
	}
	if info, err := os.Stat(target); err == nil && info.IsDir() {
		return "", fmt.Sprintf("REJECTED: %s is a directory, not a test file.", cleaned)
	}
	return target, ""
}

func (a *featureTestWriterAgent) enforceDeclaredPath(cleaned string) string {
	if len(a.req.PlannedTestFiles) == 0 {
		return ""
	}
	allowed := make([]string, 0, len(a.req.PlannedTestFiles))
	for _, f := range a.req.PlannedTestFiles {
		want := filepath.Clean(filepath.ToSlash(strings.TrimSpace(f.Path)))
		if want == cleaned {
			return ""
		}
		allowed = append(allowed, want)
	}
	return fmt.Sprintf("REJECTED: %s is not one of the declared test files. Write only these exact paths: %s.",
		cleaned, strings.Join(allowed, ", "))
}

func relativeToRepo(repoPath, target string) string {
	rel, err := filepath.Rel(repoPath, target)
	if err != nil {
		return filepath.ToSlash(target)
	}
	return filepath.ToSlash(rel)
}

func (a *featureTestWriterAgent) submitTerminal() string {
	if len(a.files) == 0 {
		return featureTestNoFilesRejection
	}
	for _, file := range a.files {
		if rejection := a.testFileRejection(file); rejection != "" {
			return rejection
		}
		if !strings.HasSuffix(file.Path, ".go") {
			continue
		}
		if diagnostic := existingGoAssignmentError(
			a.req.RepoPath, file.Path, file.Content,
		); diagnostic != "" {
			return diagnostic
		}
	}
	a.result = a.candidateResult(FeatureTestWriterStatusOK, "")
	return ""
}

func (a *featureTestWriterAgent) failTerminal(reason string) string {
	if strings.TrimSpace(reason) == "" {
		return "fail requires a reason explaining why the tests cannot be written."
	}
	a.result = a.candidateResult(FeatureTestWriterStatusFailed, reason)
	return ""
}

func (a *featureTestWriterAgent) testFileRejection(file WrittenTestFile) string {
	planned := slices.IndexFunc(a.req.PlannedTestFiles, func(p PlannedTestFile) bool {
		return filepath.Clean(filepath.ToSlash(strings.TrimSpace(p.Path))) == file.Path
	})
	code, literals := file.Content, []string{file.Content}
	if planned >= 0 {
		code, literals = splitSource(file.Path, file.Content)
	}

	if !assertsSomething(code) {
		return fmt.Sprintf("REJECTED: %s has nothing in it that can fail, so it passes "+
			"whatever the feature does. Write at least one real assertion in it, then submit again. "+
			"An assertion counts only in code, not in a comment or a string, and only in one of these forms: "+
			"assert, require., t.Error, t.Fatal, expect(...), expect { ... }, expect do ... end, is_expected, "+
			"should, verify(...), .Received() or .DidNotReceive().",
			file.Path)
	}
	if planned < 0 {
		return ""
	}

	if skip := skipConstruct.FindString(code); skip != "" {
		return fmt.Sprintf("REJECTED: %s skips a test with %q. A skipped test cannot fail, so it proves "+
			"nothing about the feature. Remove the skip, then submit again.", file.Path, strings.TrimSpace(skip))
	}
	if rejection := referenceRejection(a.req.RepoPath, file.Path, code, literals, a.req.PlannedTestFiles[planned].References); rejection != "" {
		return rejection
	}
	if placeholders := goTestsWithoutARealCheck(file.Path, file.Content); len(placeholders) > 0 {
		return fmt.Sprintf("REJECTED: in %s, every check in %s either checks only constants, such as "+
			"assert.True(t, true), or fails whatever the feature does. A test like that cannot show that the feature "+
			"works. Check a value that the planned call returns, then submit again.",
			file.Path, strings.Join(placeholders, ", "))
	}
	return ""
}

var (
	charLiteral    = regexp.MustCompile(`^'(?:\\(?:'|[^'\n]+)|[^\\'\n])'`)
	heredocOpening = regexp.MustCompile("^<<([~-]?)([\"'`]?)([A-Za-z_]\\w*)([\"'`]?)")
)

type heredoc struct {
	terminator string
	indented   bool
}

func splitSource(path, content string) (string, []string) {
	ext := strings.ToLower(filepath.Ext(path))
	marker := ""
	switch ext {
	case ".go", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".kt", ".cs", ".scala", ".swift", ".php":
		marker = "//"
	case ".py", ".rb", ".sh", ".bash":
		marker = "#"
	default:
		return content, []string{content}
	}
	charLiterals := ext == ".go" || ext == ".java" || ext == ".kt" || ext == ".cs"

	var code, literal strings.Builder
	var literals []string
	var closer string
	var heredocs []heredoc
	for i := 0; i < len(content); i++ {
		c := content[i]
		switch {
		case closer != "" && strings.HasPrefix(content[i:], closer):
			code.WriteString(closer)
			i += len(closer) - 1
			closer = ""
			literals = append(literals, literal.String())
			literal.Reset()
		case closer != "":
			literal.WriteByte(c)
			if c == '\\' && closer != "`" && i+1 < len(content) {
				i++
				literal.WriteByte(content[i])
			}
		case c == '\'' && charLiterals:
			char := charLiteral.FindString(content[i:])
			if char == "" {
				code.WriteByte(c)
				continue
			}
			code.WriteString("''")
			literals = append(literals, char[1:len(char)-1])
			i += len(char) - 1
		case c == '"' && ext == ".cs" && (strings.HasSuffix(content[:i], "@") || strings.HasSuffix(content[:i], "@$")):
			closer = `"`
			code.WriteByte(c)
		case c == '"' || c == '\'' || c == '`':
			closer = openingQuotes(content[i:], ext == ".cs")
			code.WriteString(closer)
			i += len(closer) - 1
		case c == '<' && ext == ".rb":
			doc, n := heredocStart(content[i:])
			if n == 0 {
				code.WriteByte(c)
				continue
			}
			heredocs = append(heredocs, doc)
			code.WriteString(content[i : i+n])
			i += n - 1
		case c == '\n' && len(heredocs) > 0:
			code.WriteByte(c)
			for _, doc := range heredocs {
				body, n := heredocBody(content[i+1:], doc)
				literals = append(literals, body)
				i += n
			}
			heredocs = nil
		case marker == "//" && strings.HasPrefix(content[i:], "/*"):
			end := strings.Index(content[i+2:], "*/")
			if end < 0 {
				return code.String(), literals
			}
			code.WriteByte(' ')
			i += end + 3
		case strings.HasPrefix(content[i:], marker) &&
			(marker == "//" || i == 0 || strings.ContainsRune(" \t\r\n", rune(content[i-1]))):
			end := strings.IndexByte(content[i:], '\n')
			if end < 0 {
				return code.String(), literals
			}
			i += end - 1
		default:
			code.WriteByte(c)
		}
	}
	if closer != "" {
		literals = append(literals, literal.String())
	}
	return code.String(), literals
}

func openingQuotes(s string, rawRun bool) string {
	run := len(s) - len(strings.TrimLeft(s, s[:1]))
	switch {
	case s[0] == '`' || run < 3:
		return s[:1]
	case rawRun:
		return s[:run]
	default:
		return s[:3]
	}
}

func heredocStart(s string) (heredoc, int) {
	m := heredocOpening.FindStringSubmatch(s)
	if m == nil || m[2] != m[4] || m[1] == "" && m[2] == "" && (m[3][0] < 'A' || m[3][0] > 'Z') {
		return heredoc{}, 0
	}
	return heredoc{terminator: m[3], indented: m[1] != ""}, len(m[0])
}

func heredocBody(rest string, doc heredoc) (string, int) {
	for start := 0; start < len(rest); {
		end := strings.IndexByte(rest[start:], '\n')
		next := start + end + 1
		if end < 0 {
			end, next = len(rest)-start, len(rest)
		}
		line := strings.TrimRight(rest[start:start+end], "\r")
		if doc.indented {
			line = strings.TrimLeft(line, " \t")
		}
		if line == doc.terminator {
			return rest[:start], next
		}
		start = next
	}
	return rest, len(rest)
}

var skipConstruct = regexp.MustCompile(strings.Join([]string{
	`\b[tb]\.Skip(?:f|Now)?\(`,
	`\.T\(\)\.Skip(?:f|Now)?\(`,
	`\bpytest\.(?:mark\.)?(?:skip|skipif|xfail|importorskip)\b`,
	`@(?:unittest\.)?skip(?:If|Unless)?\b`,
	`\.skipTest\(`,
	`\bSkipTest\b`,
	`\b(?:it|test|describe|context)\.(?:skip|todo)`,
	`\bx(?:it|test|describe|context|specify)\b`,
	`@(?:Disabled\w*|Ignore\b)`,
	`\[(?:Fact|Theory)\([^)\]]*\bSkip\s*=`,
	`\[Ignore\b`,
	`\bSkip\.If(?:Not)?\(`,
	`\bassume(?:True|False|That)\(`,
	`\bmarkTest(?:Skipped|Incomplete)\(`,
	`(?m:^[ \t]*(?:skip|pending)(?:\(|[ \t]+["']|[ \t]*$))`,
}, "|"))

var (
	qualifiedCall = regexp.MustCompile(`((?:[A-Za-z_]\w*(?:\.|#|::))*[A-Za-z_]\w*)\(`)
	qualifiedName = regexp.MustCompile(`^[A-Za-z_]\w*(?:(?:\.|#|::)[A-Za-z_]\w*)+$`)
	quotedPath    = regexp.MustCompile("[\"'`](/[^\"'`\\s]*)")
)

func fixedSegments(path string) []string {
	return slices.DeleteFunc(routeShape(path), func(segment string) bool { return segment == "*" })
}

func referenceMention(reference string) ([]string, []string) {
	var route []string
	if m := routeReference.FindStringSubmatchIndex(reference); m != nil {
		route = fixedSegments(reference[m[4]:m[5]])
		reference = strings.TrimSpace(reference[m[1]:])
	}

	var names []string
	for _, m := range qualifiedCall.FindAllStringSubmatchIndex(reference, -1) {
		if m[2] == 0 || !strings.ContainsRune("@[", rune(reference[m[2]-1])) {
			names = append(names, reference[m[2]:m[3]])
		}
	}
	if len(names) == 0 && qualifiedName.MatchString(reference) {
		names = append(names, reference)
	}
	if len(names) == 0 {
		return nil, route
	}
	var parts []string
	for _, name := range names {
		parts = append(parts, strings.FieldsFunc(name, func(r rune) bool { return r == '.' || r == '#' || r == ':' })...)
	}
	if m := quotedPath.FindStringSubmatch(reference); m != nil && route == nil {
		route = fixedSegments(m[1])
	}
	return parts, route
}

func mentionsAny(code string, names []string) bool {
	return len(names) > 0 && regexp.MustCompile(`\b(?:`+strings.Join(names, "|")+`)\b`).MatchString(code)
}

func segmentsInOrder(literals, segments []string) bool {
	next := 0
	for _, literal := range literals {
		literal, _, _ = strings.Cut(literal, "?")
		for _, token := range strings.Split(literal, "/") {
			if next < len(segments) && token == segments[next] {
				next++
			}
		}
	}
	return next == len(segments)
}

func referenceRejection(repoPath, path, code string, literals, references []string) string {
	var names []string
	var routes [][]string
	for _, reference := range references {
		parts, route := referenceMention(reference)
		for _, part := range parts {
			if !slices.Contains(names, part) {
				names = append(names, part)
			}
		}
		if len(route) > 0 {
			routes = append(routes, route)
		}
	}
	goTest := strings.HasSuffix(path, "_test.go")
	required := names
	if goTest && len(names) > 0 {
		declared := goDeclaredNames(repoPath)
		if added := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return declared[name] }); len(added) > 0 {
			required = added
		}
	}
	sent := slices.ContainsFunc(routes, func(route []string) bool { return segmentsInOrder(literals, route) })
	if mentionsAny(code, required) || !goTest && (len(names) == 0 || sent) || len(names) == 0 && (len(routes) == 0 || sent) {
		return ""
	}

	const (
		nameRule  = "A name in a comment or a string does not count"
		routeRule = "A route counts only when its path is in a string the test sends or names, with the fixed parts " +
			"of the path in order. A path in a comment does not count."
	)
	listed := strings.Join(references, "; ")
	switch {
	case len(names) == 0:
		return fmt.Sprintf("REJECTED: %s never sends a request to a route the declared test files list for it: %s. %s A test "+
			"that does not reach the planned feature cannot show that it works. Send the request, then submit again.",
			path, listed, routeRule)
	case goTest && mentionsAny(code, names):
		return fmt.Sprintf("REJECTED: %s calls only names from the declared test files that the repository already declares. "+
			"The feature adds %s, and the test never calls %s. %s. A test that calls only existing code cannot show "+
			"that the feature works. Call the new code, then submit again.",
			path, strings.Join(required, ", "), onlyThemOrIt(len(required)), nameRule)
	case goTest:
		return fmt.Sprintf("REJECTED: %s never calls anything the declared test files list for it: %s. %s, and when the declared test files "+
			"list a function or method, sending a route alone does not count. A test that does not call the planned "+
			"feature cannot show that it works. Call them, then submit again.", path, listed, nameRule)
	case len(routes) == 0:
		return fmt.Sprintf("REJECTED: %s never calls anything the declared test files list for it: %s. %s. A test that does not "+
			"call the planned feature cannot show that it works. Call them, then submit again.", path, listed, nameRule)
	default:
		return fmt.Sprintf("REJECTED: %s neither calls anything nor sends a request to a route that the declared test files list "+
			"for it: %s. %s. %s A test that does not reach the planned feature cannot show that it works. Call the "+
			"planned code or send the request, then submit again.", path, listed, nameRule, routeRule)
	}
}

var (
	assertionFailures = map[string]bool{"Fail": true, "FailNow": true, "Failf": true, "FailNowf": true}
	testingFailures   = map[string]bool{"Error": true, "Errorf": true, "Fatal": true, "Fatalf": true, "Fail": true, "FailNow": true}
)

func goTestsWithoutARealCheck(path, content string) []string {
	if !strings.HasSuffix(path, "_test.go") {
		return nil
	}
	file, err := parser.ParseFile(token.NewFileSet(), path, content, parser.SkipObjectResolution)
	if err != nil {
		return nil
	}
	var placeholders []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Recv == nil && fn.Body != nil && strings.HasPrefix(fn.Name.Name, "Test") && hasNoRealCheck(fn) {
			placeholders = append(placeholders, fn.Name.Name)
		}
	}
	return placeholders
}

func hasNoRealCheck(fn *ast.FuncDecl) bool {
	testingT := map[string]bool{}
	subtests := map[*ast.FuncLit]bool{}
	var guarded []ast.Node
	checks, hollow := 0, 0
	ast.Inspect(fn, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Field:
			if types.ExprString(n.Type) == "*testing.T" {
				for _, name := range n.Names {
					testingT[name.Name] = true
				}
			}
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
			guarded = append(guarded, n)
		case *ast.FuncLit:
			if !subtests[n] {
				guarded = append(guarded, n)
			}
		case *ast.CallExpr:
			selector, ok := n.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if selector.Sel.Name == "Run" {
				for _, arg := range n.Args {
					if lit, ok := arg.(*ast.FuncLit); ok {
						subtests[lit] = true
					}
				}
			}
			receiver, ok := selector.X.(*ast.Ident)
			if !ok {
				return true
			}
			failure := testingT[receiver.Name] && testingFailures[selector.Sel.Name]
			if !failure && receiver.Name != "assert" && receiver.Name != "require" {
				return true
			}
			checks++
			if (failure || assertionFailures[selector.Sel.Name] || constantCheck(n.Args, testingT)) &&
				!slices.ContainsFunc(guarded, func(g ast.Node) bool { return g.Pos() <= n.Pos() && n.End() <= g.End() }) {
				hollow++
			}
		}
		return true
	})
	return checks > 0 && hollow == checks
}

func constantCheck(args []ast.Expr, testingT map[string]bool) bool {
	if len(args) < 2 {
		return false
	}
	if t, ok := args[0].(*ast.Ident); !ok || !testingT[t.Name] {
		return false
	}
	for _, arg := range args[1:] {
		switch arg := arg.(type) {
		case *ast.BasicLit:
		case *ast.Ident:
			if arg.Name != "true" && arg.Name != "false" && arg.Name != "nil" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

var (
	goCompileError   = regexp.MustCompile(`(?m)^[ \t]*(?:vet: )?(\S+\.go):\d+:\d+: (.+)$`)
	goSubjectType    = regexp.MustCompile(`unknown field '?\w+'? in struct literal of type \*?(?:\w+\.)?(\w+)|\*?(?:\w+\.)?(\w+) does not implement`)
	goSelectorOwner  = regexp.MustCompile(`type \*?(?:\w+\.)?(\w+) has no field or method`)
	goUnassignable   = regexp.MustCompile(`(\w+) \(neither addressable nor a map index expression\)`)
	goMissingMember  = regexp.MustCompile(`unknown field '?(\w+)'? in struct literal|has no field or method (\w+)|undefined: (?:\w+\.)?(\w+)`)
	goMissingPackage = regexp.MustCompile(`no required module provides package ([^\s;]+)|package ([^\s;]+) is not in std`)
	camelHump        = regexp.MustCompile(`[a-z][A-Z]`)

	csharpCompileError  = regexp.MustCompile(`(?m)^.*?(\S+\.cs)\(\d+,\d+\): error ([A-Za-z]+\d+): (.+?)(?: \[[^\]]+\])?[ \t]*$`)
	csharpMissingMember = regexp.MustCompile(`type or namespace name '(\w+)'|does not contain a definition for '(\w+)'|no accessible extension method '(\w+)'`)
	csharpMissingName   = regexp.MustCompile(`he name '(\w+)' does not exist`)
	csharpQuotedName    = regexp.MustCompile(`'[^']+'`)
	csharpAccessErrors  = []string{"CS0122", "CS0200", "CS0272"}
)

func UnfixableTestCompileErrors(repoPath, suiteOutput string, plan []string, planned []PlannedTestFile) []string {
	names := sync.OnceValue(func() *regexp.Regexp { return plannedNames(repoPath, plan, planned) })
	var unfixable []string
	for _, reported := range reportedCompileErrors(suiteOutput) {
		file := slices.IndexFunc(planned, func(file PlannedTestFile) bool {
			return sameRepoFile(reported.path, file.Path)
		})
		if file < 0 || strings.TrimSpace(reported.message) == "too many errors" {
			continue
		}
		namesPlannedSymbol := plannedMember(reported.message, plan) ||
			names() != nil && names().MatchString(reported.symbols)
		featureCanFix := namesPlannedSymbol
		if reported.goSource {
			featureCanFix = !testFileDeclaresSubject(repoPath, path.Dir(planned[file].Path), reported.message) &&
				(missingOwnPackage(repoPath, planned[file].Path, reported.message) || namesPlannedSymbol)
		}
		if !featureCanFix {
			unfixable = append(unfixable, reported.raw)
		}
	}
	return unfixable
}

type reportedCompileError struct {
	path     string
	message  string
	symbols  string
	raw      string
	goSource bool
}

func reportedCompileErrors(suiteOutput string) []reportedCompileError {
	var out []reportedCompileError
	for _, m := range goCompileError.FindAllStringSubmatch(suiteOutput, -1) {
		out = append(out, reportedCompileError{
			path: m[1], message: m[2], symbols: m[2], raw: strings.TrimSpace(m[0]), goSource: true,
		})
	}
	for _, m := range csharpCompileError.FindAllStringSubmatch(suiteOutput, -1) {
		raw := strings.TrimSpace(m[0])
		if start := strings.Index(raw, m[1]); start > 0 {
			raw = raw[start:]
		}
		symbols := ""
		if !slices.Contains(csharpAccessErrors, m[2]) {
			symbols = strings.Join(csharpQuotedName.FindAllString(m[3], -1), " ")
		}
		out = append(out, reportedCompileError{path: m[1], message: m[3], symbols: symbols, raw: raw})
	}
	return out
}

func plannedMember(message string, plan []string) bool {
	if m := csharpMissingName.FindStringSubmatch(message); m != nil {
		return slices.ContainsFunc(plan, regexp.MustCompile(`\b`+m[1]+`\b`).MatchString)
	}
	m := goMissingMember.FindStringSubmatch(message)
	if m == nil {
		m = csharpMissingMember.FindStringSubmatch(message)
	}
	if m == nil {
		return false
	}
	name := cmp.Or(m[1:]...)
	if name == "" {
		return false
	}
	word := regexp.MustCompile(`(?i)\b` + name + `\b`)
	return slices.ContainsFunc(plan, word.MatchString)
}

func testFileDeclaresSubject(repoPath, dir, message string) bool {
	subject := goSubjectType.FindStringSubmatch(message)
	owner := goSelectorOwner.FindStringSubmatch(message)
	assigned := goUnassignable.FindStringSubmatch(message)
	if subject == nil && owner == nil && assigned == nil {
		return false
	}
	root, err := os.OpenRoot(repoPath)
	if err != nil {
		return false
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), dir)
	if err != nil {
		return false
	}

	declared := map[string]bool{}
	embedding := map[string]bool{}
	receivers := map[string][]string{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		body, err := root.ReadFile(path.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), entry.Name(), body, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.TypeSpec:
				declared[n.Name.Name] = true
				if fields, ok := n.Type.(*ast.StructType); ok {
					embedding[n.Name.Name] = embedding[n.Name.Name] ||
						slices.ContainsFunc(fields.Fields.List, func(field *ast.Field) bool { return len(field.Names) == 0 })
				}
			case *ast.FuncDecl:
				if n.Recv != nil && len(n.Recv.List) > 0 {
					receivers[n.Name.Name] = append(receivers[n.Name.Name], goReceiverTypeName(n.Recv.List[0].Type))
				}
			}
			return true
		})
	}

	switch {
	case subject != nil:
		return declared[cmp.Or(subject[1], subject[2])]
	case owner != nil:
		return declared[owner[1]] && !embedding[owner[1]]
	default:
		return slices.ContainsFunc(receivers[assigned[1]], func(receiver string) bool { return declared[receiver] })
	}
}

func missingOwnPackage(repoPath, filePath, message string) bool {
	m := goMissingPackage.FindStringSubmatch(message)
	if m == nil {
		return false
	}
	root, err := os.OpenRoot(repoPath)
	if err != nil {
		return false
	}
	defer root.Close()
	_, modulePath := existingGoModule(root, filePath)
	importPath := cmp.Or(m[1], m[2])
	return modulePath != "" && (importPath == modulePath || strings.HasPrefix(importPath, modulePath+"/"))
}

func sameRepoFile(reported, rel string) bool {
	reported = strings.TrimPrefix(filepath.ToSlash(reported), "./")
	return reported == rel || strings.HasSuffix(reported, "/"+rel)
}

func plannedNames(repoPath string, plan []string, planned []PlannedTestFile) *regexp.Regexp {
	var names []string
	var declared map[string]bool
	for _, item := range plan {
		for _, token := range identifierToken.FindAllString(item, -1) {
			switch {
			case camelHump.MatchString(token):
				names = append(names, token)
			case token[0] >= 'A' && token[0] <= 'Z':
				if declared == nil {
					declared = goDeclaredNames(repoPath)
				}
				if !declared[token] {
					names = append(names, token)
				}
			}
		}
	}
	for _, file := range planned {
		for _, reference := range file.References {
			if name := referenceName(reference); name != "" {
				names = append(names, name)
			}
			if routeReference.MatchString(reference) {
				continue
			}
			for _, token := range identifierToken.FindAllString(reference, -1) {
				if token[0] >= 'A' && token[0] <= 'Z' {
					names = append(names, token)
				}
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	return regexp.MustCompile(`\b(?:` + strings.Join(names, "|") + `)\b`)
}

func goDeclaredNames(repoPath string) map[string]bool {
	declared := map[string]bool{}
	root, err := os.OpenRoot(repoPath)
	if err != nil {
		return declared
	}
	defer root.Close()

	_ = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return nil
		case entry.IsDir() && name != "." && (goIgnoredPath(name) || entry.Name() == "vendor" || entry.Name() == "node_modules"):
			return fs.SkipDir
		case entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go"):
			return nil
		}
		body, err := root.ReadFile(name)
		if err != nil {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, body, parser.SkipObjectResolution)
		if err != nil {
			return nil
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncDecl:
				declared[n.Name.Name] = true
			case *ast.TypeSpec:
				declared[n.Name.Name] = true
			case *ast.ValueSpec:
				for _, ident := range n.Names {
					declared[ident.Name] = true
				}
			case *ast.Field:
				for _, ident := range n.Names {
					declared[ident.Name] = true
				}
			}
			return true
		})
		return nil
	})
	return declared
}

var assertionMarkers = []string{
	"assert", "expect(", "expect {", "expect{", "expect do", "is_expected", "should", ".tobe", "toequal", "tocontain", "tothrow",
	"require.", "require(t", "t.error", "t.fatal", "verify(", "assertthat", ".received", ".didnotreceive",
}

// assertsSomething reports whether content carries a construct that can fail.
// A test-framework assertion counts, and so does a shell construct that can end
// a script run under `set +e`: a reachable top-level `exit` with a non-zero or
// variable status, a call to a harness fail-helper, or a call to a helper the
// script itself defines that exits non-zero. A bare `exit`, `exit 0`,
// `|| false`, `|| return 1`, an undefined `|| fail`/`die` and an echo cannot
// end the script.
func assertsSomething(testContent string) bool {
	lower := strings.ToLower(testContent)
	for _, marker := range assertionMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}

	lines := strings.Split(testContent, "\n")
	helpers, inDef := exitingHelpers(lines)

	callers := append(append([]string(nil), harnessFailHelpers...), helpers...)
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !inDef[i] && exitNonzero.MatchString(line) {
			return true
		}
		for _, name := range callers {
			if callsHelper(line, name) {
				return true
			}
		}
	}
	return false
}

// The scaffold runs a shell suite under `set +e`, so a failed command does not
// end the script on its own. Only a top-level `exit` with a non-zero or
// variable status ends it, whether reached directly, through `||`, or through a
// `then`/block. `exit 0` and a bare `exit` do not.
var exitNonzero = regexp.MustCompile(`\bexit\b\s+("?\$|[1-9])`)

// harnessFailHelpers are the harness helpers that exit non-zero on a failed
// check, so a line that calls one ends the script just as `exit 1` would.
var harnessFailHelpers = []string{targetrepos.NegativeControlHelper, targetrepos.ExpectRejectedHelper}

var helperDef = regexp.MustCompile(`^(?:function\s+)?([A-Za-z_]\w*)\s*\(\)`)

var helperKeywordDef = regexp.MustCompile(`^function\s+([A-Za-z_]\w*)\b`)

// exitingHelpers returns the names of helper functions the script defines whose
// body exits non-zero, and the set of line indices belonging to any helper
// definition, so a helper's own `exit 1` is not mistaken for a top-level one.
func exitingHelpers(lines []string) ([]string, map[int]bool) {
	var names []string
	inDef := map[int]bool{}
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		name := ""
		if m := helperDef.FindStringSubmatch(trimmed); m != nil {
			name = m[1]
		} else if m := helperKeywordDef.FindStringSubmatch(trimmed); m != nil {
			name = m[1]
		}
		if name == "" {
			continue
		}

		depth := strings.Count(lines[i], "{") - strings.Count(lines[i], "}")
		body := lines[i]
		inDef[i] = true
		for j := i + 1; depth > 0 && j < len(lines); j++ {
			body += "\n" + lines[j]
			inDef[j] = true
			depth += strings.Count(lines[j], "{") - strings.Count(lines[j], "}")
			i = j
		}
		if exitNonzero.MatchString(body) {
			names = append(names, name)
		}
	}
	return names, inDef
}

func callsHelper(line, name string) bool {
	return regexp.MustCompile(`(?:^|\|\||&&|;|\bthen\b|\s)` + regexp.QuoteMeta(name) + `\b`).MatchString(line)
}

type featureTestWriteArgs struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

type featureTestWriteResult struct {
	Status   string `json:"status"`
	Path     string `json:"path,omitempty"`
	Bytes    int    `json:"bytes,omitempty"`
	Feedback string `json:"feedback,omitempty"`
}

type featureTestWriteFileTool struct{ a *featureTestWriterAgent }

func (t *featureTestWriteFileTool) GetDefinition() core.ToolSpec {
	return core.ToolSpec{
		Name: featureTestWriteTool,
		Description: "Validate and stage one test file for review, replacing an earlier staged file at the same path. " +
			"Only accepted files are written to the repository. The path is relative to the repository " +
			"root and every directory on it must already exist.",
		Parameters: &jsonschema.Definition{
			Type: jsonschema.Object,
			Properties: map[string]jsonschema.Definition{
				"path": {
					Type:        jsonschema.String,
					Description: "File path relative to the repository root, inside the test directory given in the task and matching its file-naming glob.",
				},
				"content": {
					Type:        jsonschema.String,
					Description: "The complete test file, in the repository's own test framework and style.",
				},
			},
			Required: []string{"path", "content"},
		},
	}
}

func (t *featureTestWriteFileTool) Handle(_ context.Context, args *featureTestWriteArgs) (featureTestWriteResult, error) {
	return t.a.writeTestFile(args.Path, args.Content)
}

type featureTestRemoveArgs struct {
	Path string `json:"path"`
}

type featureTestRemoveFileTool struct {
	a *featureTestWriterAgent
}

func (t *featureTestRemoveFileTool) GetDefinition() core.ToolSpec {
	return core.ToolSpec{
		Name:        featureTestRemoveTool,
		Description: "Remove a file only from the current staged candidate. This does not delete or change any repository file.",
		Parameters: &jsonschema.Definition{
			Type: jsonschema.Object,
			Properties: map[string]jsonschema.Definition{
				"path": {Type: jsonschema.String, Description: "Repository-relative path of the staged test file to remove."},
			},
			Required: []string{"path"},
		},
	}
}

func (t *featureTestRemoveFileTool) Handle(_ context.Context, args *featureTestRemoveArgs) (featureTestWriteResult, error) {
	return t.a.removeTestFile(args.Path), nil
}

type featureTestSubmitArgs struct{}

type featureTestSubmitToolImpl struct{}

func (t *featureTestSubmitToolImpl) GetDefinition() core.ToolSpec {
	return core.ToolSpec{
		Name:        featureTestSubmitTool,
		Description: "Submit the staged test files for review. Only after at least one successful " + featureTestWriteTool + " call.",
		Parameters:  &jsonschema.Definition{Type: jsonschema.Object, Properties: map[string]jsonschema.Definition{}},
	}
}

func (t *featureTestSubmitToolImpl) Handle(context.Context, *featureTestSubmitArgs) (struct{}, error) {
	return struct{}{}, nil
}

type featureTestFailArgs struct {
	Reason string `json:"reason"`
}

type featureTestFailToolImpl struct{}

func (t *featureTestFailToolImpl) GetDefinition() core.ToolSpec {
	return core.ToolSpec{
		Name:        featureTestFailTool,
		Description: "End this writing attempt without submitting files: tests for the planned feature cannot be written.",
		Parameters: &jsonschema.Definition{
			Type: jsonschema.Object,
			Properties: map[string]jsonschema.Definition{
				"reason": {Type: jsonschema.String, Description: "Why no test can be written for the planned feature."},
			},
			Required: []string{"reason"},
		},
	}
}

func (t *featureTestFailToolImpl) Handle(context.Context, *featureTestFailArgs) (struct{}, error) {
	return struct{}{}, nil
}

func buildFeatureTestWriterRegistry(
	ctx context.Context,
	a *featureTestWriterAgent,
) (*hdtools.Tools, error) {
	t, err := repotools.NewRegistry(ctx, repotools.RepoOptions{
		RepoPath: a.req.RepoPath,
		ReadOnly: true,
	})
	if err != nil {
		return nil, fmt.Errorf("feature test writer repository tools: %w", err)
	}

	hdtools.AddTool(t, &featureTestWriteFileTool{a: a})
	hdtools.AddTool(t, &featureTestRemoveFileTool{a: a})
	hdtools.AddTool(t, &featureTestSubmitToolImpl{})
	hdtools.AddTool(t, &featureTestFailToolImpl{})
	return t, nil
}

func featureTestWriterToolNames() []string {
	return append(repotools.ReadOnlyToolNames(),
		featureTestWriteTool, featureTestRemoveTool, featureTestSubmitTool, featureTestFailTool)
}

func RunFeatureTestWriter(ctx context.Context, deps PlanningDeps, in FeatureTestWriterInput) (*FeatureTestWriterOutput, *core.RunResult, error) {
	a := &featureTestWriterAgent{req: in, files: slices.Clone(in.PreviousFiles)}
	toolRegistry, err := buildFeatureTestWriterRegistry(ctx, a)
	if err != nil {
		return nil, nil, err
	}

	temperature := TemperatureGeneration
	if in.Temperature != nil {
		temperature = *in.Temperature
	}

	def := core.AgentDef{
		AgentName:    featureTestWriterAgentName,
		Model:        cmp.Or(in.Model, DefaultModel),
		SystemPrompt: featureTestWriterSystemPrompt,
		ToolNames:    featureTestWriterToolNames(),
		Thinking:     core.ThinkingConfig{Mode: core.ThinkingOff},
		Sampling:     core.Sampling{Temperature: &temperature},
		Terminals: map[string]core.TerminalSpec{
			featureTestSubmitTool: {
				ValidateArgs: func(json.RawMessage) string { return a.submitTerminal() },
			},
			featureTestFailTool: {
				ValidateArgs: func(raw json.RawMessage) string {
					var args featureTestFailArgs
					if err := json.Unmarshal(raw, &args); err != nil {
						return fmt.Sprintf("could not parse the submitted tool arguments: %v", err)
					}
					return a.failTerminal(args.Reason)
				},
			},
		},
		OptionalSubmit: true,
		Budget: core.Budget{
			MaxCostUSD:  clampBudget(featureTestWriterMaxCost, in.BudgetRemainingUSD),
			MaxLLMTurns: featureTestWriterMaxTurns,
			Timeout:     featureTestWriterTimeout,
		},
	}

	runner, err := hdagent.NewRunner(def, deps.Registry, toolRegistry)
	if err != nil {
		return nil, nil, err
	}

	res, err := runner.Run(ctx, buildFeatureTestWriterTask(in))
	if err != nil {
		return a.candidateResult(FeatureTestWriterStatusNoSubmit, "feature test writer stopped before submitting"),
			res, fmt.Errorf("feature test writer agent failed: %w", err)
	}
	if a.result == nil {
		reason := "feature test writer produced no terminal result"
		switch {
		case res != nil && res.StopReason == core.StopReasonBudgetExhausted:
			reason = "feature test writer exhausted its cost/turn budget before submitting"
		case res != nil && res.StopReason == core.StopReasonProviderRejected:
			msg, _ := providerRejection(res)
			reason = "feature test writer stopped before submitting: " + msg
		case res != nil && res.ValidationBypassed:
			reason = "feature test writer exhausted terminal-submission retries (validation force-accepted, result unverified)"
		}
		return a.candidateResult(FeatureTestWriterStatusNoSubmit, reason), res, nil
	}
	return a.result, res, nil
}
