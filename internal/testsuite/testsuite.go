package testsuite

import (
	"cmp"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

const (
	maxFiles        = 5
	maxExcerptLines = 60
	maxFileBytes    = 512 << 10
)

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true,
	"build": true, "target": true, ".venv": true, "venv": true,
	"__pycache__": true, ".next": true, "coverage": true,
}

var markers = []string{
	"assert", "expect(", "should", "tobe(", "toequal(", "tocontain(",
	"tothrow(", "assertequals", "assertthat", "asserttrue", "assertfalse",
	"require.", "require(t", ".status(", "statuscode", "http.status",
}

var declarations = []string{
	"func test", "def test_", "it(", "it.each(", "test(", "describe(",
	"@test", "class test", "context(", "scenario(",
}

type Entry struct {
	FilePath string `json:"file_path"`
	Excerpt  string `json:"excerpt"`
}

// testWords are the words a test file or a test directory is named with, in
// every convention the sampler has to recognise. They are matched at a word
// boundary, so Latest and commit do not read as tests.
var testWords = []string{
	"test", "tests", "testcase", "testcases", "unittest", "unittests",
	"spec", "specs", "suite", "should", "it", "itcase",
}

// alwaysTestExts name a test by extension alone, whatever the file is called.
var alwaysTestExts = map[string]bool{
	".feature": true, ".bats": true, ".t": true,
}

// testSourceExts are the extensions a sampled test may have. A test directory
// also holds fixtures, recorded responses and configuration, and those teach
// the writer nothing about how the project writes its tests.
var testSourceExts = map[string]bool{
	".go": true, ".py": true, ".rb": true, ".js": true, ".jsx": true,
	".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".java": true,
	".kt": true, ".kts": true, ".scala": true, ".groovy": true,
	".cs": true, ".fs": true, ".vb": true, ".php": true, ".rs": true,
	".swift": true, ".m": true, ".mm": true, ".c": true, ".cc": true,
	".cpp": true, ".cxx": true, ".ex": true, ".exs": true, ".erl": true,
	".clj": true, ".cljs": true, ".cljc": true, ".dart": true, ".lua": true,
	".pl": true, ".pm": true, ".hs": true, ".jl": true, ".r": true,
	".sh": true, ".bash": true, ".zig": true, ".tf": true,
}

// supportStems are test-suite plumbing rather than examples of a test.
var supportStems = []string{
	"_helper", "_helpers", "_support", "_factory", "_factories",
	"_fixture", "_fixtures", "_mock", "_mocks", "_stub", "_stubs",
}

// skipSegments are directories inside a test tree that hold data, not tests.
var skipSegments = map[string]bool{
	"testdata": true, "fixtures": true, "cassettes": true,
	"snapshots": true, "__snapshots__": true, "mocks": true,
	"support": true, "helpers": true, "factories": true,
}

func hasTestWordSuffix(stem, word string) bool {
	i := len(stem) - len(word)
	if i < 0 || !strings.EqualFold(stem[i:], word) {
		return false
	}
	if i == 0 {
		return true
	}
	prev := stem[i-1]
	if prev == '_' || prev == '-' || prev == '.' {
		return true
	}
	return isUpperASCII(stem[i]) && !isUpperASCII(prev)
}

func hasTestWordPrefix(stem, word string) bool {
	if len(stem) <= len(word) || !strings.EqualFold(stem[:len(word)], word) {
		return false
	}
	next := stem[len(word)]
	return next == '_' || next == '-' || next == '.' || isUpperASCII(next)
}

func isUpperASCII(b byte) bool { return b >= 'A' && b <= 'Z' }

func namesATest(name string) bool {
	for _, word := range testWords {
		if hasTestWordSuffix(name, word) || hasTestWordPrefix(name, word) {
			return true
		}
	}
	return false
}

func isTestFile(path string) bool {
	slash := filepath.ToSlash(path)
	base := filepath.Base(slash)
	ext := strings.ToLower(filepath.Ext(base))

	if alwaysTestExts[ext] {
		return true
	}
	if !testSourceExts[ext] {
		return false
	}

	stem := strings.TrimSuffix(base, filepath.Ext(base))
	lowerStem := strings.ToLower(stem)
	if lowerStem == "__init__" || lowerStem == "conftest" {
		return false
	}
	for _, support := range supportStems {
		if strings.HasSuffix(lowerStem, support) {
			return false
		}
	}

	if namesATest(stem) {
		return true
	}

	// A suite names the case after the behaviour and the directory after the
	// subject, as eshop-onweb's BasketTests/BasketAddItem.cs does. A data or
	// support directory anywhere on the path disqualifies the file, whatever
	// the directories above it are called.
	segments := strings.Split(filepath.Dir(slash), "/")
	for _, segment := range segments {
		if skipSegments[strings.ToLower(segment)] {
			return false
		}
	}
	for _, segment := range segments {
		if segment == "__tests__" {
			return true
		}
		for _, word := range testWords {
			if hasTestWordSuffix(segment, word) {
				return true
			}
		}
	}
	return false
}

func findingStem(findingFilePath string) string {
	base := filepath.Base(filepath.ToSlash(findingFilePath))
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	return strings.ToLower(stem)
}

func Capture(repoPath, findingFilePath string) []Entry {
	stem := findingStem(findingFilePath)
	if stem == "" || repoPath == "" {
		return nil
	}
	root, err := openTestRoot(repoPath)
	if err != nil {
		return nil
	}
	defer root.Close()

	type scored struct {
		rel     string
		score   int
		excerpt string
	}
	var matches []scored
	walkTestFiles(root, func(rel string) {
		body, err := readTestFile(root, rel)
		if err != nil {
			return
		}
		content := strings.ToLower(string(body))
		score := 0
		if strings.Contains(strings.ToLower(filepath.Base(rel)), stem) {
			score += 2
		}
		if strings.Contains(content, stem) {
			score++
		}
		if score == 0 {
			return
		}
		excerpt := testExcerpt(string(body))
		if excerpt == "" {
			return
		}
		matches = append(matches, scored{rel: rel, score: score, excerpt: excerpt})
	})

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		return matches[i].rel < matches[j].rel
	})
	if len(matches) > maxFiles {
		matches = matches[:maxFiles]
	}

	if len(matches) == 0 {
		return nil
	}
	entries := make([]Entry, 0, len(matches))
	for _, m := range matches {
		entries = append(entries, Entry{FilePath: m.rel, Excerpt: m.excerpt})
	}
	return entries
}

// Candidates lists every test file in repoPath, repository-relative and
// sorted. It applies the same name rules as Capture and none of its scoring, so
// a caller that asks a model which tests belong to a feature offers it the
// repository's whole test surface rather than the files whose name happens to
// carry the vulnerable file's stem.
func Candidates(repoPath string) []string {
	if repoPath == "" {
		return nil
	}
	root, err := openTestRoot(repoPath)
	if err != nil {
		return nil
	}
	defer root.Close()

	var paths []string
	walkTestFiles(root, func(rel string) {
		paths = append(paths, rel)
	})

	sort.Strings(paths)
	return paths
}

func walkTestFiles(root *os.Root, visit func(rel string)) {
	_ = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if rel != "." && skipDirs[strings.ToLower(d.Name())] {
				return fs.SkipDir
			}
			return nil
		}
		if !isTestFile(rel) {
			return nil
		}
		if _, err := testFilePath(root, rel); err != nil {
			return nil
		}
		visit(filepath.ToSlash(rel))
		return nil
	})
}

// Excerpts reads every named repository-relative file and reduces each one the
// way Capture does. The model decides how many files the feature needs, so the
// count is not capped here. A path that escapes repoPath, is missing, or holds
// no assertion is dropped, because the names come from a model and are not
// trusted to be either inside the repository or real.
func Excerpts(repoPath string, relatives []string) []Entry {
	entries := make([]Entry, 0, len(relatives))
	root, err := openTestRoot(repoPath)
	if err != nil {
		return entries
	}
	defer root.Close()
	for _, rel := range relatives {
		clean := filepath.Clean(filepath.FromSlash(rel))
		if clean == "." || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
			continue
		}
		body, err := readTestFile(root, clean)
		if err != nil {
			continue
		}
		excerpt := testExcerpt(string(body))
		if excerpt == "" {
			continue
		}
		entries = append(entries, Entry{FilePath: filepath.ToSlash(clean), Excerpt: excerpt})
	}
	return entries
}

func openTestRoot(repoPath string) (*os.Root, error) {
	absolute, err := filepath.Abs(repoPath)
	if err != nil {
		return nil, err
	}
	canonical, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return nil, err
	}
	return os.OpenRoot(canonical)
}

func testFilePath(root *os.Root, rel string) (string, error) {
	if !filepath.IsLocal(rel) {
		return "", fs.ErrInvalid
	}
	target, err := filepath.EvalSymlinks(filepath.Join(root.Name(), rel))
	if err != nil {
		return "", err
	}
	confined, err := filepath.Rel(root.Name(), target)
	if err != nil || !filepath.IsLocal(confined) {
		return "", fs.ErrInvalid
	}
	info, err := root.Stat(confined)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxFileBytes {
		return "", fs.ErrInvalid
	}
	return confined, nil
}

func readTestFile(root *os.Root, rel string) ([]byte, error) {
	confined, err := testFilePath(root, rel)
	if err != nil {
		return nil, err
	}
	file, err := root.Open(confined)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxFileBytes {
		return nil, fs.ErrInvalid
	}

	body, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxFileBytes {
		return nil, fs.ErrInvalid
	}
	return body, nil
}

func testExcerpt(body string) string {
	var kept []string
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		keep := false
		for _, marker := range declarations {
			if strings.Contains(lower, marker) {
				keep = true
				break
			}
		}
		if !keep {
			for _, marker := range markers {
				if strings.Contains(lower, marker) {
					keep = true
					break
				}
			}
		}
		if keep {
			kept = append(kept, trimmed)
			if len(kept) >= maxExcerptLines {
				break
			}
		}
	}
	return strings.Join(kept, "\n")
}

const (
	maxSampleFiles = 3
	maxSampleLines = 45
)

// Sample returns the head of a few of repoPath's own test files, verbatim.
//
// Capture keeps only assertions, which is what a reader of the finding's
// repository wants. A writer adding a file to this repository wants the
// opposite: the package clause, the imports and the harness setup, so the new
// file compiles against the code that is already there.
func Sample(repoPath, fileGlob string, near []string) []Entry {
	if repoPath == "" {
		return nil
	}
	root, err := openTestRoot(repoPath)
	if err != nil {
		return nil
	}
	defer root.Close()

	var rels []string
	walkTestFiles(root, func(rel string) {
		rels = append(rels, rel)
	})
	outsideSuite := make(map[string]int, len(rels))
	for _, rel := range rels {
		if matched, err := path.Match(fileGlob, path.Base(rel)); fileGlob != "" && err == nil && !matched {
			outsideSuite[rel] = 1
		}
	}

	var orders [][]string
	for _, dir := range plannedDirs(near) {
		orders = append(orders, sampleOrder(rels, outsideSuite, func(rel string) int { return folderDistance(dir, rel) }))
	}
	if len(orders) == 0 {
		orders = append(orders, sampleOrder(rels, outsideSuite, func(string) int { return 0 }))
	}

	entries := make([]Entry, 0, maxSampleFiles)
	taken := map[string]bool{}
	next := make([]int, len(orders))
	for took := true; took && len(entries) < maxSampleFiles; {
		took = false
		for i, order := range orders {
			for next[i] < len(order) && taken[order[next[i]]] {
				next[i]++
			}
			if next[i] == len(order) || len(entries) == maxSampleFiles {
				continue
			}
			rel := order[next[i]]
			taken[rel], took = true, true
			if body, err := readTestFile(root, filepath.FromSlash(rel)); err == nil {
				entries = append(entries, Entry{FilePath: rel, Excerpt: headLines(string(body), maxSampleLines)})
			}
		}
	}
	return entries
}

func plannedDirs(near []string) [][]string {
	var dirs [][]string
	for _, planned := range near {
		clean := path.Clean(filepath.ToSlash(strings.TrimSpace(planned)))
		if clean == "." || path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") {
			continue
		}
		dirs = append(dirs, dirSegments(clean))
	}
	return dirs
}

func dirSegments(rel string) []string {
	if dir := path.Dir(rel); dir != "." {
		return strings.Split(dir, "/")
	}
	return nil
}

func folderDistance(dir []string, rel string) int {
	other := dirSegments(rel)
	shared := 0
	for shared < len(dir) && shared < len(other) && dir[shared] == other[shared] {
		shared++
	}
	distance := 2 * (len(dir) - shared)
	if len(other) > shared {
		distance++
	}
	return distance
}

func sampleOrder(rels []string, outsideSuite map[string]int, distance func(string) int) []string {
	order := slices.Clone(rels)
	slices.SortFunc(order, func(a, b string) int {
		return cmp.Or(
			cmp.Compare(outsideSuite[a], outsideSuite[b]),
			cmp.Compare(distance(a), distance(b)),
			strings.Compare(a, b),
		)
	})
	return order
}

func headLines(body string, limit int) string {
	lines := strings.Split(body, "\n")
	if len(lines) > limit {
		lines = append(lines[:limit], "// ...")
	}
	return strings.Join(lines, "\n")
}
