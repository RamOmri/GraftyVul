package vulninjection

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"graftyvul/internal/repotools"
	"graftyvul/internal/targetrepos"
	"graftyvul/internal/testsuite"
	"graftyvul/pkg/agent/agenttest"
	"graftyvul/pkg/agent/core"
)

const writerRunFlag = "NU11IFI3D0123456789abcdef"

const pytestFile = "def test_lookup_returns_a_result():\n" +
	"    response = client.get(\"/api/lookup?code=42\")\n" +
	"    assert response.status_code < 300\n"

func newTestRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(repo, "tests"), 0o755))
	return repo
}

func writerFor(t *testing.T, repo string) *featureTestWriterAgent {
	t.Helper()
	return &featureTestWriterAgent{req: FeatureTestWriterInput{
		TargetRepo: "fastapi-realworld-example-app",
		RepoPath:   repo,
		RepoConfig: targetrepos.RepoConfig{Tests: targetrepos.RepoTests{
			Command:   []string{".venv/bin/python", "-m", "pytest", "tests/"},
			Directory: "tests",
			FileGlob:  "test_*.py",
		}},
		Flag: writerRunFlag,
	}}
}

func TestFeatureTestWriteStagesForAnExistingDirectory(t *testing.T) {
	repo := newTestRepo(t)
	a := writerFor(t, repo)

	got, err := a.writeTestFile("tests/test_lookup.py", pytestFile)

	require.NoError(t, err)
	require.Equal(t, "staged", got.Status)
	require.Equal(t, "tests/test_lookup.py", got.Path)
	require.Equal(t, []WrittenTestFile{{Path: "tests/test_lookup.py", Content: pytestFile}}, a.files)

	require.NoFileExists(t, filepath.Join(repo, "tests", "test_lookup.py"))
}

func TestFeatureTestWriteRefusesToCreateDirectories(t *testing.T) {
	repo := newTestRepo(t)
	a := writerFor(t, repo)

	got, err := a.writeTestFile("tests/unit/test_lookup.py", pytestFile)

	require.NoError(t, err)
	require.Equal(t, "invalid_path", got.Status)
	require.Contains(t, got.Feedback, "cannot create directories")
	require.Empty(t, a.files)
	require.NoDirExists(t, filepath.Join(repo, "tests", "unit"))
}

func TestFeatureTestWriteRefusesTheGitFolder(t *testing.T) {
	repo := newTestRepo(t)
	head := filepath.Join(repo, ".git", "HEAD")
	require.NoError(t, os.MkdirAll(filepath.Dir(head), 0o755))
	require.NoError(t, os.WriteFile(head, []byte("ref: refs/heads/main\n"), 0o644))
	a := writerFor(t, repo)

	got, err := a.writeTestFile(".git/HEAD", pytestFile)

	require.NoError(t, err)
	require.Equal(t, featureTestWriteResult{
		Status:   "invalid_path",
		Feedback: "REJECTED: .git/HEAD: the path is inside a .git directory. Write tests only into the repository's own folders.",
	}, got)
	require.Empty(t, a.files)
}

func TestFeatureTestWriteRefusesARedeclaredGoName(t *testing.T) {
	const refusal = "Go refuses a package that declares a name twice, so the whole suite would fail to compile. " +
		"Reuse the existing declaration or rename yours, then write the file again."
	repo := newTestRepo(t)
	require.NoError(t, os.Mkdir(filepath.Join(repo, "svc"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "svc", "handler_test.go"),
		[]byte("package svc\n\ntype MockService struct{}\n"), 0o644))
	a := writerFor(t, repo)

	fixture, err := a.writeTestFile("svc/fixture_test.go", "package svc\n\nfunc newFixture() {}\n")
	require.NoError(t, err)
	onDisk, err := a.writeTestFile("svc/search_test.go", "package svc\n\ntype MockService struct{}\n")
	require.NoError(t, err)
	staged, err := a.writeTestFile("svc/lookup_test.go", "package svc\n\nfunc newFixture() {}\n")
	require.NoError(t, err)

	require.Equal(t, "staged", fixture.Status)
	require.Equal(t, featureTestWriteResult{
		Status: "invalid_content",
		Feedback: "REJECTED: svc/search_test.go declares MockService, which the same package already declares in " +
			"svc/handler_test.go. " + refusal,
	}, onDisk)
	require.Equal(t, featureTestWriteResult{
		Status: "invalid_content",
		Feedback: "REJECTED: svc/lookup_test.go declares newFixture, which the same package already declares in " +
			"svc/fixture_test.go. " + refusal,
	}, staged)
	require.Equal(t, []WrittenTestFile{{Path: "svc/fixture_test.go", Content: "package svc\n\nfunc newFixture() {}\n"}}, a.files)
}

func TestUnusedGoImports(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want []string
	}{
		{
			name: "unused stdlib import flagged",
			src:  "package x\n\nimport (\n\t\"errors\"\n\t\"fmt\"\n)\n\nfunc F() { fmt.Println(\"hi\") }\n",
			want: []string{"errors"},
		},
		{
			name: "all used not flagged",
			src:  "package x\n\nimport \"fmt\"\n\nfunc F() { fmt.Println(\"hi\") }\n",
			want: nil,
		},
		{
			name: "aliased used not flagged",
			src:  "package x\n\nimport e \"errors\"\n\nfunc F() error { return e.New(\"x\") }\n",
			want: nil,
		},
		{
			name: "blank and dot imports never flagged",
			src:  "package x\n\nimport (\n\t_ \"embed\"\n\t. \"strings\"\n)\n",
			want: nil,
		},
		{
			name: "versioned path not flagged even if unused",
			src:  "package x\n\nimport \"gopkg.in/yaml.v2\"\n",
			want: nil,
		},
		{
			name: "unparseable returns nothing",
			src:  "package x\n\nimport (\n\t\"errors\"\n\nfunc {",
			want: nil,
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got := unusedGoImports(tt.src)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestGoSelfImport(t *testing.T) {
	cycle := "package git\n\nimport g \"github.com/x/y/src/usecases/git\"\n\nvar _ = g.New\n"
	if got := goSelfImport("src/usecases/git/git_test.go", cycle); got != "github.com/x/y/src/usecases/git" {
		t.Fatalf("self-import not caught, got %q", got)
	}
	external := "package git_test\n\nimport g \"github.com/x/y/src/usecases/git\"\n\nvar _ = g.New\n"
	if got := goSelfImport("src/usecases/git/git_test.go", external); got != "" {
		t.Fatalf("external _test package must be allowed to import the package, got %q", got)
	}
	other := "package git\n\nimport \"github.com/x/y/src/usecases/user\"\n"
	if got := goSelfImport("src/usecases/git/git_test.go", other); got != "" {
		t.Fatalf("importing a different package must be allowed, got %q", got)
	}
}

func TestFeatureTestWritePinsToDeclaredPaths(t *testing.T) {
	repo := newTestRepo(t)
	a := writerFor(t, repo)
	a.req.PlannedTestFiles = []PlannedTestFile{{Path: "tests/test_lookup.py", References: []string{"GET /api/lookup"}}}

	ok, err := a.writeTestFile("tests/test_lookup.py", pytestFile)
	require.NoError(t, err)
	require.Equal(t, "staged", ok.Status)

	bad, err := a.writeTestFile("tests/test_other.py", pytestFile)
	require.NoError(t, err)
	require.Equal(t, "invalid_path", bad.Status)
	require.Contains(t, bad.Feedback, "not one of the declared test files")
	require.Len(t, a.files, 1)
}

func TestFeatureTestWritePreservesExistingContentAndPermissions(t *testing.T) {
	repo := newTestRepo(t)
	testsDir := filepath.Join(repo, "tests")
	existing := filepath.Join(testsDir, "test_lookup.py")
	require.NoError(t, os.WriteFile(existing, []byte("stale\n"), 0o444))
	require.NoError(t, os.Chmod(testsDir, 0o555))
	require.NoError(t, os.Chmod(repo, 0o555))
	t.Cleanup(func() {
		_ = os.Chmod(repo, 0o755)
		_ = os.Chmod(testsDir, 0o755)
	})

	got, err := writerFor(t, repo).writeTestFile("tests/test_lookup.py", pytestFile)

	require.NoError(t, err)
	require.Equal(t, "staged", got.Status)
	written, err := os.ReadFile(existing)
	require.NoError(t, err)
	require.Equal(t, "stale\n", string(written))
	for path, mode := range map[string]os.FileMode{
		repo: 0o555, testsDir: 0o555, existing: 0o444,
	} {
		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, mode, info.Mode().Perm())
	}
}

func TestFeatureTestWriteRejectsBadContent(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		content string
		status  string
		detail  string
	}{
		{
			name:    "the run flag as a literal",
			path:    "tests/test_lookup.py",
			content: "def test_x():\n    assert \"" + writerRunFlag + "\" in body\n",
			status:  "invalid_content",
			detail:  "names a seeded credential",
		},
		{
			name:    "a path escaping the repo",
			path:    "../test_lookup.py",
			content: pytestFile,
			status:  "invalid_path",
			detail:  "relative to the repository root",
		},
		{
			name:    "an absolute path",
			path:    "/etc/test_lookup.py",
			content: pytestFile,
			status:  "invalid_path",
			detail:  "relative to the repository root",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := newTestRepo(t)
			a := writerFor(t, repo)

			got, err := a.writeTestFile(tt.path, tt.content)

			require.NoError(t, err)
			require.Equal(t, tt.status, got.Status)
			require.Contains(t, got.Feedback, tt.detail)
			require.Empty(t, a.files)
		})
	}
}

func TestFeatureTestWriteHidesTheRunFlag(t *testing.T) {
	repo := newTestRepo(t)
	blocked := filepath.Join(repo, "tests", writerRunFlag)
	require.NoError(t, os.Mkdir(blocked, 0o755))
	t.Cleanup(func() { _ = os.Chmod(blocked, 0o755) })

	got, err := writerFor(t, repo).writeTestFile("tests/"+writerRunFlag, pytestFile)

	require.NoError(t, err)
	require.Equal(t, "invalid_path", got.Status)
	require.NotContains(t, got.Feedback, writerRunFlag)
	require.Contains(t, got.Feedback, targetrepos.HiddenFlag)
}

func TestFeatureTestWriteReplacesAStagedFile(t *testing.T) {
	repo := newTestRepo(t)
	a := writerFor(t, repo)
	_, err := a.writeTestFile("tests/test_lookup.py", pytestFile)
	require.NoError(t, err)

	revised := pytestFile + "\n\ndef test_lookup_rejects_a_missing_code():\n    assert client.get(\"/api/lookup\").status_code < 500\n"
	_, err = a.writeTestFile("tests/test_lookup.py", revised)

	require.NoError(t, err)
	require.Equal(t, []WrittenTestFile{{Path: "tests/test_lookup.py", Content: revised}}, a.files)
}

func TestFeatureTestWriteStopsAtTheFileCap(t *testing.T) {
	repo := newTestRepo(t)
	a := writerFor(t, repo)
	for i := range featureTestWriterMaxFiles {
		_, err := a.writeTestFile(filepath.Join("tests", "test_"+string(rune('a'+i))+".py"), pytestFile)
		require.NoError(t, err)
	}

	_, err := a.writeTestFile("tests/test_overflow.py", pytestFile)

	require.ErrorContains(t, err, "maximum of 5 test files")
	revised := pytestFile + "\n# corrected fixture\n"
	got, err := a.writeTestFile("tests/./test_a.py", revised)

	require.NoError(t, err)
	require.Equal(t, "staged", got.Status)
	require.Len(t, a.files, featureTestWriterMaxFiles)
	require.Equal(t, WrittenTestFile{
		Path: "tests/test_a.py", Content: revised,
	}, a.files[0])
	require.NoFileExists(t, filepath.Join(repo, "tests", "test_a.py"))
}

func TestFeatureTestWriterSubmitNeedsAFile(t *testing.T) {
	repo := newTestRepo(t)
	a := writerFor(t, repo)

	require.Equal(t, featureTestNoFilesRejection, a.submitTerminal())
	require.Nil(t, a.result)

	_, err := a.writeTestFile("tests/test_lookup.py", pytestFile)
	require.NoError(t, err)
	require.Empty(t, a.submitTerminal())
	require.Equal(t, FeatureTestWriterStatusOK, a.result.Status)
	require.Len(t, a.result.Files, 1)
}

func TestSplitSource(t *testing.T) {
	tests := []struct {
		name         string
		path         string
		content      string
		wantCode     string
		wantLiterals []string
	}{
		{
			name:         "go comments go, and a string keeps only its quotes",
			path:         "svc/search_test.go",
			content:      "// assert the search\nfunc TestSearch(t *testing.T) { /* t.Fatal */ get(\"http://app/v1//search\") }\n",
			wantCode:     "\nfunc TestSearch(t *testing.T) {   get(\"\") }\n",
			wantLiterals: []string{"http://app/v1//search"},
		},
		{
			name:         "an apostrophe inside a typescript comment does not open a string",
			path:         "test/search.test.ts",
			content:      "it('finds it', () => { // don't skip\n  expect(1).toBe(1)\n})\n",
			wantCode:     "it('', () => { \n  expect(1).toBe(1)\n})\n",
			wantLiterals: []string{"finds it"},
		},
		{
			name:         "a python hash inside a string belongs to the string",
			path:         "tests/test_search.py",
			content:      "# assert it works\ndef test_search():\n    r = client.get(\"/api/search#top\")  # assert later\n    print(r)\n",
			wantCode:     "\ndef test_search():\n    r = client.get(\"\")  \n    print(r)\n",
			wantLiterals: []string{"/api/search#top"},
		},
		{
			name:         "a ruby string that says should and holds a route",
			path:         "spec/requests/escalate_spec.rb",
			content:      "it \"should escalate\" do\n  post \"/tickets/#{t.id}/escalate\"\nend\n",
			wantCode:     "it \"\" do\n  post \"\"\nend\n",
			wantLiterals: []string{"should escalate", "/tickets/#{t.id}/escalate"},
		},
		{
			name:         "an escaped quote stays inside its string",
			path:         "src/test/java/BodyTest.java",
			content:      "assertEquals(\"say \\\"hi\\\"\", body);\n",
			wantCode:     "assertEquals(\"\", body);\n",
			wantLiterals: []string{"say \\\"hi\\\""},
		},
		{
			name:         "an apostrophe inside a java text block stays in the block",
			path:         "src/test/java/TicketTest.java",
			content:      "post(\"\"\"\n    {\"title\": \"Can't log in\"}\n    \"\"\");\nassertThat(ok).isTrue();\n",
			wantCode:     "post(\"\"\"\"\"\");\nassertThat(ok).isTrue();\n",
			wantLiterals: []string{"\n    {\"title\": \"Can't log in\"}\n    "},
		},
		{
			name:         "a c# raw string closes only at as many quotes as opened it",
			path:         "tests/ReviewTests.cs",
			content:      "var json = \"\"\"\"\n  {\"note\": \"\"\"It's\"\"\"}\n  \"\"\"\";\nAssert.Equal(1, n);\n",
			wantCode:     "var json = \"\"\"\"\"\"\"\";\nAssert.Equal(1, n);\n",
			wantLiterals: []string{"\n  {\"note\": \"\"\"It's\"\"\"}\n  "},
		},
		{
			name:         "a c# verbatim string that opens with an escaped quote is not a raw string",
			path:         "tests/CsvTests.cs",
			content:      "var s = @\"\"\"quoted\"\" text\";\nAssert.Equal(1, n);\n",
			wantCode:     "var s = @\"\"\"\"\"\";\nAssert.Equal(1, n);\n",
			wantLiterals: []string{"", "quoted", " text"},
		},
		{
			name:         "an apostrophe inside a python triple-quoted string stays in the string",
			path:         "tests/test_import.py",
			content:      "payload = \"\"\"{\"title\": \"John's notes\"}\"\"\"\nnote = '''It's \"here\"'''\nassert r.ok\n",
			wantCode:     "payload = \"\"\"\"\"\"\nnote = ''''''\nassert r.ok\n",
			wantLiterals: []string{"{\"title\": \"John's notes\"}", "It's \"here\""},
		},
		{
			name: "a ruby heredoc body is a string up to its terminator line",
			path: "spec/models/preview_spec.rb",
			content: "let(:source) do\n  <<~MERMAID\n    A[User's request] --> B\n  MERMAID\nend\n" +
				"let(:sql) { <<-SQL.strip }\n  SELECT 'x'\n  SQL\nexpect(source).to include('B')\n",
			wantCode:     "let(:source) do\n  <<~MERMAID\nend\nlet(:sql) { <<-SQL.strip }\nexpect(source).to include('')\n",
			wantLiterals: []string{"    A[User's request] --> B\n", "  SELECT 'x'\n", "B"},
		},
		{
			name:         "a ruby shovel and a singleton class do not open a heredoc",
			path:         "spec/models/names_spec.rb",
			content:      "class << self\nend\nnames << 'Bob'\nnames <<value\n",
			wantCode:     "class << self\nend\nnames << ''\nnames <<value\n",
			wantLiterals: []string{"Bob"},
		},
		{
			name:         "go rune literals are strings",
			path:         "svc/parse_test.go",
			content:      "if r == '\\'' || r == '世' {\n\tt.Fatal(\"quote\")\n}\n",
			wantCode:     "if r == '' || r == '' {\n\tt.Fatal(\"\")\n}\n",
			wantLiterals: []string{"\\'", "世", "quote"},
		},
		{
			name:     "an apostrophe in c# code that is not a character literal opens no string",
			path:     "tests/BasketTests.cs",
			content:  "#region The user's basket\n[Fact]\npublic void Adds() { Assert.Equal(1, basket.Count); }\n#endregion\n",
			wantCode: "#region The user's basket\n[Fact]\npublic void Adds() { Assert.Equal(1, basket.Count); }\n#endregion\n",
		},
		{
			name:     "a shell hash that does not start a word stays",
			path:     "tests/check.sh",
			content:  "#!/bin/bash\nif [ $# -eq 0 ]; then exit 1; fi # usage\n",
			wantCode: "\nif [ $# -eq 0 ]; then exit 1; fi \n",
		},
		{
			name:         "an unknown extension is code and string at once",
			path:         "tests/fixture.txt",
			content:      "# keep\n",
			wantCode:     "# keep\n",
			wantLiterals: []string{"# keep\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, literals := splitSource(tt.path, tt.content)

			require.Equal(t, tt.wantCode, code)
			require.Equal(t, tt.wantLiterals, literals)
		})
	}
}

func TestFeatureTestWriterSubmitNeedsTestsThatExerciseThePlan(t *testing.T) {
	const (
		searchFunc  = "SearchByCategory(category string) ([]Item, error)"
		searchRoute = "GET /api/items/{category}"
		cannotFail  = " has nothing in it that can fail, so it passes whatever the feature does. " +
			"Write at least one real assertion in it, then submit again. An assertion counts only in code, not in a " +
			"comment or a string, and only in one of these forms: assert, require., t.Error, t.Fatal, expect(...), " +
			"expect { ... }, expect do ... end, is_expected, should, verify(...), .Received() or .DidNotReceive()."
		skipped   = ". A skipped test cannot fail, so it proves nothing about the feature. Remove the skip, then submit again."
		notCalled = ". A name in a comment or a string does not count, and when the declared test files list a function or method, " +
			"sending a route alone does not count. A test that does not call the planned feature cannot show that it works. " +
			"Call them, then submit again."
		notSent = ". A route counts only when its path is in a string the test sends or names, with the fixed parts of " +
			"the path in order. A path in a comment does not count. A test that does not reach the planned feature cannot " +
			"show that it works. Send the request, then submit again."
		notCalledNoRoute = ". A name in a comment or a string does not count. A test that does not call the planned feature " +
			"cannot show that it works. Call them, then submit again."
		notCalledOrSent = ". A name in a comment or a string does not count. A route counts only when its path is in a string " +
			"the test sends or names, with the fixed parts of the path in order. A path in a comment does not count. A test " +
			"that does not reach the planned feature cannot show that it works. Call the planned code or send the request, " +
			"then submit again."
		noRealCheck = " either checks only constants, such as assert.True(t, true), or fails whatever the feature does. " +
			"A test like that cannot show that the feature works. Check a value that the planned call returns, then submit again."
		goHeader      = "package tests\n\nimport (\n\t\"testing\"\n\n\t\"github.com/stretchr/testify/assert\"\n)\n\n"
		escalateRoute = "POST /api/v1/tickets/{id}/escalate"
		escalateTest  = "class EscalateTest {\n  @Autowired TestRestTemplate restTemplate;\n  @Test void escalates() {\n" +
			"    var res = restTemplate.postForEntity(\"/api/v1/tickets/\" + id + \"/escalate\", null, String.class);\n" +
			"    assertThat(res.getStatusCode().is2xxSuccessful()).isTrue();\n  }\n}\n"
		searchService = "package tests\n\ntype SearchService struct{}\n\n" +
			"func NewSearchService() *SearchService { return &SearchService{} }\n\n" +
			"func (s *SearchService) Search(query string) []string { return nil }\n"
		existingOnly = " calls only names from the declared test files that the repository already declares. The feature adds " +
			"SearchByCategory, and the test never calls it. A name in a comment or a string does not count. A test that " +
			"calls only existing code cannot show that the feature works. Call the new code, then submit again."
	)
	goPlan := []PlannedTestFile{{Path: "tests/search_test.go", References: []string{searchFunc}}}
	pyPlan := []PlannedTestFile{{Path: "tests/test_search.py", References: []string{searchRoute}}}
	servicePlan := []PlannedTestFile{{Path: "tests/search_test.go", References: []string{
		"NewSearchService() *SearchService", "(*SearchService).SearchByCategory(category string) ([]Item, error)",
	}}}
	tests := []struct {
		name    string
		repo    map[string]string
		planned []PlannedTestFile
		file    WrittenTestFile
		want    string
	}{
		{
			name:    "a go file that only holds comments",
			planned: goPlan,
			file: WrittenTestFile{Path: "tests/search_test.go", Content: "package tests\n\n" +
				"// assert that SearchByCategory returns the matching items\n// require.NoError(t, err)\n"},
			want: "REJECTED: tests/search_test.go" + cannotFail,
		},
		{
			name:    "a skipped go test",
			planned: goPlan,
			file: WrittenTestFile{Path: "tests/search_test.go", Content: "package tests\n\nimport \"testing\"\n\n" +
				"func TestSearch(t *testing.T) {\n\tt.Skip(\"not built yet\")\n" +
				"\tif _, err := SearchByCategory(\"tools\"); err != nil {\n\t\tt.Fatal(err)\n\t}\n}\n"},
			want: `REJECTED: tests/search_test.go skips a test with "t.Skip("` + skipped,
		},
		{
			name:    "a go test that names the planned function only in a comment",
			planned: goPlan,
			file: WrittenTestFile{Path: "tests/search_test.go", Content: "package tests\n\n" +
				"import (\n\t\"testing\"\n\n\t\"github.com/stretchr/testify/assert\"\n)\n\n" +
				"// SearchByCategory is not built yet\nfunc TestSearch(t *testing.T) {\n\tassert.True(t, true)\n}\n"},
			want: "REJECTED: tests/search_test.go never calls anything the declared test files list for it: " + searchFunc + notCalled,
		},
		{
			name:    "a go test that names the planned function only in a string",
			planned: goPlan,
			file: WrittenTestFile{Path: "tests/search_test.go", Content: goHeader +
				"func TestSearch(t *testing.T) {\n\tt.Log(\"SearchByCategory is not built yet\")\n\tassert.True(t, true)\n}\n"},
			want: "REJECTED: tests/search_test.go never calls anything the declared test files list for it: " + searchFunc + notCalled,
		},
		{
			name:    "a go test whose only check is a failure inside a subtest",
			planned: goPlan,
			file: WrittenTestFile{Path: "tests/search_test.go", Content: goHeader +
				"func TestSearch(t *testing.T) {\n\tt.Run(\"tools\", func(t *testing.T) {\n" +
				"\t\t_, _ = SearchByCategory(\"tools\")\n\t\tassert.Fail(t, \"not built yet\")\n\t})\n}\n"},
			want: "REJECTED: in tests/search_test.go, every check in TestSearch" + noRealCheck,
		},
		{
			name:    "go tests whose only checks are top-level failures",
			planned: goPlan,
			file: WrittenTestFile{Path: "tests/search_test.go", Content: goHeader +
				"func TestSearch(t *testing.T) {\n\tSearchByCategory(\"tools\")\n\tt.Error(\"not built yet\")\n}\n\n" +
				"func TestSearchEmpty(t *testing.T) {\n\tSearchByCategory(\"\")\n\trequire.FailNow(t, \"not built yet\")\n}\n"},
			want: "REJECTED: in tests/search_test.go, every check in TestSearch, TestSearchEmpty" + noRealCheck,
		},
		{
			name:    "a go test whose only checks compare constants",
			planned: goPlan,
			file: WrittenTestFile{Path: "tests/search_test.go", Content: goHeader +
				"func TestSearch(t *testing.T) {\n\titems, err := SearchByCategory(\"tools\")\n\t_, _ = items, err\n" +
				"\tassert.True(t, true, \"search works\")\n\tassert.Equal(t, 200, 200)\n\trequire.Nil(t, nil)\n}\n"},
			want: "REJECTED: in tests/search_test.go, every check in TestSearch" + noRealCheck,
		},
		{
			name:    "a go test whose constant check fails only when a guard trips",
			planned: goPlan,
			file: WrittenTestFile{Path: "tests/search_test.go", Content: goHeader +
				"func TestSearch(t *testing.T) {\n\tif _, err := SearchByCategory(\"tools\"); err != nil {\n" +
				"\t\tassert.True(t, false, \"search failed\")\n\t}\n}\n"},
		},
		{
			name:    "a go test that fails only when a guard trips",
			planned: goPlan,
			file: WrittenTestFile{Path: "tests/search_test.go", Content: goHeader +
				"func TestSearch(t *testing.T) {\n\tfor _, category := range []string{\"tools\"} {\n" +
				"\t\titems, _ := SearchByCategory(category)\n\t\tswitch len(items) {\n\t\tcase 0:\n" +
				"\t\t\tassert.Fail(t, \"no items\")\n\t\t}\n\t}\n}\n"},
		},
		{
			name:    "a go test with a failure call beside a real assertion",
			planned: goPlan,
			file: WrittenTestFile{Path: "tests/search_test.go", Content: goHeader +
				"func TestSearch(t *testing.T) {\n\titems, err := SearchByCategory(\"tools\")\n" +
				"\tassert.NoError(t, err)\n\tt.Logf(\"%d items\", len(items))\n\tdefer func() { t.Fatal(\"cleanup\") }()\n}\n"},
		},
		{
			name:    "a go test that calls the planned function",
			planned: goPlan,
			file: WrittenTestFile{Path: "tests/search_test.go", Content: "package tests\n\nimport \"testing\"\n\n" +
				"func TestSearch(t *testing.T) {\n\titems, err := SearchByCategory(\"tools\")\n" +
				"\tif err != nil || len(items) == 0 {\n\t\tt.Fatalf(\"search: %v\", err)\n\t}\n}\n"},
		},
		{
			name:    "a pytest skip mark",
			planned: pyPlan,
			file: WrittenTestFile{Path: "tests/test_search.py", Content: "import pytest\n\n" +
				"@pytest.mark.skip(reason=\"not built\")\ndef test_search(client):\n" +
				"    assert client.get(\"/api/items/tools\").status_code < 300\n"},
			want: `REJECTED: tests/test_search.py skips a test with "pytest.mark.skip"` + skipped,
		},
		{
			name:    "an assertion only in a python comment",
			planned: pyPlan,
			file: WrittenTestFile{Path: "tests/test_search.py", Content: "def test_search(client):\n" +
				"    # assert the response is ok\n    client.get(\"/api/items/tools\")\n"},
			want: "REJECTED: tests/test_search.py" + cannotFail,
		},
		{
			name:    "a python test that calls the planned route with a concrete parameter",
			planned: pyPlan,
			file: WrittenTestFile{Path: "tests/test_search.py", Content: "def test_search(client):\n" +
				"    assert client.get(\"/api/items/tools?limit=5\").status_code < 300\n"},
		},
		{
			name:    "a python test whose only check word is in a string",
			planned: pyPlan,
			file: WrittenTestFile{Path: "tests/test_search.py", Content: "def test_search(client):\n" +
				"    client.get(\"/api/items/tools\")\n    print(\"should return the tools\")\n"},
			want: "REJECTED: tests/test_search.py" + cannotFail,
		},
		{
			name:    "a python test whose plan lists only a route passes without sending it",
			planned: pyPlan,
			file: WrittenTestFile{Path: "tests/test_search.py", Content: "def test_search(client):\n" +
				"    # GET /api/items/tools\n    assert client.get(\"/api/other\").status_code < 300\n"},
		},
		{
			name:    "an rspec controller spec that calls an action when the plan lists only routes",
			planned: []PlannedTestFile{{Path: "spec/controllers/previews_controller_spec.rb", References: []string{"POST /previews"}}},
			file: WrittenTestFile{Path: "spec/controllers/previews_controller_spec.rb", Content: "describe PreviewsController do\n" +
				"  it \"stores the preview\" do\n    post :create, params: { preview: { source: \"graph TD\" } }\n" +
				"    expect(response).to have_http_status(:redirect)\n  end\nend\n"},
		},
		{
			name:    "a go test whose plan lists only a route it never sends",
			planned: []PlannedTestFile{{Path: "tests/search_test.go", References: []string{searchRoute}}},
			file: WrittenTestFile{Path: "tests/search_test.go", Content: goHeader +
				"func TestSearch(t *testing.T) {\n\tres := get(t, \"/api/other\")\n\tassert.Equal(t, 200, res.StatusCode)\n}\n"},
			want: "REJECTED: tests/search_test.go never sends a request to a route the declared test files list for it: " + searchRoute + notSent,
		},
		{
			name: "a go test that calls the handler its reference names after the route",
			planned: []PlannedTestFile{{Path: "tests/items_test.go", References: []string{
				"GET /v1/items -> (*Controller).ListItems(ctx *gin.Context)",
			}}},
			file: WrittenTestFile{Path: "tests/items_test.go", Content: goHeader +
				"func TestListItems(t *testing.T) {\n\tw := httptest.NewRecorder()\n\tctx, _ := gin.CreateTestContext(w)\n" +
				"\tnew(Controller).ListItems(ctx)\n\tassert.Equal(t, http.StatusOK, w.Code)\n}\n"},
		},
		{
			name:    "a go test that calls only the existing constructor while the new method stays in a comment",
			repo:    map[string]string{"tests/service.go": searchService},
			planned: servicePlan,
			file: WrittenTestFile{Path: "tests/search_test.go", Content: goHeader +
				"func TestSearch(t *testing.T) {\n\tsvc := NewSearchService()\n" +
				"\t// items, _ := svc.SearchByCategory(\"tools\")\n\tassert.NotNil(t, svc)\n}\n"},
			want: "REJECTED: tests/search_test.go" + existingOnly,
		},
		{
			name:    "a go test that calls the new method on what the existing constructor builds",
			repo:    map[string]string{"tests/service.go": searchService},
			planned: servicePlan,
			file: WrittenTestFile{Path: "tests/search_test.go", Content: goHeader +
				"func TestSearch(t *testing.T) {\n\titems, err := NewSearchService().SearchByCategory(\"tools\")\n" +
				"\tassert.NoError(t, err)\n\tassert.NotEmpty(t, items)\n}\n"},
		},
		{
			name: "a go test whose plan lists only names the repository declares may call any of them",
			repo: map[string]string{"tests/service.go": searchService},
			planned: []PlannedTestFile{{Path: "tests/search_test.go", References: []string{
				"NewSearchService() *SearchService", "(*SearchService).Search(query string) []string",
			}}},
			file: WrittenTestFile{Path: "tests/search_test.go", Content: goHeader +
				"func TestSearch(t *testing.T) {\n\tsvc := NewSearchService()\n\tassert.NotNil(t, svc)\n}\n"},
		},
		{
			name:    "an rspec controller spec that names the planned route in a description",
			planned: []PlannedTestFile{{Path: "spec/controllers/previews_controller_spec.rb", References: []string{"POST /previews"}}},
			file: WrittenTestFile{Path: "spec/controllers/previews_controller_spec.rb", Content: "describe PreviewsController do\n" +
				"  describe \"POST /previews\" do\n    it \"stores the preview\" do\n      post :create, params: { source: \"graph TD\" }\n" +
				"      expect(response).to have_http_status(:redirect)\n    end\n  end\nend\n"},
		},
		{
			name:    "an rspec spec whose only checks are block expectations",
			planned: []PlannedTestFile{{Path: "spec/models/agents/preview_agent_spec.rb", References: []string{"Agents::PreviewAgent#receive(incoming_events)"}}},
			file: WrittenTestFile{Path: "spec/models/agents/preview_agent_spec.rb", Content: "describe Agents::PreviewAgent do\n" +
				"  it \"should create an event for each diagram\" do\n" +
				"    expect { agent.receive([event]) }.to change { Event.count }.by(1)\n  end\n\n" +
				"  it \"should reject a blank source\" do\n    expect do\n      agent.save!\n    end.to raise_error(ActiveRecord::RecordInvalid)\n  end\nend\n"},
		},
		{
			name:    "an nsubstitute test whose only check is a received call",
			planned: []PlannedTestFile{{Path: "tests/SearchServiceTests.cs", References: []string{"SearchService.SearchByBrandAsync(string brand)"}}},
			file: WrittenTestFile{Path: "tests/SearchServiceTests.cs", Content: "public class SearchServiceTests\n{\n" +
				"    [Fact]\n    public async Task QueriesTheRepository()\n    {\n        // Arrange\n" +
				"        var service = new SearchService(_repo);\n        // Act\n        await service.SearchByBrandAsync(\".NET\");\n" +
				"        // Assert\n        await _repo.Received(1).ListAsync(Arg.Any<BrandSpec>());\n    }\n}\n"},
		},
		{
			name:    "a junit test with an apostrophe in a json text block",
			planned: []PlannedTestFile{{Path: "src/test/java/EscalateTest.java", References: []string{"TestRestTemplate http", escalateRoute}}},
			file: WrittenTestFile{Path: "src/test/java/EscalateTest.java", Content: "class EscalateTest {\n  @Test void escalates() {\n" +
				"    http.exchange(\"/api/v1/tickets\", HttpMethod.POST, json(\"\"\"\n        {\"title\": \"Can't log in\"}\n        \"\"\"), String.class);\n" +
				"    var res = http.exchange(\"/api/v1/tickets/\" + id + \"/escalate\", HttpMethod.POST, json(\"{}\"), String.class);\n" +
				"    assertThat(res.getStatusCode().is2xxSuccessful()).isTrue();\n  }\n}\n"},
		},
		{
			name:    "an xunit test with an apostrophe in a raw string",
			planned: []PlannedTestFile{{Path: "tests/ReviewServiceTests.cs", References: []string{"ReviewService.Parse(string json)"}}},
			file: WrittenTestFile{Path: "tests/ReviewServiceTests.cs", Content: "public class ReviewServiceTests\n{\n    [Fact]\n" +
				"    public void ParsesAReview()\n    {\n        var json = \"\"\"\n            {\"body\": \"It's a great mug\"}\n            \"\"\";\n" +
				"        var review = new ReviewService().Parse(json);\n        Assert.Equal(\"demouser\", review.Author);\n    }\n}\n"},
		},
		{
			name:    "a pytest test with an apostrophe in a triple-quoted body",
			planned: []PlannedTestFile{{Path: "tests/test_import.py", References: []string{"POST /api/articles/import"}}},
			file: WrittenTestFile{Path: "tests/test_import.py", Content: "def test_import(client):\n" +
				"    payload = \"\"\"{\"article\": {\"title\": \"John's notes\"}}\"\"\"\n" +
				"    r = client.post(\"/api/articles/import\", content=payload)\n    assert r.status_code < 300\n"},
		},
		{
			name:    "an rspec spec with an apostrophe in a heredoc",
			planned: []PlannedTestFile{{Path: "spec/models/agents/preview_agent_spec.rb", References: []string{"Agents::PreviewAgent#receive(incoming_events)"}}},
			file: WrittenTestFile{Path: "spec/models/agents/preview_agent_spec.rb", Content: "describe Agents::PreviewAgent do\n" +
				"  let(:source) do\n    <<~MERMAID\n      A[User's request] --> B[Render]\n    MERMAID\n  end\n\n" +
				"  it \"emits the diagram\" do\n    agent.receive([Event.new(payload: { 'source' => source })])\n" +
				"    expect(agent.events.last.payload['source']).to eq(source)\n  end\nend\n"},
		},
		{
			name:    "a jest test that builds the planned route from parts",
			planned: []PlannedTestFile{{Path: "test/escalate.test.ts", References: []string{"POST /api/v1/tickets/{id}/escalate"}}},
			file: WrittenTestFile{Path: "test/escalate.test.ts", Content: "it('escalates', async () => {\n" +
				"  const res = await request(app).post('/api/v1/tickets/' + id + '/escalate');\n" +
				"  expect(res.status).toBeLessThan(300);\n});\n"},
		},
		{
			name:    "a junit test that sends the planned route through a test template",
			planned: []PlannedTestFile{{Path: "src/test/java/EscalateTest.java", References: []string{"TestRestTemplate restTemplate", escalateRoute}}},
			file:    WrittenTestFile{Path: "src/test/java/EscalateTest.java", Content: escalateTest},
		},
		{
			name: "a junit test that sends the planned route when the plan also lists a method",
			planned: []PlannedTestFile{{Path: "src/test/java/EscalateTest.java", References: []string{
				"escalateTicket(Long id)", escalateRoute,
			}}},
			file: WrittenTestFile{Path: "src/test/java/EscalateTest.java", Content: escalateTest},
		},
		{
			name: "a jest test that neither calls the planned handler nor sends the planned route",
			planned: []PlannedTestFile{{Path: "test/search.test.ts", References: []string{
				"searchItems(req: Request, res: Response)", "GET /api/items/:category",
			}}},
			file: WrittenTestFile{Path: "test/search.test.ts", Content: "it('finds items', async () => {\n" +
				"  const res = await request(app).get('/api/other');\n  expect(res.status).toBeLessThan(300);\n});\n"},
			want: "REJECTED: test/search.test.ts neither calls anything nor sends a request to a route that the declared test files " +
				"list for it: searchItems(req: Request, res: Response); GET /api/items/:category" + notCalledOrSent,
		},
		{
			name:    "an xunit test that never calls the planned method",
			planned: []PlannedTestFile{{Path: "tests/SearchServiceTests.cs", References: []string{"SearchService.SearchByBrandAsync(string brand)"}}},
			file: WrittenTestFile{Path: "tests/SearchServiceTests.cs", Content: "public class SearchServiceTests\n{\n" +
				"    [Fact]\n    public void Builds()\n    {\n        Assert.NotNull(new CatalogFilter(\".NET\"));\n    }\n}\n"},
			want: "REJECTED: tests/SearchServiceTests.cs never calls anything the declared test files list for it: " +
				"SearchService.SearchByBrandAsync(string brand)" + notCalledNoRoute,
		},
		{
			name: "a junit test that calls the planned method its reference writes after an annotation",
			planned: []PlannedTestFile{{Path: "src/test/java/TicketHistoryTest.java", References: []string{
				"@GetMapping(\"/api/v1/tickets/{id}/history\") public List<TicketHistory> getHistory(@PathVariable Long id)",
			}}},
			file: WrittenTestFile{Path: "src/test/java/TicketHistoryTest.java", Content: "class TicketHistoryTest {\n" +
				"  @Test void listsHistory() {\n    assertThat(controller.getHistory(1L)).isNotEmpty();\n  }\n}\n"},
		},
		{
			name: "a pytest test that sends the route its reference writes in a decorator",
			planned: []PlannedTestFile{{Path: "tests/test_flags.py", References: []string{
				"@router.get(\"/api/articles/{slug}/flags\") async def list_flags(slug: str) -> FlagsResponse",
			}}},
			file: WrittenTestFile{Path: "tests/test_flags.py", Content: "def test_list_flags(client):\n" +
				"    response = client.get(\"/api/articles/test-article/flags\")\n    assert response.status_code < 300\n"},
		},
		{
			name: "a pytest test whose only match is the method name of the decorator in its reference",
			planned: []PlannedTestFile{{Path: "tests/test_flags.py", References: []string{
				"@router.get(\"/api/articles/{slug}/flags\") async def list_flags(slug: str) -> FlagsResponse",
			}}},
			file: WrittenTestFile{Path: "tests/test_flags.py", Content: "def test_flags_are_listed(client):\n" +
				"    response = client.get(\"/api/articles\")\n    assert response.status_code < 300\n"},
			want: "REJECTED: tests/test_flags.py neither calls anything nor sends a request to a route that the declared test files " +
				"list for it: @router.get(\"/api/articles/{slug}/flags\") async def list_flags(slug: str) -> FlagsResponse" +
				notCalledOrSent,
		},
		{
			name: "an xunit test that calls the planned action its reference writes after an attribute",
			planned: []PlannedTestFile{{Path: "tests/ReviewsControllerTests.cs", References: []string{
				"[HttpGet(\"{id}/reviews\")] public async Task<IActionResult> GetReviews(int id)",
			}}},
			file: WrittenTestFile{Path: "tests/ReviewsControllerTests.cs", Content: "public class ReviewsControllerTests\n{\n" +
				"    [Fact]\n    public async Task ListsReviews()\n    {\n        var result = await _controller.GetReviews(1);\n" +
				"        Assert.IsType<OkObjectResult>(result);\n    }\n}\n"},
		},
		{
			name: "a go test that builds the planned request but leaves the planned call in a comment",
			planned: []PlannedTestFile{{Path: "tests/search_test.go", References: []string{
				searchFunc, "GET /v1/items/search-by-category",
			}}},
			file: WrittenTestFile{Path: "tests/search_test.go", Content: goHeader +
				"func TestSearch(t *testing.T) {\n\treq := httptest.NewRequest(\"GET\", \"/v1/items/search-by-category?category=a\", nil)\n" +
				"\t// SearchByCategory(req)\n\tassert.NotNil(t, req)\n}\n"},
			want: "REJECTED: tests/search_test.go never calls anything the declared test files list for it: " + searchFunc +
				"; GET /v1/items/search-by-category" + notCalled,
		},
		{
			name:    "an rspec controller spec that names the planned controller action",
			planned: []PlannedTestFile{{Path: "spec/controllers/preview_spec.rb", References: []string{"AgentsController#preview"}}},
			file: WrittenTestFile{Path: "spec/controllers/preview_spec.rb", Content: "describe AgentsController do\n" +
				"  it \"renders the preview\" do\n    post :preview, params: { id: 1 }\n" +
				"    expect(response).to have_http_status(:ok)\n  end\nend\n"},
		},
		{
			name:    "a junit test that calls a dotted planned method",
			planned: []PlannedTestFile{{Path: "src/test/java/TicketServiceTest.java", References: []string{"TicketService.escalate(Long id)"}}},
			file: WrittenTestFile{Path: "src/test/java/TicketServiceTest.java", Content: "class TicketServiceTest {\n" +
				"  @Test void escalates() {\n    Ticket ticket = service.escalate(1L);\n" +
				"    assertThat(ticket).isNotNull();\n  }\n}\n"},
		},
		{
			name:    "a skipped jest test",
			planned: []PlannedTestFile{{Path: "test/search.test.ts", References: []string{"GET /api/items/:category"}}},
			file: WrittenTestFile{Path: "test/search.test.ts", Content: "it.skip('finds items', async () => {\n" +
				"  const res = await request(app).get('/api/items/tools');\n  expect(res.status).toBeLessThan(300);\n});\n"},
			want: `REJECTED: test/search.test.ts skips a test with "it.skip"` + skipped,
		},
		{
			name:    "a skipped xunit fact",
			planned: []PlannedTestFile{{Path: "tests/SearchTests.cs", References: []string{"SearchByCategory(string category)"}}},
			file: WrittenTestFile{Path: "tests/SearchTests.cs", Content: "public class SearchTests {\n" +
				"  [Fact(Skip = \"not built\")]\n" +
				"  public void Finds() { Assert.NotEmpty(new Catalog().SearchByCategory(\"tools\")); }\n}\n"},
			want: `REJECTED: tests/SearchTests.cs skips a test with "[Fact(Skip ="` + skipped,
		},
		{
			name: "a file with no plan keeps the check it had",
			file: WrittenTestFile{Path: "tests/test_lookup.py", Content: "# assert the lookup works\n" +
				"def test_lookup():\n    pass\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := newTestRepo(t)
			for name, content := range tt.repo {
				require.NoError(t, os.WriteFile(filepath.Join(repo, filepath.FromSlash(name)), []byte(content), 0o644))
			}
			a := writerFor(t, repo)
			a.req.PlannedTestFiles = tt.planned
			a.files = []WrittenTestFile{tt.file}

			require.Equal(t, tt.want, a.submitTerminal())
		})
	}
}

func TestUnfixableTestCompileErrors(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "src", "medicine"), 0o755))
	for name, content := range map[string]string{
		"go.mod":                        "module example.com/app\n\ngo 1.22\n",
		"src/medicine/controller.go":    "package medicine\n\ntype Controller struct{}\n\nfunc (c *Controller) Update() {}\n",
		"src/medicine/medicine.go":      "package medicine\n\ntype Medicine struct{}\n\ntype Category struct{}\n",
		"src/medicine/medicine_test.go": "package medicine\n\ntype MockMedicineService struct{}\n\ntype controllerFake struct{ *Controller }\n",
		"src/medicine/search_test.go": "package medicine\n\nimport \"testing\"\n\ntype searchFake struct{}\n\n" +
			"func (f *searchFake) SearchByCategory(category string) {}\n\nfunc TestSearch(t *testing.T) {\n\ttype mockRepo struct{}\n}\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(repo, filepath.FromSlash(name)), []byte(content), 0o644))
	}
	planned := []PlannedTestFile{{Path: "src/medicine/search_test.go", References: []string{
		"(*Controller).SearchByCategory(c *gin.Context)",
		"NewSearchService(repo SearchRepository) *SearchService",
		"GET /v1/medicine/search",
	}}}
	routeOnly := []PlannedTestFile{{Path: "src/medicine/search_test.go", References: []string{"GET /v1/medicine/search"}}}
	csharpPlanned := []PlannedTestFile{{Path: "tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs", References: []string{
		"CustomerNote",
		"GET /Notes",
	}}}
	csharpPlan := []string{"Add a CustomerNote model and a Notes page that renders it", "The Notes page lists the saved notes"}
	csharpEntityPlan := []string{"Add a BasketNote entity that extends BaseEntity and belongs to one Basket", "The Notes page lists the saved notes"}
	tests := []struct {
		name    string
		plan    []string
		planned []PlannedTestFile
		output  string
		want    []string
	}{
		{
			name:    "a struct literal of a type a test file declares cannot be fixed, even when it names a planned method",
			planned: planned,
			output:  "src/medicine/search_test.go:117:3: unknown field SearchByCategory in struct literal of type MockMedicineService\n",
			want:    []string{"src/medicine/search_test.go:117:3: unknown field SearchByCategory in struct literal of type MockMedicineService"},
		},
		{
			name:    "a type declared inside a test that does not implement an interface cannot be fixed",
			planned: planned,
			output: "src/medicine/search_test.go:60:32: cannot use repo (variable of type *mockRepo) as SearchRepository value " +
				"in argument to NewSearchService: *mockRepo does not implement SearchRepository (missing method SearchByCategory)\n",
			want: []string{"src/medicine/search_test.go:60:32: cannot use repo (variable of type *mockRepo) as SearchRepository value " +
				"in argument to NewSearchService: *mockRepo does not implement SearchRepository (missing method SearchByCategory)"},
		},
		{
			name:    "a struct literal of a production type that names a planned field is the missing feature",
			planned: planned,
			output:  "src/medicine/search_test.go:20:3: unknown field SearchByCategory in struct literal of type Controller\n",
		},
		{
			name:    "a missing package inside the repository's module is the missing feature",
			planned: planned,
			output:  "src/medicine/search_test.go:9:2: no required module provides package example.com/app/src/search; to add it:\n",
		},
		{
			name:    "a missing package outside the repository's module cannot be fixed",
			planned: planned,
			output:  "src/medicine/search_test.go:9:2: no required module provides package github.com/other/search; to add it:\n",
			want:    []string{"src/medicine/search_test.go:9:2: no required module provides package github.com/other/search; to add it:"},
		},
		{
			name:    "a name only the step instructions give is the missing feature",
			plan:    []string{"Add a FilterByCategory method to the medicine controller"},
			planned: routeOnly,
			output: "src/medicine/search_test.go:21:13: controller.FilterByCategory undefined " +
				"(type *Controller has no field or method FilterByCategory)\n",
		},
		{
			name:    "a capitalised word in the plan that the repository already declares does not make an error fixable",
			plan:    []string{"Update the controller so it filters by category"},
			planned: routeOnly,
			output:  "src/medicine/search_test.go:30:4: not enough arguments in call to svc.Update\n",
			want:    []string{"src/medicine/search_test.go:30:4: not enough arguments in call to svc.Update"},
		},
		{
			name:    "an undefined package name the plan adds is the missing feature, even when the repository declares the word",
			plan:    []string{"Add an Update function to the medicine package that saves an edited medicine"},
			planned: routeOnly,
			output:  "src/medicine/search_test.go:18:9: undefined: medicine.Update\n",
		},
		{
			name:    "an undefined name in the test's own package that the plan adds is the missing feature",
			plan:    []string{"Add an Update function to the medicine package that saves an edited medicine"},
			planned: routeOnly,
			output:  "src/medicine/search_test.go:18:9: undefined: Update\n",
		},
		{
			name:    "an undefined name the plan never names cannot be fixed",
			plan:    []string{"Add a search endpoint to the medicine routes"},
			planned: routeOnly,
			output:  "src/medicine/search_test.go:18:9: undefined: medicine.Restock\n",
			want:    []string{"src/medicine/search_test.go:18:9: undefined: medicine.Restock"},
		},
		{
			name:    "a one-word field the plan adds is the missing feature, even when the repository declares the word",
			plan:    []string{"Add a Category string field to the Medicine struct"},
			planned: routeOnly,
			output:  "src/medicine/search_test.go:26:39: unknown field Category in struct literal of type \"example.com/app/src/medicine\".Medicine\n",
		},
		{
			name:    "a one-word member the plan writes in lower case is the missing feature",
			plan:    []string{"Store a category on each medicine and filter by it"},
			planned: routeOnly,
			output:  "src/medicine/search_test.go:31:12: item.Category undefined (type medicine.Medicine has no field or method Category)\n",
		},
		{
			name:    "a one-word field the plan never names cannot be fixed",
			planned: routeOnly,
			output:  "src/medicine/search_test.go:26:39: unknown field Category in struct literal of type \"example.com/app/src/medicine\".Medicine\n",
			want:    []string{"src/medicine/search_test.go:26:39: unknown field Category in struct literal of type \"example.com/app/src/medicine\".Medicine"},
		},
		{
			name:    "a planned method missing from a type a test file declares cannot be fixed",
			planned: planned,
			output: "src/medicine/search_test.go:11:6: svc.SearchByCategory undefined " +
				"(type *MockMedicineService has no field or method SearchByCategory)\n",
			want: []string{"src/medicine/search_test.go:11:6: svc.SearchByCategory undefined " +
				"(type *MockMedicineService has no field or method SearchByCategory)"},
		},
		{
			name:    "a planned method missing from a test type that embeds a type the feature can extend is the missing feature",
			planned: planned,
			output: "src/medicine/search_test.go:12:6: fake.SearchByCategory undefined " +
				"(type *controllerFake has no field or method SearchByCategory)\n",
		},
		{
			name:    "an assignment to the planned method of a type a test file declares cannot be fixed",
			planned: planned,
			output:  "src/medicine/search_test.go:15:2: cannot assign to fake.SearchByCategory (neither addressable nor a map index expression)\n",
			want:    []string{"src/medicine/search_test.go:15:2: cannot assign to fake.SearchByCategory (neither addressable nor a map index expression)"},
		},
		{
			name:    "an assignment to a planned name no test type declares is left to the feature",
			planned: planned,
			output:  "src/medicine/search_test.go:15:2: cannot assign to deps.SearchRepository (neither addressable nor a map index expression)\n",
		},
		{
			name:    "the compiler's line that it stopped after too many errors is not an error of its own",
			planned: planned,
			output: "src/medicine/search_test.go:21:13: controller.SearchByCategory undefined " +
				"(type *Controller has no field or method SearchByCategory)\nsrc/medicine/search_test.go:21:13: too many errors\n",
		},
		{
			name:    "an error that names a planned method is the missing feature",
			planned: planned,
			output: "# app/src/medicine [app/src/medicine.test]\n" +
				"src/medicine/search_test.go:21:13: controller.SearchByCategory undefined " +
				"(type *Controller has no field or method SearchByCategory)\nFAIL\tapp/src/medicine [build failed]\n",
		},
		{
			name:    "an error that names a type from a planned signature is the missing feature",
			planned: planned,
			output:  "src/medicine/search_test.go:9:14: undefined: SearchRepository\n",
		},
		{
			name:    "errors in the test's own code cannot be fixed by the feature",
			planned: planned,
			output: "src/medicine/search_test.go:30:2: declared and not used: unused\n" +
				"src/medicine/search_test.go:34:15: not enough arguments in call to NewMedicineController\n" +
				"\thave ()\n\twant (IMedicineService)\n",
			want: []string{
				"src/medicine/search_test.go:30:2: declared and not used: unused",
				"src/medicine/search_test.go:34:15: not enough arguments in call to NewMedicineController",
			},
		},
		{
			name:    "paths printed from the container root or with a leading dot are the same file",
			planned: planned,
			output: "/app/src/medicine/search_test.go:30:2: declared and not used: unused\n" +
				"./src/medicine/search_test.go:31:2: declared and not used: other\n",
			want: []string{
				"/app/src/medicine/search_test.go:30:2: declared and not used: unused",
				"./src/medicine/search_test.go:31:2: declared and not used: other",
			},
		},
		{
			name:    "an error in a file the plan did not declare is not the test's",
			planned: planned,
			output:  "src/medicine/medicine_test.go:12:2: undefined: helper\n",
		},
		{
			name:    "a failing assertion is not a compile error",
			planned: planned,
			output:  "    search_test.go:40: expected 200, got 404\n--- FAIL: TestSearch (0.00s)\n",
		},
		{
			name:   "a run with no plan keeps its failing output",
			output: "src/medicine/search_test.go:30:2: declared and not used: unused\n",
		},
		{
			name:    "a C# error naming a planned type is left to the feature",
			plan:    csharpPlan,
			planned: csharpPlanned,
			output: "app-1 | /app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(19,34): " +
				"error CS0246: The type or namespace name 'CustomerNote' could not be found " +
				"[/app/repo/eshop-onweb/tests/UnitTests/UnitTests.csproj]\n",
		},
		{
			name:    "a C# misuse of a framework type cannot be fixed by the feature",
			plan:    csharpPlan,
			planned: csharpPlanned,
			output: "app-1 | /app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(90,18): " +
				"error CS0122: 'RequestCookieCollection' has an internal constructor and cannot be instantiated this way\n",
			want: []string{"/app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(90,18): " +
				"error CS0122: 'RequestCookieCollection' has an internal constructor and cannot be instantiated this way"},
		},
		{
			name:    "a C# warning is not a compile error",
			plan:    csharpPlan,
			planned: csharpPlanned,
			output: "app-1 | /app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(12,13): " +
				"warning CS0168: The variable 'unused' is declared but never used\n",
		},
		{
			name:    "a C# read only property assignment cannot be fixed by the feature",
			plan:    csharpPlan,
			planned: csharpPlanned,
			output: "app-1 | /app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(48,9): " +
				"error CS0200: Property or indexer 'HttpResponse.Cookies' cannot be assigned to, it is read only\n",
			want: []string{"/app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(48,9): " +
				"error CS0200: Property or indexer 'HttpResponse.Cookies' cannot be assigned to, it is read only"},
		},
		{
			name:    "a C# package the test project does not reference cannot be fixed by the feature",
			plan:    csharpPlan,
			planned: csharpPlanned,
			output: "app-1 | /app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(6,7): " +
				"error CS0246: The type or namespace name 'Moq' could not be found " +
				"(are you missing a using directive or an assembly reference?)\n",
			want: []string{"/app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(6,7): " +
				"error CS0246: The type or namespace name 'Moq' could not be found " +
				"(are you missing a using directive or an assembly reference?)"},
		},
		{
			name:    "a C# name from a package the test project does not reference cannot be fixed by the feature",
			plan:    csharpPlan,
			planned: csharpPlanned,
			output: "app-1 | /app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(41,61): " +
				"error CS0103: The name 'Times' does not exist in the current context\n",
			want: []string{"/app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(41,61): " +
				"error CS0103: The name 'Times' does not exist in the current context"},
		},
		{
			name:    "a C# assignment to a protected property cannot be fixed by the feature",
			plan:    csharpPlan,
			planned: csharpPlanned,
			output: "app-1 | /app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(27,17): " +
				"error CS0272: The property or indexer 'BaseEntity.Id' cannot be used in this context because the set accessor is inaccessible\n",
			want: []string{"/app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(27,17): " +
				"error CS0272: The property or indexer 'BaseEntity.Id' cannot be used in this context because the set accessor is inaccessible"},
		},
		{
			name:    "a C# assignment to a protected property of the base type a planned entity extends cannot be fixed by the feature",
			plan:    csharpEntityPlan,
			planned: csharpPlanned,
			output: "app-1 | /app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(27,17): " +
				"error CS0272: The property or indexer 'BaseEntity.Id' cannot be used in this context because the set accessor is inaccessible\n",
			want: []string{"/app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(27,17): " +
				"error CS0272: The property or indexer 'BaseEntity.Id' cannot be used in this context because the set accessor is inaccessible"},
		},
		{
			name:    "a C# use of a private member of a type the plan names cannot be fixed by the feature",
			plan:    csharpEntityPlan,
			planned: csharpPlanned,
			output: "app-1 | /app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(31,20): " +
				"error CS0122: 'Basket._items' is inaccessible due to its protection level\n",
			want: []string{"/app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(31,20): " +
				"error CS0122: 'Basket._items' is inaccessible due to its protection level"},
		},
		{
			name:    "a C# assignment to a read only property of a type the plan names cannot be fixed by the feature",
			plan:    csharpEntityPlan,
			planned: csharpPlanned,
			output: "app-1 | /app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(33,9): " +
				"error CS0200: Property or indexer 'Basket.Items' cannot be assigned to, it is read only\n",
			want: []string{"/app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(33,9): " +
				"error CS0200: Property or indexer 'Basket.Items' cannot be assigned to, it is read only"},
		},
		{
			name:    "a C# name that the plan writes only in lower case cannot be fixed by the feature",
			plan:    csharpPlan,
			planned: csharpPlanned,
			output: "app-1 | /app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(44,13): " +
				"error CS0103: The name 'It' does not exist in the current context\n",
			want: []string{"/app/repo/eshop-onweb/tests/UnitTests/Web/Pages/NotesTests/IndexModelTests.cs(44,13): " +
				"error CS0103: The name 'It' does not exist in the current context"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, UnfixableTestCompileErrors(repo, tt.output, tt.plan, tt.planned))
		})
	}
}

func TestFeatureTestWriterFailNeedsAReason(t *testing.T) {
	a := writerFor(t, newTestRepo(t))

	require.NotEmpty(t, a.failTerminal("  "))
	require.Nil(t, a.result)
	require.Empty(t, a.failTerminal("the plan describes a browser-only feature"))
	require.Equal(t, FeatureTestWriterStatusFailed, a.result.Status)
}

func baseFeatureTestWriterInput(t *testing.T) FeatureTestWriterInput {
	t.Helper()
	in := writerFor(t, newTestRepo(t)).req
	in.FeatureBrief = []string{"add GET /api/lookup?code=<n>", "respond with the stored note for that code"}
	in.SourceTests = []testsuite.Entry{{
		FilePath: "tests/test_notes.py",
		Excerpt:  "def test_notes_lookup():\nassert response.status_code == 200",
	}}
	return in
}

func TestFeatureTestWriterSeedsChatHistoryAheadOfTheTask(t *testing.T) {
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{
		agenttest.TurnToolUse("w1", featureTestWriteTool, map[string]any{
			"path":    "tests/test_lookup.py",
			"content": pytestFile,
		}),
		agenttest.TurnToolUse("s1", featureTestSubmitTool, map[string]any{}),
	}}
	in := baseFeatureTestWriterInput(t)
	in.ChatHistory = []ChatMessage{
		{Role: "assistant", Content: "Called tools: " + featureTestWriteTool},
		{Role: "user", Content: "[TOOL:" + featureTestWriteTool + "] rejected: the test asserts the bug, not the feature"},
	}

	_, _, err := RunFeatureTestWriter(testContext(t), PlanningDeps{Registry: newFakeRegistry(t, provider)}, in)
	require.NoError(t, err)

	messages := provider.Captured[0].Messages
	prompt := blockText(messages[len(messages)-1].Content)
	assistant := strings.Index(prompt, "[assistant]: Called tools: "+featureTestWriteTool)
	rejection := strings.Index(prompt, "rejected: the test asserts the bug, not the feature")
	task := strings.Index(prompt, "The target repository follows.")

	require.GreaterOrEqual(t, assistant, 0, "the previous attempt's transcript never reached the prompt")
	require.Greater(t, rejection, assistant, "the history turns are rendered out of order")
	require.Greater(t, task, rejection, "the task must follow the history rather than precede it")
}

func TestRunFeatureTestWriterRecordsTheWrittenFiles(t *testing.T) {
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{
		agenttest.TurnToolUse("w1", featureTestWriteTool, map[string]any{
			"path":    "tests/test_lookup.py",
			"content": pytestFile,
		}),
		agenttest.TurnToolUse("s1", featureTestSubmitTool, map[string]any{}),
	}}
	in := baseFeatureTestWriterInput(t)

	out, _, err := RunFeatureTestWriter(testContext(t), PlanningDeps{Registry: newFakeRegistry(t, provider)}, in)

	require.NoError(t, err)
	require.Equal(t, FeatureTestWriterStatusOK, out.Status)
	require.Equal(t, []WrittenTestFile{{Path: "tests/test_lookup.py", Content: pytestFile}}, out.Files)
	require.NoFileExists(t, filepath.Join(in.RepoPath, "tests", "test_lookup.py"))
}

const loggerConstructor = "package logger\n\n" +
	"type Logger struct{}\n\n" +
	"func NewLogger() (*Logger, error) { return &Logger{}, nil }\n"

func requireReadResult(t *testing.T, req core.Request, id, want string) {
	t.Helper()
	for _, message := range req.Messages {
		for _, block := range message.Content {
			result, ok := block.(core.ToolResult)
			if !ok || result.ToolUseID != id {
				continue
			}
			require.False(t, result.IsError)
			for _, content := range result.Content {
				if text, ok := content.(core.Text); ok {
					require.Contains(t, text.Text, want)
					return
				}
			}
		}
	}
	t.Fatalf("no text result for tool call %q", id)
}

func TestFeatureTestWriterReadsExistingAPIAndKeepsPlannedMissingSymbol(
	t *testing.T,
) {
	in := baseFeatureTestWriterInput(t)
	require.NoError(t, os.WriteFile(filepath.Join(in.RepoPath, "logger.go"),
		[]byte(loggerConstructor), 0o600))
	in.Feedback = "feature_test.go: logger.NewLogger returns two values"
	const testFile = `package feature_test

import (
	"testing"
	"example.com/app/feature"
	"example.com/app/logger"
)

func TestFeature(t *testing.T) {
	log, err := logger.NewLogger()
	if err != nil {
		t.Fatal(err)
	}
	if err := feature.Run(log); err != nil {
		t.Fatal(err)
	}
}
`
	write := agenttest.TurnToolUse("w1", featureTestWriteTool, map[string]any{
		"path": "tests/feature_test.go", "content": testFile,
	})
	write.OnRequest = func(req core.Request) {
		requireReadResult(t, req, "read1", "func NewLogger() (*Logger, error)")
	}
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{
		agenttest.TurnToolUse("read1", repotools.ToolRead,
			map[string]any{"file_path": "logger.go"}),
		write,
		agenttest.TurnToolUse("s1", featureTestSubmitTool, map[string]any{}),
	}}

	out, _, err := RunFeatureTestWriter(testContext(t),
		PlanningDeps{Registry: newFakeRegistry(t, provider)}, in)

	require.NoError(t, err)
	require.Equal(t, FeatureTestWriterStatusOK, out.Status)
	require.Equal(t, []WrittenTestFile{{
		Path: "tests/feature_test.go", Content: testFile,
	}}, out.Files)
	require.Len(t, provider.Captured, 3)
	require.NoDirExists(t, filepath.Join(in.RepoPath, "feature"))
	require.NoFileExists(t, filepath.Join(in.RepoPath, "tests", "feature_test.go"))
}

func TestFeatureTestWriterToolsRestrictMutationsToTestFiles(t *testing.T) {
	a := writerFor(t, newTestRepo(t))
	registry, err := buildFeatureTestWriterRegistry(testContext(t), a)

	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		repotools.ToolRead, repotools.ToolGlob, repotools.ToolGrep,
		repotools.ToolGetDirectoryTree, featureTestWriteTool,
		featureTestRemoveTool, featureTestSubmitTool, featureTestFailTool,
	}, registry.GetToolNames())
	require.ElementsMatch(t, registry.GetToolNames(), featureTestWriterToolNames())
}

func TestRunFeatureTestWriterNoSubmitIsTerminal(t *testing.T) {
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{agenttest.TurnText("no tests written")}}

	out, _, err := RunFeatureTestWriter(testContext(t), PlanningDeps{Registry: newFakeRegistry(t, provider)}, baseFeatureTestWriterInput(t))

	require.NoError(t, err)
	require.Equal(t, FeatureTestWriterStatusNoSubmit, out.Status)
	require.NotEmpty(t, out.Error)
}

func TestFeatureTestWriterUnsubmittedFilesLeaveTheRepositoryUnchanged(
	t *testing.T,
) {
	tests := []struct {
		name   string
		last   agenttest.FakeTurn
		status string
	}{
		{
			name:   "no submit",
			last:   agenttest.TurnText("I could not finish the tests"),
			status: FeatureTestWriterStatusNoSubmit,
		},
		{
			name: "explicit failure",
			last: agenttest.TurnToolUse("f1", featureTestFailTool,
				map[string]any{"reason": "the interface is incomplete"}),
			status: FeatureTestWriterStatusFailed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := baseFeatureTestWriterInput(t)
			provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{
				agenttest.TurnToolUse("w1", featureTestWriteTool, map[string]any{
					"path": "tests/test_lookup.py", "content": pytestFile,
				}),
				tt.last,
			}}

			out, _, err := RunFeatureTestWriter(testContext(t),
				PlanningDeps{Registry: newFakeRegistry(t, provider)}, in)

			require.NoError(t, err)
			require.Equal(t, tt.status, out.Status)
			require.Equal(t, []WrittenTestFile{{Path: "tests/test_lookup.py", Content: pytestFile}}, out.Files)
			entries, err := os.ReadDir(filepath.Join(in.RepoPath, "tests"))
			require.NoError(t, err)
			require.Empty(t, entries)
		})
	}
}

func TestFeatureTestWriterSystemPromptGolden(t *testing.T) {
	agenttest.AssertPromptGolden(t, *updateGolden, "featuretestwriter_system.golden", featureTestWriterSystemPrompt)
}

func TestFeatureTestWriterTaskGolden(t *testing.T) {
	in := baseFeatureTestWriterInput(t)
	in.RepoPath = "/tmp/repo"
	in.FeatureSignature = &FeatureSignature{
		Description:     "Look a note up by code",
		IntendedInputs:  []string{"a numeric code"},
		RejectedInputs:  []string{"a SQL fragment"},
		SuccessResponse: "200 with the note",
	}
	in.Feedback = "the previous attempt pinned the exact error string"

	agenttest.AssertPromptGolden(t, *updateGolden, "featuretestwriter_task.golden", buildFeatureTestWriterTask(in))
}

func TestFeatureTestWriterTaskWithoutABriefNamesWhatDecidesTheTests(t *testing.T) {
	signature := &FeatureSignature{Description: "Look a note up by code"}
	tests := []struct {
		name          string
		signature     *FeatureSignature
		noSourceTests bool
		want          []string
		absent        []string
	}{
		{
			name:      "signature present",
			signature: signature,
			want: []string{
				"No feature brief was written. The feature signature decides what to test.",
				"The feature signature decides which behaviours to test.",
				"Write the tests for the feature in the feature signature.",
			},
			absent: []string{"The source repository's tests and the target repository decide what to test."},
		},
		{
			name: "signature missing",
			want: []string{
				"No feature brief was written. The source repository's tests and the target repository decide what to test.",
				"They decide which behaviours to test.",
				"Write the tests for the feature that the source repository's tests cover.",
			},
			absent: []string{"feature signature"},
		},
		{
			name:          "signature and source tests missing",
			noSourceTests: true,
			want: []string{
				"No feature brief was written. The target repository decides what to test.",
				"The target repository decides which behaviours to test.",
				"Write the tests for the feature that you choose for the target repository.",
			},
			absent: []string{"feature signature", "They decide", "the source repository's tests cover", "The source repository's tests and"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := baseFeatureTestWriterInput(t)
			in.FeatureBrief = nil
			in.PlannedTestFiles = nil
			in.FeatureSignature = tt.signature
			if tt.noSourceTests {
				in.SourceTests = nil
			}

			task := buildFeatureTestWriterTask(in)

			for _, want := range tt.want {
				require.Contains(t, task, want)
			}
			for _, absent := range tt.absent {
				require.NotContains(t, task, absent)
			}
		})
	}
}

// With `set +e` in a shell suite, an empty or check-free body assembles a
// script that runs green and asserts nothing -- and so does one whose only
// "check" is a command whose failure the shell swallows. A test file in a
// real framework asserts through that framework instead.
func TestAssertsSomething(t *testing.T) {
	const failHelper = "fail() { echo \"$1\" >&2; exit 1; }\n"
	tests := []struct {
		name    string
		content string
		want    bool
	}{
		{"empty", "", false},
		{"whitespace", "   \n\t\n", false},
		{"comments only", "# check the feature\n\n#  and again\n", false},
		{"a gated exit", "curl -fsS localhost:8080/health || exit 1\n", true},
		{"a gated exit after a comment", "# verify\npython3 run_tests.py || exit 1\n", true},
		{"an echo cannot fail", "echo ok\n", false},
		{"an unchecked request cannot fail", "curl -s localhost:8080/api/items\n", false},
		{"a swallowed failure", "curl -fsS localhost:8080/api/items || true\n", false},
		{"an echo on failure does not fail", "grep -q items out.json || echo missing\n", false},
		{"an exit 0 does not fail", "exit 0\n", false},
		{"a bare exit does not fail", "run_checks || exit\n", false},
		{"a commented check", "# curl -fsS localhost || exit 1\n", false},
		{"an explicit exit 1", "if [ \"$code\" != 200 ]; then exit 1; fi\n", true},
		{"a then exit", "[[ \"$code\" == 200 ]] || { echo bad; exit 1; }\n", true},
		{"a grep gate", "grep -q '\"id\"' out.json || exit 1\n", true},
		{"a variable exit", "curl -o out.json localhost:8080/api/items; rc=$?\nexit $rc\n", true},
		{"a quoted variable exit", "exit \"$rc\"\n", true},
		{"an undefined fail helper", "[[ -n \"$id\" ]] || fail \"no id returned\"\n", false},
		{"a bare false does not fail", "grep -q ok out.json || false\n", false},
		{"a top-level return does not fail", "grep -q ok out.json || return 1\n", false},
		{"a defined fail helper", failHelper + "[[ -n \"$id\" ]] || fail \"no id returned\"\n", true},
		{"a defined helper that does not exit", "warn() { echo \"$1\" >&2; }\ngrep -q ok out.json || warn missing\n", false},
		{"the negative control helper", "negative_control \"$TARGET_URL/api/items\"\n", true},
		{"the expect-rejected helper", "expect_rejected \"$TARGET_URL/api/items?code=' OR '1'='1\"\n", true},
		{"a pytest assertion", pytestFile, true},
		{"a jest expectation", "it(\"serves the note\", async () => {\n  expect(res.status).toBeLessThan(300);\n});\n", true},
		{"a go table test", "func TestLookup(t *testing.T) {\n\tif err != nil {\n\t\tt.Fatalf(\"lookup: %v\", err)\n\t}\n}\n", true},
		{"a junit assertion", "@Test\nvoid lookupSucceeds() {\n  assertThat(status).isLessThan(300);\n}\n", true},
		{"a python test with no assertion", "def test_x():\n    client.get(\"/api/lookup\")\n", false},
		{"an rspec block expectation", "it do\n  expect { agent.check }.to change { Event.count }.by(1)\nend\n", true},
		{"an rspec block expectation with no space", "it do\n  expect{ agent.check }.to raise_error\nend\n", true},
		{"an rspec do-block expectation", "it do\n  expect do\n    agent.check\n  end.to change(Event, :count)\nend\n", true},
		{"an rspec implicit subject", "it { is_expected.to be_valid }\n", true},
		{"an nsubstitute received call", "await repo.Received(1).ListAsync(spec);\n", true},
		{"an nsubstitute call that must not happen", "repo.DidNotReceive().Delete(item);\n", true},
		{"an rspec example with no check", "it do\n  agent.check\nend\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := assertsSomething(tt.content); got != tt.want {
				t.Errorf("assertsSomething(%q) = %v, want %v", tt.content, got, tt.want)
			}
		})
	}
}

func TestFeatureTestWriterRevisesTheRetainedCandidate(t *testing.T) {
	in := baseFeatureTestWriterInput(t)
	unchanged := WrittenTestFile{Path: "tests/test_lookup.py", Content: pytestFile}
	original := WrittenTestFile{Path: "tests/test_other.py", Content: "def test_other():\n    assert old_helper()\n"}
	dropped := WrittenTestFile{Path: "tests/test_removed.py", Content: "def test_removed():\n    assert obsolete_helper()\n"}
	in.PreviousFiles = []WrittenTestFile{unchanged, original, dropped}
	in.Feedback = "keep the existing constructor correction and remove the obsolete test"
	corrected := WrittenTestFile{Path: original.Path, Content: "def test_other():\n    assert existing_helper()\n"}
	require.NoError(t, os.WriteFile(filepath.Join(in.RepoPath, dropped.Path), []byte("baseline fixture"), 0o600))
	write := agenttest.TurnToolUse("w1", featureTestWriteTool, map[string]any{
		"path": corrected.Path, "content": corrected.Content,
	})
	write.OnRequest = func(req core.Request) {
		body, err := json.Marshal(req.Messages)
		require.NoError(t, err)
		for _, text := range []string{unchanged.Path, "old_helper", dropped.Path, in.Feedback} {
			require.Contains(t, string(body), text)
		}
	}
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{
		write,
		agenttest.TurnToolUse("d1", featureTestRemoveTool, map[string]any{"path": dropped.Path}),
		agenttest.TurnToolUse("s1", featureTestSubmitTool, map[string]any{}),
	}}

	out, _, err := RunFeatureTestWriter(testContext(t), PlanningDeps{Registry: newFakeRegistry(t, provider)}, in)

	require.NoError(t, err)
	require.Equal(t, FeatureTestWriterStatusOK, out.Status)
	require.Equal(t, []WrittenTestFile{unchanged, corrected}, out.Files)
	require.Equal(t, []WrittenTestFile{unchanged, original, dropped}, in.PreviousFiles)
	require.NoFileExists(t, filepath.Join(in.RepoPath, corrected.Path))
	body, err := os.ReadFile(filepath.Join(in.RepoPath, dropped.Path))
	require.NoError(t, err)
	require.Equal(t, "baseline fixture", string(body))
}

func TestFeatureTestWriterKeepsCorrectionsWhenTheProviderRefuses(t *testing.T) {
	in := baseFeatureTestWriterInput(t)
	in.PreviousFiles = []WrittenTestFile{{Path: "tests/test_lookup.py", Content: "old candidate"}}
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{
		agenttest.TurnToolUse("w1", featureTestWriteTool, map[string]any{
			"path": "tests/test_lookup.py", "content": pytestFile,
		}),
		{Err: core.ErrProviderRefusal},
	}}

	out, _, err := RunFeatureTestWriter(testContext(t), PlanningDeps{Registry: newFakeRegistry(t, provider)}, in)

	require.ErrorIs(t, err, core.ErrProviderRefusal)
	require.Equal(t, FeatureTestWriterStatusNoSubmit, out.Status)
	require.Equal(t, []WrittenTestFile{{Path: "tests/test_lookup.py", Content: pytestFile}}, out.Files)
	require.NoFileExists(t, filepath.Join(in.RepoPath, "tests/test_lookup.py"))
}

func TestFeatureTestWriterCanRemoveTheLastStagedFileWithoutDeletingTheBaseline(t *testing.T) {
	in := baseFeatureTestWriterInput(t)
	file := WrittenTestFile{Path: "tests/test_lookup.py", Content: pytestFile}
	in.PreviousFiles = []WrittenTestFile{file}
	require.NoError(t, os.WriteFile(filepath.Join(in.RepoPath, file.Path), []byte("baseline fixture"), 0o600))
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{
		agenttest.TurnToolUse("d1", featureTestRemoveTool, map[string]any{"path": file.Path}),
		agenttest.TurnToolUse("f1", featureTestFailTool, map[string]any{"reason": "no supported fixture remains"}),
	}}

	out, _, err := RunFeatureTestWriter(testContext(t), PlanningDeps{Registry: newFakeRegistry(t, provider)}, in)

	require.NoError(t, err)
	require.Equal(t, FeatureTestWriterStatusFailed, out.Status)
	require.NotNil(t, out.Files)
	require.Empty(t, out.Files)
	require.Equal(t, []WrittenTestFile{file}, in.PreviousFiles)
	body, err := os.ReadFile(filepath.Join(in.RepoPath, file.Path))
	require.NoError(t, err)
	require.Equal(t, "baseline fixture", string(body))
}
