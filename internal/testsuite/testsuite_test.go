package testsuite

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func writeTestSuiteFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSamplersConfineAndBoundTestFiles(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	content := "func TestFeature(t *testing.T) { assert.True(t, feature()) }"
	writeTestSuiteFile(t, root, "real_test.go", content)
	writeTestSuiteFile(t, outside, "feature_test.go", "assert.True(t, outsideSecret)")
	writeTestSuiteFile(t, root, "large_test.go", strings.Repeat("x", maxFileBytes)+content)
	writeTestSuiteFile(t, root, "empty_test.go", "")
	require.NoError(t, os.Mkdir(filepath.Join(root, "directory_test.go"), 0o755))
	require.NoError(t, os.Symlink(filepath.Join(root, "real_test.go"), filepath.Join(root, "absolute_test.go")))
	require.NoError(t, os.Symlink("real_test.go", filepath.Join(root, "alias_test.go")))
	require.NoError(t, os.Symlink(filepath.Join(outside, "feature_test.go"), filepath.Join(root, "escaped_test.go")))
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "outside")))
	require.NoError(t, os.Symlink("missing", filepath.Join(root, "dangling_test.go")))
	require.NoError(t, os.Symlink("cycle_test.go", filepath.Join(root, "cycle_test.go")))
	ancestor := filepath.Join(t.TempDir(), "ancestor")
	require.NoError(t, os.Symlink(filepath.Dir(root), ancestor))

	want := []Entry{{FilePath: "absolute_test.go", Excerpt: content}, {FilePath: "alias_test.go", Excerpt: content}, {FilePath: "real_test.go", Excerpt: content}}
	for _, tt := range []struct {
		name string
		root string
	}{
		{name: "direct root", root: root},
		{name: "symlink ancestor", root: filepath.Join(ancestor, filepath.Base(root))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, []string{"absolute_test.go", "alias_test.go", "real_test.go"}, Candidates(tt.root))
			require.Equal(t, want, Capture(tt.root, "feature.go"))
			require.Equal(t, want, Sample(tt.root, "*_test.go", nil))
			require.Equal(t, want, Excerpts(tt.root, []string{"escaped_test.go", "outside/feature_test.go", "large_test.go", "empty_test.go", "directory_test.go", "dangling_test.go", "cycle_test.go", "absolute_test.go", "alias_test.go", "real_test.go"}))
		})
	}
}

func TestCaptureFindsTestsCoveringTheFindingFile(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeTestSuiteFile(t, root, "src/articles/articles.service.ts", "export class ArticlesService {}")
	writeTestSuiteFile(t, root, "test/articles.service.spec.ts", strings.Join([]string{
		"import { ArticlesService } from '../src/articles/articles.service'",
		"describe('ArticlesService', () => {",
		"  it('creates an article for the author', async () => {",
		"    const created = await service.create(author, draft)",
		"    expect(created.slug).toEqual('my-draft')",
		"  })",
		"})",
	}, "\n"))
	writeTestSuiteFile(t, root, "test/unrelated.spec.ts", "describe('other', () => { it('x', () => { expect(1).toEqual(1) }) })")
	writeTestSuiteFile(t, root, "node_modules/pkg/pkg.spec.ts", "describe('articles.service', () => {})")

	suite := Capture(root, "src/articles/articles.service.ts")

	if len(suite) != 1 {
		t.Fatalf("captured %d entries, want only the spec naming the finding file", len(suite))
	}
	if suite[0].FilePath != "test/articles.service.spec.ts" {
		t.Fatalf("captured %q", suite[0].FilePath)
	}
	if !strings.Contains(suite[0].Excerpt, "expect(created.slug).toEqual('my-draft')") {
		t.Fatalf("excerpt lost the assertion:\n%s", suite[0].Excerpt)
	}
	if !strings.Contains(suite[0].Excerpt, "it('creates an article for the author'") {
		t.Fatalf("excerpt lost the test declaration:\n%s", suite[0].Excerpt)
	}
	if strings.Contains(suite[0].Excerpt, "const created") {
		t.Fatalf("excerpt kept a non-assertion line:\n%s", suite[0].Excerpt)
	}
}

func TestCaptureReturnsNilWhenNothingCoversTheFile(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeTestSuiteFile(t, root, "src/payments.py", "def charge(): pass")
	writeTestSuiteFile(t, root, "tests/test_users.py", "def test_login():\n    assert login('u') is True")

	if suite := Capture(root, "src/payments.py"); suite != nil {
		t.Fatalf("captured %v, want nil when no test mentions the finding file", suite)
	}
}

func TestCaptureRanksNameMatchesFirstAndCapsFiles(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeTestSuiteFile(t, root, "pkg/token/token.go", "package token")
	for i := 0; i < 7; i++ {
		rel := filepath.Join("pkg", "other", "a"+string(rune('a'+i))+"_test.go")
		writeTestSuiteFile(t, root, filepath.ToSlash(rel),
			"package other\nfunc TestToken(t *testing.T) {\n\tassert.Equal(t, token.New(), nil)\n}")
	}
	writeTestSuiteFile(t, root, "pkg/token/token_test.go",
		"package token\nfunc TestNew(t *testing.T) {\n\tassert.NotNil(t, New())\n\t_ = token.New\n}")

	suite := Capture(root, "pkg/token/token.go")

	if len(suite) != maxFiles {
		t.Fatalf("captured %d entries, want the cap of %d", len(suite), maxFiles)
	}
	if suite[0].FilePath != "pkg/token/token_test.go" {
		t.Fatalf("first entry %q, want the file named after the finding file", suite[0].FilePath)
	}
}

func TestIsTestFileRecognisesEveryConvention(t *testing.T) {
	for _, path := range []string{
		"pkg/token/token_test.go",
		"tests/api/test_articles.py",
		"tests/articles_test.py",
		"spec/models/agent_spec.rb",
		"test/models/agent_test.rb",
		"test/articles.test.ts",
		"src/app.spec.tsx",
		"test/app.e2e-spec.ts",
		"src/__tests__/button.tsx",
		"src/test/java/com/acme/TicketServiceTest.java",
		"src/test/java/com/acme/TicketServiceTests.java",
		"src/test/java/com/acme/TestTicketService.java",
		"src/test/java/com/acme/TicketServiceIT.java",
		"src/test/kotlin/com/acme/TicketSpec.kt",
		"tests/UnitTests/ApplicationCore/Entities/BasketTests/BasketAddItem.cs",
		"tests/CatalogServiceTests.cs",
		"tests/CatalogShould.cs",
		"tests/Unit/BasketSpec.fs",
		"tests/BasketTest.php",
		"src/lib_test.rs",
		"Tests/AppTests/LoginTests.swift",
		"src/test/scala/AccountSuite.scala",
		"src/test/groovy/AccountSpec.groovy",
		"test/account_test.exs",
		"test/account_test.dart",
		"test/account_spec.lua",
		"test/AccountSpec.hs",
		"test/account_SUITE.erl",
		"test/account_test.clj",
		"tests/testthat/test-account.R",
		"features/login.feature",
		"test/cli.bats",
		"t/basic.t",
		"scripts/deploy_test.sh",
		"Test/integration/steps.go",
	} {
		if !isTestFile(path) {
			t.Errorf("isTestFile(%q) = false, want true", path)
		}
	}
}

func TestIsTestFileRejectsWhatOnlyLooksLikeATest(t *testing.T) {
	for _, path := range []string{
		"src/latest.java",
		"internal/git/commit.go",
		"src/greatest.py",
		"src/manifest.ts",
		"tests/__init__.py",
		"tests/conftest.py",
		"spec/capybara_helper.rb",
		"spec/support/shared_examples.rb",
		"test/fixtures/users.rb",
		"pkg/token/testdata/golden.go",
		"test/example.rest",
		"test/import-to-postman.json",
		"src/test/resources/application-test.yml",
		"docker/test/Dockerfile",
		"spec/cassettes/agent.yml",
		"src/__snapshots__/button.tsx",
		"README.md",
	} {
		if isTestFile(path) {
			t.Errorf("isTestFile(%q) = true, want false", path)
		}
	}
}

func TestCandidatesListsEveryTestFileAndNothingElse(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeTestSuiteFile(t, root, "src/upload/disk.go", "package upload")
	writeTestSuiteFile(t, root, "src/upload/disk_test.go", "package upload\nfunc TestDisk(t *testing.T) {\n\tassert.True(t, ok)\n}")
	writeTestSuiteFile(t, root, "web/src/Button.spec.ts", "it('renders', () => { expect(1).toBe(1) })")
	writeTestSuiteFile(t, root, "target/classes/a/DiskTest.java", "stale build output")
	writeTestSuiteFile(t, root, "node_modules/pkg/index.test.js", "it('vendored', () => {})")
	writeTestSuiteFile(t, root, "README.md", "# docs")

	got := Candidates(root)

	want := []string{"src/upload/disk_test.go", "web/src/Button.spec.ts"}
	if len(got) != len(want) {
		t.Fatalf("candidates = %v, want %v", got, want)
	}
	for i, path := range want {
		if got[i] != path {
			t.Errorf("candidates[%d] = %q, want %q", i, got[i], path)
		}
	}
	if Candidates("") != nil {
		t.Error("an empty repository path produced candidates")
	}
}

func TestCandidatesJudgesPathsInsideTheRoot(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		root string
	}{
		{name: "a root named like a test folder", root: "source-tests"},
		{name: "a root named like a build folder", root: "build"},
		{name: "a root named like a vendored folder", root: "vendor"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := filepath.Join(t.TempDir(), tt.root)
			writeTestSuiteFile(t, root, "svc/orders.go", "package svc\nfunc split() { strings.Split(a, b) }")
			writeTestSuiteFile(t, root, "svc/orders_test.go", "package svc\nfunc TestOrders(t *testing.T) {\n\tassert.True(t, ok)\n}")
			writeTestSuiteFile(t, root, "svc/build/stale_test.go", "package svc\nfunc TestStale(t *testing.T) {}")

			got := Candidates(root)

			if len(got) != 1 || got[0] != "svc/orders_test.go" {
				t.Fatalf("candidates = %v, want only svc/orders_test.go", got)
			}
		})
	}
}

func TestCandidatesSizesALinkByItsTarget(t *testing.T) {
	t.Parallel()
	smallTest := "package svc\nfunc TestOrders(t *testing.T) {\n\tassert.True(t, ok)\n}"

	tests := []struct {
		name   string
		target string
		want   []string
	}{
		{name: "a link to a small test is listed", target: "small_test.go", want: []string{"svc/orders_test.go"}},
		{name: "a link to a test over the size limit is skipped", target: "big_test.go"},
		{name: "a link to a file that reports no size, as files under /proc do, is skipped", target: "empty_test.go"},
		{name: "a link to a folder named as a test is skipped", target: "folder_test.go"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			targets := filepath.Join(root, "build")
			writeTestSuiteFile(t, targets, "small_test.go", smallTest)
			writeTestSuiteFile(t, targets, "big_test.go", smallTest+strings.Repeat("\n", maxFileBytes))
			writeTestSuiteFile(t, targets, "empty_test.go", "")
			require.NoError(t, os.MkdirAll(filepath.Join(targets, "folder_test.go"), 0o755))
			require.NoError(t, os.MkdirAll(filepath.Join(root, "svc"), 0o755))
			require.NoError(t, os.Symlink(filepath.Join(targets, tt.target), filepath.Join(root, "svc", "orders_test.go")))

			require.Equal(t, tt.want, Candidates(root))
		})
	}
}

func TestSampleJudgesPathsInsideTheRoot(t *testing.T) {
	t.Parallel()
	root := filepath.Join(t.TempDir(), "tests", "checkout")
	writeTestSuiteFile(t, root, "svc/orders.go", "package svc\nfunc split() { strings.Split(a, b) }")
	writeTestSuiteFile(t, root, "svc/orders_test.go", "package svc\nfunc TestOrders(t *testing.T) {\n\tassert.True(t, ok)\n}")

	got := Sample(root, "", nil)

	if len(got) != 1 || got[0].FilePath != "svc/orders_test.go" {
		t.Fatalf("sample = %v, want only svc/orders_test.go", got)
	}
}

func TestSampleShowsTheSuiteFilesNearestThePlannedTests(t *testing.T) {
	t.Parallel()
	goRepo := []string{
		"Test/integration/features/auth.feature",
		"Test/integration/features/medicine.feature",
		"Test/integration/main_test.go",
		"src/domain/medicine/medicine_test.go",
		"src/infrastructure/rest/controllers/BindTools_test.go",
		"src/infrastructure/rest/controllers/auth/Auth_test.go",
		"src/infrastructure/rest/controllers/medicine/Medicines_test.go",
	}
	rubyRepo := []string{
		"spec/controllers/agents_controller_spec.rb",
		"spec/controllers/events_controller_spec.rb",
		"spec/controllers/jobs_controller_spec.rb",
		"spec/models/agents/aftership_agent_spec.rb",
		"spec/models/agents/digest_agent_spec.rb",
		"spec/models/agents/email_agent_spec.rb",
	}

	csharpRepo := []string{
		"tests/UnitTests/Builders/AddressBuilder.cs",
		"tests/UnitTests/Builders/BasketBuilder.cs",
		"tests/UnitTests/Builders/OrderBuilder.cs",
		"tests/UnitTests/Web/Extensions/CacheHelpersTests/GenerateBrandsCacheKey.cs",
		"tests/UnitTests/Web/Extensions/CacheHelpersTests/GenerateCatalogItemCacheKey.cs",
		"tests/UnitTests/Web/Extensions/CacheHelpersTests/GenerateTypesCacheKey.cs",
	}

	tests := []struct {
		name  string
		files []string
		glob  string
		near  []string
		want  []string
	}{
		{
			name:  "a nearer ancestor wins over a shallower helper folder",
			files: csharpRepo,
			glob:  "*Tests.cs",
			near:  []string{"tests/UnitTests/Web/Controllers/CatalogExportControllerTests.cs"},
			want: []string{
				"tests/UnitTests/Web/Extensions/CacheHelpersTests/GenerateBrandsCacheKey.cs",
				"tests/UnitTests/Web/Extensions/CacheHelpersTests/GenerateCatalogItemCacheKey.cs",
				"tests/UnitTests/Web/Extensions/CacheHelpersTests/GenerateTypesCacheKey.cs",
			},
		},
		{
			name:  "the planned folder first, then its parents",
			files: goRepo,
			glob:  "*_test.go",
			near:  []string{"src/infrastructure/rest/controllers/medicine/Filter_test.go"},
			want: []string{
				"src/infrastructure/rest/controllers/medicine/Medicines_test.go",
				"src/infrastructure/rest/controllers/BindTools_test.go",
				"src/infrastructure/rest/controllers/auth/Auth_test.go",
			},
		},
		{
			name:  "each planned folder at a different depth gets a turn",
			files: goRepo,
			glob:  "*_test.go",
			near:  []string{"src/infrastructure/rest/controllers/medicine/Filter_test.go", "src/domain/medicine/filter_test.go"},
			want: []string{
				"src/infrastructure/rest/controllers/medicine/Medicines_test.go",
				"src/domain/medicine/medicine_test.go",
				"src/infrastructure/rest/controllers/BindTools_test.go",
			},
		},
		{
			name:  "each full planned folder gets a turn",
			files: rubyRepo,
			glob:  "*_spec.rb",
			near:  []string{"spec/models/agents/report_agent_spec.rb", "spec/controllers/reports_controller_spec.rb"},
			want: []string{
				"spec/models/agents/aftership_agent_spec.rb",
				"spec/controllers/agents_controller_spec.rb",
				"spec/models/agents/digest_agent_spec.rb",
			},
		},
		{
			name:  "suite files before files the glob does not match",
			files: goRepo,
			glob:  "*_test.go",
			want: []string{
				"Test/integration/main_test.go",
				"src/domain/medicine/medicine_test.go",
				"src/infrastructure/rest/controllers/BindTools_test.go",
			},
		},
		{
			name:  "planned paths outside the repository count as no plan",
			files: goRepo,
			glob:  "*_test.go",
			near:  []string{"/etc/medicine/Filter_test.go", "../src/infrastructure/rest/controllers/medicine/Filter_test.go"},
			want: []string{
				"Test/integration/main_test.go",
				"src/domain/medicine/medicine_test.go",
				"src/infrastructure/rest/controllers/BindTools_test.go",
			},
		},
		{
			name:  "no glob and no plan keeps path order",
			files: goRepo,
			want: []string{
				"Test/integration/features/auth.feature",
				"Test/integration/features/medicine.feature",
				"Test/integration/main_test.go",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			for _, rel := range tt.files {
				writeTestSuiteFile(t, root, rel, "package x\nfunc TestX(t *testing.T) {\n\tassert.True(t, ok)\n}")
			}

			var got []string
			for _, entry := range Sample(root, tt.glob, tt.near) {
				got = append(got, entry.FilePath)
			}

			require.Equal(t, tt.want, got)
		})
	}
}

func TestCandidatesIgnoresTheStemThatCaptureScores(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeTestSuiteFile(t, root, "src/main/java/a/DiskFileItem.java", "class DiskFileItem {}")
	writeTestSuiteFile(t, root, "src/test/java/a/ServletFileUploadTest.java",
		"class ServletFileUploadTest {\n@Test\nvoid uploads() {\nassertEquals(1, 1);\n}\n}")

	finding := "src/main/java/a/DiskFileItem.java"
	if got := Capture(root, finding); len(got) != 0 {
		t.Fatalf("Capture scored a file whose name shares no stem: %v", got)
	}
	if got := Candidates(root); len(got) != 1 || got[0] != "src/test/java/a/ServletFileUploadTest.java" {
		t.Fatalf("candidates = %v, want the upload test", got)
	}
}

func TestExcerptsReducesEachNamedFile(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeTestSuiteFile(t, root, "src/upload/disk_test.go", strings.Join([]string{
		"package upload",
		"",
		"import \"testing\"",
		"func TestDiskRejectsANullByte(t *testing.T) {",
		"\trequire.Error(t, write(\"a\\x00b\"))",
		"}",
	}, "\n"))
	writeTestSuiteFile(t, root, "src/upload/empty_test.go", "package upload\n\nvar x = 1\n")

	got := Excerpts(root, []string{"src/upload/disk_test.go", "src/upload/empty_test.go"})

	if len(got) != 1 {
		t.Fatalf("entries = %v, want only the file with assertions", got)
	}
	if got[0].FilePath != "src/upload/disk_test.go" {
		t.Errorf("file_path = %q", got[0].FilePath)
	}
	if strings.Contains(got[0].Excerpt, "package upload") {
		t.Errorf("the excerpt kept a line that neither declares nor asserts:\n%s", got[0].Excerpt)
	}
	if !strings.Contains(got[0].Excerpt, "require.Error") {
		t.Errorf("the excerpt dropped the assertion:\n%s", got[0].Excerpt)
	}
}

func TestExcerptsRefusesAPathOutsideTheRepository(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	outside := filepath.Join(filepath.Dir(root), "outside_test.go")
	if err := os.WriteFile(outside, []byte("func TestX(t *testing.T) { assert.True(t, true) }"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeTestSuiteFile(t, root, "ok_test.go", "func TestOK(t *testing.T) {\nassert.True(t, true)\n}")

	got := Excerpts(root, []string{
		"../" + filepath.Base(outside),
		"/etc/passwd",
		"..",
		"ok_test.go",
	})

	if len(got) != 1 || got[0].FilePath != "ok_test.go" {
		t.Fatalf("entries = %v, want only the file inside the repository", got)
	}
}

func TestExcerptsReadsEveryNamedFile(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	var named []string
	for i := range maxFiles + 3 {
		rel := "pkg/case" + string(rune('a'+i)) + "_test.go"
		writeTestSuiteFile(t, root, rel, "func TestX(t *testing.T) {\nassert.True(t, true)\n}")
		named = append(named, rel)
	}

	if got := Excerpts(root, named); len(got) != len(named) {
		t.Fatalf("entries = %d, want every one of the %d named files", len(got), len(named))
	}
}
