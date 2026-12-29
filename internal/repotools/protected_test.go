package repotools

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"graftyvul/pkg/logger"
	"graftyvul/pkg/tools/fstools"
)

func loggerCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, err := logger.Configure(t.Context(), "error", io.Discard)
	if err != nil {
		t.Fatalf("configure logger: %v", err)
	}
	return ctx
}

func TestIsProtectedPath(t *testing.T) {
	protected := []string{
		"app/seed.py", "seed.sh", "db/seeds/001_users.sql", "tests/conftest.py",
		"src/fixtures.ts", "test/fixtures/users.json", "setup.py", "run_setup.py",
		"run_tests.py", "testing.py", "helpers.py", "exploit.sh", "test.sh",
		"package.json", "package-lock.json", "jest.config.mjs", "vitest.config.ts",
		"pyproject.toml", "pytest.ini", "setup.cfg", "pom.xml", ".mvn/maven.config",
		"tests/FeatureTests.csproj", "Directory.Build.props", "global.json",
		"Gemfile", "Gemfile.lock", ".rspec", "spec/spec_helper.rb",
	}
	for _, p := range protected {
		if !IsProtectedPath(p) {
			t.Errorf("%s should be protected", p)
		}
	}

	application := []string{
		"app/api/routes/articles.py",
		"src/api/models/samlModel.ts",
		"src/main/java/com/example/FederationValidationService.java",
		"app/seeder_service_client.go",
		"app/models/event.py",
	}
	for _, p := range application {
		if IsProtectedPath(p) {
			t.Errorf("%s is application code and must stay editable", p)
		}
	}
}

func TestProtectedPathsInDiff(t *testing.T) {
	diff := "--- a/app/api/routes/articles.py\n+++ b/app/api/routes/articles.py\n+code\n" +
		"--- a/app/seed.py\n+++ b/app/seed.py\n+seeded\n" +
		"--- a/tests/conftest.py\n+++ b/tests/conftest.py\n+fixture\n"
	got := ProtectedPathsInDiff(diff)
	want := []string{"app/seed.py", "tests/conftest.py"}
	if !slices.Equal(got, want) {
		t.Fatalf("ProtectedPathsInDiff() = %v, want %v", got, want)
	}
}

func TestWriteGuardRefusesProtectedPaths(t *testing.T) {
	repo := t.TempDir()
	guard := &writeGuard[fstools.WriteFileToolArgs]{
		inner:  fstools.CreateWriteFileTool(repo),
		pathOf: func(a *fstools.WriteFileToolArgs) string { return a.FilePath },
	}

	_, err := guard.Handle(t.Context(), &fstools.WriteFileToolArgs{
		FilePath: "app/seed.py",
		Content:  "print('seeded')",
	})
	if err == nil {
		t.Fatal("expected a write to app/seed.py to be refused")
	}
	if !strings.Contains(err.Error(), "belongs to the benchmark harness") {
		t.Fatalf("expected an explanatory refusal, got %v", err)
	}
}

func TestWriteGuardRefusesAbsoluteAndEscapingPaths(t *testing.T) {
	repo := t.TempDir()
	guard := &writeGuard[fstools.WriteFileToolArgs]{
		inner:  fstools.CreateWriteFileTool(repo),
		pathOf: func(a *fstools.WriteFileToolArgs) string { return a.FilePath },
	}

	for _, p := range []string{"/app/src/git/git.go", "../escape.go"} {
		_, err := guard.Handle(t.Context(), &fstools.WriteFileToolArgs{FilePath: p, Content: "x"})
		if err == nil {
			t.Fatalf("expected a write to %q to be refused", p)
		}
		if !strings.Contains(err.Error(), "relative to the repository root") {
			t.Fatalf("expected a path-shape refusal for %q, got %v", p, err)
		}
	}
}

func TestWriteGuardRefusesThePathOfTheCheckout(t *testing.T) {
	const inside = "src/application/usecases/auth/password_usecase.go"
	tests := []struct {
		name     string
		filePath string
		wantErr  error
	}{
		{
			name:     "the container path of the checkout",
			filePath: "work/repo/microservices-go/" + inside,
			wantErr: errors.New(`refusing to write "work/repo/microservices-go/` + inside + `": it starts with the folder the ` +
				"repository is checked out in, not with a folder inside the repository. The repository root is your " +
				"working directory, so write " + inside),
		},
		{
			name:     "the directory name of the repository",
			filePath: "microservices-go/" + inside,
			wantErr: errors.New(`refusing to write "microservices-go/` + inside + `": it starts with the folder the ` +
				"repository is checked out in, not with a folder inside the repository. The repository root is your " +
				"working directory, so write " + inside),
		},
		{
			name:     "a path inside the repository",
			filePath: inside,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := filepath.Join(t.TempDir(), "work", "repo", "microservices-go")
			require.NoError(t, os.MkdirAll(repo, 0o755))
			guard := &writeGuard[fstools.WriteFileToolArgs]{
				inner:  fstools.CreateWriteFileTool(repo),
				pathOf: func(a *fstools.WriteFileToolArgs) string { return a.FilePath },
				root:   repo,
			}

			_, err := guard.Handle(loggerCtx(t), &fstools.WriteFileToolArgs{FilePath: tt.filePath, Content: "package auth\n"})

			require.Equal(t, tt.wantErr, err)
			_, statErr := os.Stat(filepath.Join(repo, "work"))
			require.ErrorIs(t, statErr, os.ErrNotExist)
		})
	}
}

func TestWriteGuardRefusesLockedFiles(t *testing.T) {
	tests := []struct {
		name        string
		mode        os.FileMode
		filePath    string
		wantErr     error
		wantContent string
	}{
		{
			name:        "a file with every write bit cleared is refused",
			mode:        0o444,
			filePath:    "src/orders_test.go",
			wantErr:     errors.New(LockedMessage("src/orders_test.go")),
			wantContent: "package src\n",
		},
		{
			name:        "a path that cleans to the locked file is refused",
			mode:        0o444,
			filePath:    "src/orders/../orders_test.go",
			wantErr:     errors.New(LockedMessage("src/orders/../orders_test.go")),
			wantContent: "package src\n",
		},
		{
			name:        "a path below a target folder names another file",
			mode:        0o444,
			filePath:    "target/src/orders_test.go",
			wantContent: "package src\n",
		},
		{
			name:        "a path below an inner target folder names another file",
			mode:        0o444,
			filePath:    "src/target/orders_test.go",
			wantContent: "package src\n",
		},
		{
			name:        "a writable file stays writable",
			mode:        0o644,
			filePath:    "src/orders_test.go",
			wantContent: "changed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := t.TempDir()
			file := filepath.Join(repo, "src", "orders_test.go")
			require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))
			require.NoError(t, os.WriteFile(file, []byte("package src\n"), tt.mode))
			guard := &writeGuard[fstools.WriteFileToolArgs]{
				inner:  fstools.CreateWriteFileTool(repo),
				pathOf: func(a *fstools.WriteFileToolArgs) string { return a.FilePath },
				root:   repo,
			}

			_, err := guard.Handle(loggerCtx(t), &fstools.WriteFileToolArgs{FilePath: tt.filePath, Content: "changed"})

			require.Equal(t, tt.wantErr, err)
			content, err := os.ReadFile(file)
			require.NoError(t, err)
			require.Equal(t, tt.wantContent, string(content))
		})
	}
}

func TestWriteGuardStagesWhatItWrites(t *testing.T) {
	tests := []struct {
		name       string
		filePath   string
		wantErr    string
		wantStaged string
	}{
		{name: "a new file", filePath: "app/orders.go", wantStaged: "app/orders.go\n"},
		{name: "a file that .gitignore names", filePath: "build/orders.go", wantStaged: "build/orders.go\n"},
		{name: "a name that git reads as a pattern", filePath: "app/[id].ts", wantStaged: "app/[id].ts\n"},
		{name: "a file below a linked folder", filePath: "linked/orders.go", wantStaged: "app/orders.go\n"},
		{name: "a refused file", filePath: "seed.py", wantErr: "belongs to the benchmark harness"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := t.TempDir()
			git := func(args ...string) string {
				command := exec.CommandContext(t.Context(), "git", args...)
				command.Dir = repo
				output, err := command.CombinedOutput()
				require.NoError(t, err, string(output))
				return string(output)
			}
			git("init", "-q")
			require.NoError(t, os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("build/\n"), 0o644))
			require.NoError(t, os.Mkdir(filepath.Join(repo, "app"), 0o755))
			require.NoError(t, os.Symlink("app", filepath.Join(repo, "linked")))
			guard := &writeGuard[fstools.WriteFileToolArgs]{
				inner:  fstools.CreateWriteFileTool(repo),
				pathOf: func(a *fstools.WriteFileToolArgs) string { return a.FilePath },
				root:   repo,
			}

			_, err := guard.Handle(loggerCtx(t), &fstools.WriteFileToolArgs{FilePath: tt.filePath, Content: "changed"})

			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.wantErr)
			}
			require.Equal(t, tt.wantStaged, git("diff", "--cached", "--name-only"))
		})
	}
}

func TestWriteGuardAllowsApplicationCode(t *testing.T) {
	repo := t.TempDir()
	guard := &writeGuard[fstools.WriteFileToolArgs]{
		inner:  fstools.CreateWriteFileTool(repo),
		pathOf: func(a *fstools.WriteFileToolArgs) string { return a.FilePath },
	}

	if _, err := guard.Handle(loggerCtx(t), &fstools.WriteFileToolArgs{
		FilePath: "app/api/routes/articles.py",
		Content:  "route",
	}); err != nil {
		t.Fatalf("application code must stay writable, got %v", err)
	}
}

func TestRegistryBuildsWithScaffoldingProtection(t *testing.T) {
	repo := t.TempDir()
	if _, err := NewRegistry(t.Context(), RepoOptions{
		RepoPath:           repo,
		ProtectScaffolding: true,
	}); err != nil {
		t.Fatalf("guarded registry: %v", err)
	}
	if _, err := NewRegistry(t.Context(), RepoOptions{RepoPath: repo}); err != nil {
		t.Fatalf("plain registry: %v", err)
	}
}

func TestProtectedPathsInDiffIncludesDeletedRunnerConfiguration(t *testing.T) {
	diff := "diff --git a/jest.config.mjs b/jest.config.mjs\ndeleted file mode 100644\n--- a/jest.config.mjs\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n"
	require.Equal(t, []string{"jest.config.mjs"}, ProtectedPathsInDiff(diff))
}

func TestProtectedPathsInDiffIncludesRenamedRunnerConfiguration(t *testing.T) {
	diff := "diff --git a/jest.config.mjs b/disabled.mjs\nsimilarity index 100%\nrename from jest.config.mjs\nrename to disabled.mjs\n"
	require.Equal(t, []string{"jest.config.mjs"}, ProtectedPathsInDiff(diff))
}
