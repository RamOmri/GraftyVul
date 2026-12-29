package targetrepos

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	pyRepoLanguagesBlock = regexp.MustCompile(
		`(?s)\nREPO_LANGUAGES: dict\[str, str\] = \{\n(.*?)\n\}`)
	pyDictEntry = regexp.MustCompile(`"([^"]+)":\s*"([^"]+)",?`)
)

func pythonRepoLanguages(t *testing.T) map[string]string {
	t.Helper()

	hyperdrive, err := findHyperdrivePath()
	require.NoError(t, err)
	src, err := os.ReadFile(filepath.Join(
		hyperdrive, "agents", "lib", "target_repositories", "config.py"))
	require.NoError(t, err)

	block := pyRepoLanguagesBlock.FindSubmatch(src)
	require.NotNil(t, block, "REPO_LANGUAGES literal not found in config.py")

	out := map[string]string{}
	for _, m := range pyDictEntry.FindAllSubmatch(block[1], -1) {
		out[string(m[1])] = string(m[2])
	}
	return out
}

func TestRepoLanguagesParity(t *testing.T) {
	assert.Equal(t, pythonRepoLanguages(t), repoLanguages)
}

func TestForLanguage(t *testing.T) {
	all := []string{
		"fastapi-realworld-example-app",
		"microservices-go",
		"express-ts-sqlite",
		"spring-support-portal",
		"eshop-onweb",
		"huginn",
		"unregistered-repo",
	}
	tests := []struct {
		name  string
		lang  string
		repos []string
		want  []string
	}{
		{
			name: "python", lang: "python", repos: all,
			want: []string{"fastapi-realworld-example-app"},
		},
		{
			name: "case and space folded", lang: "  Python ", repos: all,
			want: []string{"fastapi-realworld-example-app"},
		},
		{
			name: "javascript routes to typescript", lang: "javascript",
			repos: all, want: []string{"express-ts-sqlite"},
		},
		{
			name: "golang routes to go", lang: "golang", repos: all,
			want: []string{"microservices-go"},
		},
		{
			name: "java", lang: "java", repos: all,
			want: []string{"spring-support-portal"},
		},
		{
			name: "csharp", lang: "csharp", repos: all,
			want: []string{"eshop-onweb"},
		},
		{
			name: "matching repo not configured", lang: "python",
			repos: []string{"express-ts-sqlite"}, want: []string{},
		},
		{
			name: "ruby", lang: "ruby", repos: all,
			want: []string{"huginn"},
		},
		{name: "unsupported language", lang: "rust", repos: all, want: []string{}},
		{name: "empty language", lang: "", repos: all, want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, ForLanguage(tt.lang, tt.repos))
		})
	}
}
