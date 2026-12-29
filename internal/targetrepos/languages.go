package targetrepos

import "strings"

// repoLanguages mirrors REPO_LANGUAGES in
// hyperdrive/agents/lib/target_repositories/config.py. TestRepoLanguagesParity
// fails when the two drift.
var repoLanguages = map[string]string{
	"fastapi-realworld-example-app": "python",
	"microservices-go":              "go",
	"express-ts-sqlite":             "typescript",
	"spring-support-portal":         "java",
	"eshop-onweb":                   "csharp",
	"huginn":                        "ruby",
}

// languageAliases folds a finding's language onto the language a target repo
// is registered under. JavaScript findings inject into the TypeScript repo:
// the sinks and frameworks are the same, and no plain JavaScript repo exists.
var languageAliases = map[string]string{
	"javascript": "typescript",
	"golang":     "go",
}

// CanonicalLanguage lower-cases and trims lang and folds its aliases.
func CanonicalLanguage(lang string) string {
	l := strings.ToLower(strings.TrimSpace(lang))
	if alias, ok := languageAliases[l]; ok {
		return alias
	}
	return l
}

// RepoLanguage returns the language a target repo hosts.
func RepoLanguage(repo string) (string, bool) {
	lang, ok := repoLanguages[repo]
	return lang, ok
}

// ForLanguage returns the repos, in their given order, that host lang. A repo
// with no registered language is never returned: injecting into a repo whose
// language is unknown is how a Python finding ended up in a Java codebase.
func ForLanguage(lang string, repos []string) []string {
	want := CanonicalLanguage(lang)
	if want == "" {
		return nil
	}
	out := make([]string, 0, len(repos))
	for _, repo := range repos {
		if repoLanguages[repo] == want {
			out = append(out, repo)
		}
	}
	return out
}
