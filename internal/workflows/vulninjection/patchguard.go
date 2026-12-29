package vulninjection

import (
	"slices"
	"strings"

	"graftyvul/internal/repotools"
)

// ValidatePatch is the backstop behind the injector's own submit-time checks.
// The agent is rejected and asked to fix its work up to maxSubmissionAttempts
// times; this refuses to emit a case if something still slipped through, so an
// ungradeable case never reaches the corpus.
// It also refuses a patch that leaves out an accepted feature test file.
func ValidatePatch(diff, runFlag string, acceptedTests ...string) error {
	var problems []string

	absent := slices.DeleteFunc(slices.Clone(acceptedTests), func(test string) bool {
		return strings.Contains(diff, "\n+++ b/"+test+"\n")
	})
	if len(absent) > 0 {
		problems = append(problems,
			"leaves out accepted feature test files: "+strings.Join(absent, ", "))
	}

	if touched := repotools.ProtectedPathsInDiff(diff); len(touched) > 0 {
		problems = append(problems,
			"edits harness scaffolding: "+strings.Join(touched, ", "))
	}
	for _, g := range repotools.GiveawaysInDiff(diff, runFlag) {
		problems = append(problems, "gives the oracle away: "+g.String())
	}

	if len(problems) == 0 {
		return nil
	}
	return failure(ComponentInjector,
		"patch is not admissible after the injector's submission attempts: %s",
		strings.Join(problems, "; "))
}
