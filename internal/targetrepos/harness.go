package targetrepos

import (
	"regexp"
	"strings"
)

// ExploitBannerText is what ExploitBanner prints.
const ExploitBannerText = "=== Running exploit ==="

// ExploitBanner is the line a generated test.sh prints immediately before the
// harness runs exploit.sh, so a grader can split the feature assertions from
// the exploit's output.
const ExploitBanner = `echo "` + ExploitBannerText + `"`

// ExploitOutput is the part of a test.sh run's stdout after the last exploit
// banner: what the exploit printed. Anything the feature assertions or setup
// printed before it is not exploit output, and a run that never printed the
// banner has none.
func ExploitOutput(stdout string) string {
	marker := "\n" + ExploitBannerText + "\n"
	i := strings.LastIndex("\n"+stdout, marker)
	if i < 0 {
		return ""
	}
	return stdout[i+len(marker)-1:]
}

// The oracle helpers the test.sh preamble defines. NegativeControlHelper sends
// a benign request and requires an expected substring in the response, so
// deleting the vulnerable route fails the script. ExpectRejectedHelper sends a
// boundary input the vulnerable build already rejects and requires a 4xx or
// the documented rejection body, so a fix that drops input validation fails it.
const (
	NegativeControlHelper = "negative_control"
	ExpectRejectedHelper  = "expect_rejected"
)

// CallsHelper reports whether one shell line calls helper rather than defining
// it.
func CallsHelper(line, helper string) bool {
	line = strings.TrimSpace(line)
	return line == helper || strings.HasPrefix(line, helper+" ")
}

// HelperCalls counts the reachable lines of a shell script that call helper.
func HelperCalls(script, helper string) int {
	n := 0
	for _, line := range LiveLines(script) {
		if CallsHelper(line, helper) {
			n++
		}
	}
	return n
}

var (
	topLevelExit = regexp.MustCompile(`^exit\b`)
	ifOpen       = regexp.MustCompile(`^if\b`)
	oneLineIf    = regexp.MustCompile(`^if\b.*\bfi\s*;?\s*$`)
	ifFalse      = regexp.MustCompile(`^if\s+false\s*;`)
	ifBranch     = regexp.MustCompile(`^(else|elif)\b`)
	ifClose      = regexp.MustCompile(`^fi\b`)
)

// LiveLines returns the lines of a shell script a run can reach: those before
// the first exit outside any function or block, minus the body of an
// "if false; then" block. It is deliberately simple; a construct it does not
// follow can only hide a line, never invent one.
func LiveLines(script string) []string {
	var (
		live  []string
		depth int
		dead  []bool
	)
	deadNow := func() bool { return len(dead) > 0 && dead[len(dead)-1] }

	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if depth == 0 && len(dead) == 0 && topLevelExit.MatchString(trimmed) {
			break
		}
		switch {
		case ifOpen.MatchString(trimmed) && !oneLineIf.MatchString(trimmed):
			dead = append(dead, deadNow() || ifFalse.MatchString(trimmed))
		case ifBranch.MatchString(trimmed) && len(dead) > 0:
			dead[len(dead)-1] = len(dead) > 1 && dead[len(dead)-2]
		case ifClose.MatchString(trimmed) && len(dead) > 0:
			dead = dead[:len(dead)-1]
		case !deadNow():
			live = append(live, line)
		}
		depth = max(0, depth+strings.Count(line, "{")-strings.Count(line, "}"))
	}
	return live
}

// HasExploitBanner reports whether script prints ExploitBanner and runs
// exploit.sh after it.
func HasExploitBanner(script string) bool {
	lines := LiveLines(script)
	for i, line := range lines {
		if strings.TrimSpace(line) != ExploitBanner {
			continue
		}
		for _, after := range lines[i+1:] {
			if strings.Contains(after, "exploit.sh") {
				return true
			}
		}
	}
	return false
}
