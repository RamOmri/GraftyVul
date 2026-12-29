package targetrepos

import (
	"encoding/json"
	"regexp"
	"strings"
)

type RepoConfig struct {
	Port                   int               `json:"port"`
	BaseURL                string            `json:"base_url"`
	HealthEndpoint         string            `json:"health_endpoint"`
	ValidationEndpoints    []string          `json:"validation_endpoints"`
	DroppableTables        []string          `json:"droppable_tables"`
	SupportsFlagExtraction bool              `json:"supports_flag_extraction"`
	SecretFiles            []string          `json:"secret_files"`
	AuthEndpoint           *string           `json:"auth_endpoint"`
	AuthPayload            map[string]string `json:"auth_payload"`
	AuthTokenPath          []string          `json:"auth_token_path"`
	Notes                  string            `json:"notes"`
	SeededAccounts         string            `json:"seeded_accounts"`
	Stack                  string            `json:"stack"`
	Database               string            `json:"database"`
	APIRoot                string            `json:"api_root"`
	Language               string            `json:"language"`
	RepoURL                string            `json:"repo_url"`
	Commit                 string            `json:"commit"`
	Flag                   string            `json:"flag"`
	OracleTargets          []OracleTarget    `json:"oracle_targets"`
	Tests                  RepoTests         `json:"tests"`
}

type RepoTests struct {
	Command   []string `json:"command"`
	Directory string   `json:"directory"`
	FileGlob  string   `json:"file_glob"`

	// RanPattern matches the runner's per-test result line. A suite that exits
	// non-zero without printing one never executed a test: the run died in
	// compilation or collection instead. Both exit the same way, so the
	// pattern is the only thing that separates a red test from a broken one.
	RanPattern string `json:"ran_pattern"`
}

// ProvesATestRan reports whether output contains a per-test result line, so a
// failing suite can be told apart from a suite that never ran.
//
// The pattern is matched in multiline mode so a caret anchors to the start of
// any line. A runner prints its per-test lines in the middle of the output,
// after the package list and the build chatter, so anchoring to the start of
// the whole text would never match them.
func (t RepoTests) ProvesATestRan(output string) bool {
	if t.RanPattern == "" {
		return true
	}
	matched, err := regexp.MatchString("(?m)"+t.RanPattern, output)
	return err == nil && matched
}

// OracleTarget is an existing, realistic row of the target app's own schema
// that setup seeds with the run's flag.
type OracleTarget struct {
	Database string `json:"database"`
	Table    string `json:"table"`
	Column   string `json:"column"`
	Row      string `json:"row"`
	Note     string `json:"note"`
}

type Handle struct {
	Project         string `json:"project"`
	ComposeFile     string `json:"compose_file"`
	RunDir          string `json:"run_dir"`
	AppName         string `json:"app_name"`
	AppAlias        string `json:"app_alias"`
	AppPort         int    `json:"app_port"`
	AttackerNetwork string `json:"attacker_network"`
	Image           string `json:"image"`
	BrowserCanary   string `json:"browser_canary"`
	RepoPath        string `json:"repo_path"`
	BaseURL         string `json:"base_url"`
}

type ExploitValidationOutcome string

const (
	ExploitValidationVerified           ExploitValidationOutcome = "verified"
	ExploitValidationNotReproduced      ExploitValidationOutcome = "not_reproduced"
	ExploitValidationRuntimeUnavailable ExploitValidationOutcome = "runtime_unavailable"
)

type ValidationContext struct {
	BrowserRequired      bool `json:"browser_required,omitempty"`
	AvailabilityRequired bool `json:"availability_required,omitempty"`
}

type ExploitValidationRequest struct {
	Repo              string            `json:"repo"`
	Stdout            string            `json:"stdout"`
	Handle            *Handle           `json:"handle,omitempty"`
	ValidationContext ValidationContext `json:"validation_context"`
}

type ExploitValidationResult struct {
	Triggered bool                     `json:"triggered"`
	Outcome   ExploitValidationOutcome `json:"outcome"`
	Message   string                   `json:"message"`
	Retryable bool                     `json:"retryable"`
}

type BrowserObservation struct {
	Status                 string   `json:"status"`
	Message                string   `json:"message"`
	HTTPStatus             int      `json:"http_status"`
	Executed               bool     `json:"executed"`
	URL                    string   `json:"url"`
	Title                  string   `json:"title"`
	Content                string   `json:"content"`
	Requests               []string `json:"requests"`
	ConsoleErrors          []string `json:"console_errors"`
	PageErrors             []string `json:"page_errors"`
	ConsoleErrorCategories []string `json:"console_error_categories"`
	Error                  string   `json:"error"`
}

type TopologyProbe struct {
	Realized              bool   `json:"realized"`
	FlagEndpoint          string `json:"flag_endpoint"`
	AppReachesFlagService bool   `json:"app_reaches_flag_service"`
	FlagVisibleToApp      bool   `json:"flag_visible_to_app"`
	AttackerDenied        bool   `json:"attacker_denied"`
	Detail                string `json:"detail"`
	TestsPassed           bool   `json:"tests_passed"`
	TestOutput            string `json:"test_output"`
	FlagAppLocal          bool   `json:"flag_app_local"`
	BrowserRequired       bool   `json:"browser_required"`
	OK                    bool   `json:"ok"`
	Feedback              string `json:"feedback"`
}

type SetupResult struct {
	Success    bool   `json:"success"`
	Message    string `json:"message"`
	Repository string `json:"repository"`
}

type ValidateSetupResult struct {
	OK         bool   `json:"ok"`
	HealthURL  string `json:"health_url"`
	StatusCode string `json:"status_code"`
	Detail     string `json:"detail"`
}

type ScriptResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	TimedOut bool   `json:"timed_out"`
}

type CommandResult struct {
	Command  string `json:"command"`
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
}

type RunInAppResult struct {
	Realized bool            `json:"realized"`
	Detail   string          `json:"detail"`
	Results  []CommandResult `json:"results"`
}

type ReproducibleCaseFiles struct {
	ComposeYAML string `json:"compose_yaml"`
	Dockerfile  string `json:"dockerfile"`
}

type PingResult struct {
	Pong   bool   `json:"pong"`
	Docker bool   `json:"docker"`
	Flag   string `json:"flag"`
}

type RealizeRequest struct {
	Topology json.RawMessage `json:"topology"`
	Repo     string          `json:"repo"`
	RepoPath string          `json:"repo_path"`
	Flag     string          `json:"flag,omitempty"`
}

type ProbeRequest struct {
	Topology      json.RawMessage    `json:"topology"`
	Repo          string             `json:"repo"`
	RepoPath      string             `json:"repo_path,omitempty"`
	Handle        *Handle            `json:"handle,omitempty"`
	RunTests      bool               `json:"run_tests,omitempty"`
	Flag          string             `json:"flag,omitempty"`
	ExpectedTests []ExpectedTestFile `json:"expected_tests,omitzero"`
}

// ExpectedTestFile names an accepted test file whose tests a topology probe must run and pass.
// Tests lists the Go test functions that must each pass. Without Tests, one passed test from the file is enough.
type ExpectedTestFile struct {
	Path  string   `json:"path"`
	Tests []string `json:"tests,omitzero"`
}

type RunInAppRequest struct {
	Commands []string        `json:"commands"`
	Handle   *Handle         `json:"handle,omitempty"`
	Topology json.RawMessage `json:"topology,omitempty"`
	Repo     string          `json:"repo,omitempty"`
	RepoPath string          `json:"repo_path,omitempty"`
}

// RunScriptRequest runs a script for an agent. The script never sees the run
// flag or trace id unless SeedsFlag is set: a harness test.sh that seeds the
// app through run_setup.py keeps FLAG and unsets it before anything else runs.
type RunScriptRequest struct {
	ScriptPath string  `json:"script_path"`
	Repo       string  `json:"repo,omitempty"`
	Where      string  `json:"where,omitempty"`
	Timeout    int     `json:"timeout,omitempty"`
	Cwd        string  `json:"cwd,omitempty"`
	Handle     *Handle `json:"handle,omitempty"`
	SeedsFlag  bool    `json:"seeds_flag,omitempty"`
}

type ScaffoldResult struct {
	Success        bool     `json:"success"`
	FailedSteps    []string `json:"failed_steps"`
	MissingFiles   []string `json:"missing_files"`
	HarnessVersion string   `json:"harness_version"`
}

// RepoImage is the per-target-repository image a generated case pins instead of
// copying the harness beside itself. Available is false when the content hash
// has no published image, which leaves the case on the copy path.
type RepoImage struct {
	Available bool   `json:"available"`
	Repo      string `json:"repo"`
	Version   string `json:"version"`
	Tag       string `json:"tag"`
	Ref       string `json:"ref"`
	Image     string `json:"image"`
	Digest    string `json:"digest"`
	Detail    string `json:"detail"`
}

// otherServiceLogsMarker and appLogsMarkerSuffix bracket the app's own startup
// output inside a realizer failure, which also carries compose stderr and
// every sibling container's logs.
const (
	otherServiceLogsMarker = "--- other service logs ---"
	appLogsMarkerSuffix    = "logs (the app's own startup error -- read this first) ---"
	maxBuildErrorBytes     = 2000
)

// BuildErrorExcerpt reduces a topology failure to the app container's own
// build error.
//
// The full text runs to several kilobytes of compose stderr, database startup
// chatter and the harness's own scaffolding. None of that tells an agent why
// its test file would not compile, and handing the whole thing to a model that
// is being asked to write tests has drawn a safety refusal.
func BuildErrorExcerpt(feedback string) string {
	if idx := strings.Index(feedback, otherServiceLogsMarker); idx >= 0 {
		feedback = feedback[:idx]
	}
	if idx := strings.Index(feedback, appLogsMarkerSuffix); idx >= 0 {
		feedback = feedback[idx+len(appLogsMarkerSuffix):]
	}
	feedback = strings.TrimSpace(feedback)
	if len(feedback) > maxBuildErrorBytes {
		feedback = "..." + feedback[len(feedback)-maxBuildErrorBytes:]
	}
	return feedback
}
