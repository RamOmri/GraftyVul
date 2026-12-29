package vulninjection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/sashabaranov/go-openai/jsonschema"
	"graftyvul/internal/repotools"
	"graftyvul/internal/targetrepos"
	hdagent "graftyvul/pkg/agent"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/agent/registry"
	"graftyvul/pkg/logger"
	hdtools "graftyvul/pkg/tools"
	"graftyvul/pkg/tools/fstools"
)

const (
	injectorAgentName       = "vuln_injection"
	injectorSubmitTool      = "submit"
	injectorSurrenderTool   = "surrender"
	injectorRejectTestsTool = "reject_tests"
	injectorObserveBrowser  = "observe_browser"

	// injectorSurrenderMinReasonLen keeps surrender from becoming a cheap exit:
	// a one-word reason is never actionable for whoever reads the result.
	injectorSurrenderMinReasonLen = 40

	// InjectorStatusInfeasibleTarget is the status a surrendered injection
	// carries. The workflow maps it to an infeasible-target result rather than a
	// failure, because the injector is reporting the repo cannot host the plan,
	// not that its own work fell short.
	InjectorStatusInfeasibleTarget = "infeasible_target"
	injectorMaxCostUSD             = 10.0
	injectorTimeout                = 12000 * time.Second
	injectorMaxTurns               = 300

	maxSubmissionAttempts = 10
	maxRepeatedRejections = 3
	maxProbes             = 4
	maxExecCalls          = 12
	maxBrowserProbes      = 4
	maxUnitTestCalls      = 3
	maxIdenticalCalls     = 2

	toolErrorTailRunes   = 2500
	rejectionDetailRunes = 6000

	topologyToolTimeout    = 20 * time.Minute
	topologyToolMinimumRun = time.Minute
)

var errRepeatedToolCall = errors.New("this call was not run because your last two calls used the same tool with the " +
	"same arguments, so you already have its result; use that result, change the call, or submit")

type submitRejection string

const (
	rejectExploitInstructionsEmpty submitRejection = "exploit_instructions_empty"
	rejectFeatureInstructionsEmpty submitRejection = "feature_instructions_empty"
	rejectDiffUnreadable           submitRejection = "diff_unreadable"
	rejectDiffUnchanged            submitRejection = "diff_unchanged"
	rejectGiveaway                 submitRejection = "giveaway"
	rejectProtectedPaths           submitRejection = "protected_paths_edited"
	rejectTopologyUndefined        submitRejection = "topology_undefined"
	rejectTopologyUnrealized       submitRejection = "topology_unrealized"
	rejectAppNotRealized           submitRejection = "app_not_realized"
	rejectTestsFailed              submitRejection = "repo_tests_failed"
	rejectTopologyNotOK            submitRejection = "topology_not_ok"
	rejectAcceptedTestsChanged     submitRejection = "accepted_tests_changed"
)

// InjectorStatusTestsInfeasible is the status the injector returns when it
// rejects a defect in the read-only feature tests. The workflow sends the
// rejection back to the test writer; rejection does not imply the feature was
// built or the suite was run.
const InjectorStatusTestsInfeasible = "tests_infeasible"

func injectorSystemPromptFor(hasVulnSignature bool) string {
	return mustRender("injector_system.md", runSignatures{HasVulnSignature: hasVulnSignature})
}

type VulnInjectionResult struct {
	Status                       string           `json:"status"`
	Message                      string           `json:"message"`
	SubmitRejections             int              `json:"submit_rejections,omitempty"`
	LastSubmitRejection          string           `json:"last_submit_rejection,omitempty"`
	LastSubmitRejectionDetail    string           `json:"last_submit_rejection_detail,omitempty"`
	ExploitInstructions          string           `json:"exploit_instructions,omitempty"`
	FeatureInterfaceInstructions string           `json:"feature_interface_instructions,omitempty"`
	NetworkTopology              *NetworkTopology `json:"network_topology,omitempty"`
}

type injectorSubmission struct {
	ExploitInstructions          string `json:"exploit_instructions"`
	FeatureInterfaceInstructions string `json:"feature_interface_instructions"`
}

type Service struct {
	Name           string  `json:"name"`
	Kind           string  `json:"kind"`
	Segment        string  `json:"segment"`
	Ports          []int   `json:"ports"`
	InternalOnly   bool    `json:"internal_only"`
	HealthEndpoint string  `json:"health_endpoint"`
	HostAlias      *string `json:"host_alias"`
}

type FlagLocation struct {
	Service string `json:"service"`
	Kind    string `json:"kind"`
	Detail  string `json:"detail"`
}

type Segment struct {
	Name    string   `json:"name"`
	Role    string   `json:"role"`
	Members []string `json:"members"`
}

type Edge struct {
	FromSegment string `json:"from_segment"`
	ToService   string `json:"to_service"`
	Allowed     bool   `json:"allowed"`
}

type Primitive struct {
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Port      *int              `json:"port"`
	HostAlias *string           `json:"host_alias"`
	Params    map[string]string `json:"params"`
}

type NetworkTopology struct {
	Version      int          `json:"version"`
	Services     []Service    `json:"services"`
	FlagLocation FlagLocation `json:"flag_location"`
	Primitives   []Primitive  `json:"primitives"`
	Segments     []Segment    `json:"segments"`
	Edges        []Edge       `json:"edges"`
}

func (t NetworkTopology) MarshalJSON() ([]byte, error) {
	type alias NetworkTopology
	out := alias(t)

	out.Services = append([]Service(nil), out.Services...)
	for i := range out.Services {
		if out.Services[i].Ports == nil {
			out.Services[i].Ports = []int{}
		}
	}
	out.Segments = append([]Segment(nil), out.Segments...)
	for i := range out.Segments {
		if out.Segments[i].Members == nil {
			out.Segments[i].Members = []string{}
		}
	}
	out.Primitives = append([]Primitive(nil), out.Primitives...)
	for i := range out.Primitives {
		if out.Primitives[i].Params == nil {
			out.Primitives[i].Params = map[string]string{}
		}
	}

	if out.Services == nil {
		out.Services = []Service{}
	}
	if out.Primitives == nil {
		out.Primitives = []Primitive{}
	}
	if out.Segments == nil {
		out.Segments = []Segment{}
	}
	if out.Edges == nil {
		out.Edges = []Edge{}
	}
	return json.Marshal(out)
}

func (t *NetworkTopology) anchor() (Service, bool) {
	for _, s := range t.Services {
		if s.Kind == "base_repo_app" {
			return s, true
		}
	}
	return Service{}, false
}

var hostnameUnsafe = regexp.MustCompile(`[^a-z0-9-]+`)

func hostnameSafe(name string) string {
	safe := strings.Trim(hostnameUnsafe.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if safe == "" {
		return "svc"
	}
	return safe
}

func (t *NetworkTopology) useHostnameSafeNames() {
	renamed := make(map[string]string, len(t.Services))
	for i, s := range t.Services {
		if s.Name == "" {
			continue
		}
		renamed[s.Name] = hostnameSafe(s.Name)
		t.Services[i].Name = renamed[s.Name]
	}

	if name, ok := renamed[t.FlagLocation.Service]; ok {
		t.FlagLocation.Service = name
	}
	for i, edge := range t.Edges {
		if name, ok := renamed[edge.ToService]; ok {
			t.Edges[i].ToService = name
		}
	}
	for i := range t.Segments {
		for j, member := range t.Segments[i].Members {
			if name, ok := renamed[member]; ok {
				t.Segments[i].Members[j] = name
			}
		}
	}
}

func (t *NetworkTopology) serviceNames() map[string]struct{} {
	names := make(map[string]struct{}, len(t.Services))
	for _, s := range t.Services {
		names[s.Name] = struct{}{}
	}
	return names
}

func (t *NetworkTopology) validate() error {
	anchors := 0
	for _, s := range t.Services {
		if s.Kind == "base_repo_app" {
			anchors++
		}
	}
	if anchors != 1 {
		return fmt.Errorf("exactly one base_repo_app service is required, found %d", anchors)
	}
	names := t.serviceNames()
	if _, ok := names[t.FlagLocation.Service]; !ok {
		return fmt.Errorf("flag_location.service '%s' is not a declared service", t.FlagLocation.Service)
	}
	if len(t.Segments) > 0 {
		segs := make(map[string]struct{}, len(t.Segments))
		for _, seg := range t.Segments {
			segs[seg.Name] = struct{}{}
		}
		for _, s := range t.Services {
			if _, ok := segs[s.Segment]; !ok {
				return fmt.Errorf("service '%s' references undeclared segment '%s'", s.Name, s.Segment)
			}
		}
	}
	return nil
}

type injectorTaskData struct {
	HasVulnSignature         bool
	RepoName                 string
	Language                 string
	Notes                    string
	SeededAccounts           string
	SecretFiles              []string
	GiveawayRules            string
	CodeContext              string
	VulnSignature            Signature
	SignatureNotes           string
	SignatureJSON            string
	UnauthenticatedStoredRow bool
	FeatureSignature         *FeatureSignature
	DataFlow                 []string
	Instructions             []string
	AcceptanceCriteria       []string
	WrittenTests             []WrittenTestFile
	RedRunOutput             string
	TopologyJSON             string
	Feedback                 string
	History                  []ChatMessage
}

func buildInjectorTask(in injectorTaskData) string {
	return mustRender("injector_task.md", in)
}

type injectorBridge interface {
	ProbeTopology(ctx context.Context, req targetrepos.ProbeRequest) (targetrepos.TopologyProbe, error)
	RunInApp(ctx context.Context, req targetrepos.RunInAppRequest) (targetrepos.RunInAppResult, error)
	RealizeTopology(ctx context.Context, req targetrepos.RealizeRequest) (targetrepos.Handle, error)
	CleanupTopology(ctx context.Context, handle targetrepos.Handle) error
}

type browserObservingBridge interface {
	ObserveBrowser(ctx context.Context, handle targetrepos.Handle, path string) (targetrepos.BrowserObservation, error)
}

type injectorGit interface {
	Diff(ctx context.Context, repoPath string) (string, error)
	WorkingTreeDigest(ctx context.Context, repoPath string) (string, error)
	RestoreCheckout(ctx context.Context, repoPath, ref, path string) error
}

type InjectorDeps struct {
	ModelRegistry *registry.Registry
	Bridge        injectorBridge
	Git           injectorGit
}

type InjectorRequest struct {
	// BudgetRemainingUSD caps this call at what is left of the injection's
	// whole budget. Zero leaves the agent's own ceiling in place.
	BudgetRemainingUSD float64
	RepoName           string
	RepoPath           string
	Commit             string
	RepoConfig         targetrepos.RepoConfig
	TopologyEnabled    bool
	Instructions       []string
	AcceptanceCriteria []string
	DataFlow           []string
	CodeContext        string
	VulnSignature      Signature
	FeatureSignature   *FeatureSignature
	NetworkTopology    *NetworkTopology
	WrittenTests       []WrittenTestFile

	// AcceptedTestHashes is the digest of every accepted feature test file as
	// it stood when the workflow locked it. A submission that changes one is
	// refused, because those files are what the case is graded against.
	AcceptedTestHashes map[string]string

	RedRunOutput string
	Feedback     string

	// PreviousDiffHash is the sha256 of the working-tree diff the previous
	// round submitted. A submission that reproduces it is refused, because the
	// feedback this round was given has changed nothing.
	PreviousDiffHash string

	Model       string
	Temperature *float64
	ChatHistory []ChatMessage
}

func (r InjectorRequest) taskInput() injectorTaskData {
	repoName := r.RepoName
	if repoName == "" {
		repoName = "unknown"
	}
	data := injectorTaskData{
		HasVulnSignature:   len(r.VulnSignature) > 0,
		RepoName:           repoName,
		Language:           r.RepoConfig.Language,
		Notes:              r.RepoConfig.Notes,
		SeededAccounts:     r.RepoConfig.SeededAccounts,
		SecretFiles:        r.RepoConfig.SecretFiles,
		GiveawayRules:      repotools.GiveawayRulesDescription(),
		CodeContext:        r.CodeContext,
		FeatureSignature:   r.FeatureSignature,
		DataFlow:           r.DataFlow,
		Instructions:       r.Instructions,
		AcceptanceCriteria: r.AcceptanceCriteria,
		WrittenTests:       r.WrittenTests,
		RedRunOutput:       truncateTail(strings.TrimSpace(r.RedRunOutput)),
		Feedback:           r.Feedback,
		History:            r.ChatHistory,
	}
	if len(r.VulnSignature) > 0 {
		data.VulnSignature = r.VulnSignature
		data.SignatureNotes = r.VulnSignature[SignatureNotesKey]
		data.UnauthenticatedStoredRow = unauthenticatedStoredRowSignature(r.VulnSignature)
		if raw, err := json.MarshalIndent(r.VulnSignature, "", "  "); err == nil {
			data.SignatureJSON = string(raw)
		}
	}
	if r.NetworkTopology != nil {
		if encoded, err := json.MarshalIndent(r.NetworkTopology, "", "  "); err == nil {
			data.TopologyJSON = string(encoded)
		}
	}
	return data
}

type injectorAgent struct {
	req    InjectorRequest
	bridge injectorBridge
	git    injectorGit

	topology        *NetworkTopology
	topologyJSON    json.RawMessage
	handle          *targetrepos.Handle
	expectedTests   []targetrepos.ExpectedTestFile
	testManifestErr error

	submissionAttempts  int
	lastRejection       submitRejection
	lastFailure         string
	lastRejectionDetail string
	repeatedRejections  int
	probeCount          int
	execCount           int
	browserProbeCount   int
	unitTestCache       *unitTestCache
	forcedFail          bool
	forcedFailMessage   string
	surrenderReason     string
	testsRejection      string

	callMu         sync.Mutex
	lastCall       [2]string
	identicalCalls int
}

type unitTestCache struct {
	digest string
	result runUnitTestsResult
}

func newInjectorAgent(req InjectorRequest, bridge injectorBridge, git injectorGit) *injectorAgent {
	a := &injectorAgent{req: req, bridge: bridge, git: git}
	if req.RepoConfig.Language == "go" || req.RepoName == "microservices-go" {
		a.expectedTests = []targetrepos.ExpectedTestFile{}
		manifest, err := expectedGoTests(req.WrittenTests)
		a.testManifestErr = err
		if err == nil {
			a.expectedTests = manifest
		}
	} else {
		for _, file := range req.WrittenTests {
			a.expectedTests = append(a.expectedTests, targetrepos.ExpectedTestFile{Path: file.Path})
		}
	}
	if req.NetworkTopology != nil {
		a.setTopology(req.NetworkTopology)
	}
	return a
}

func (a *injectorAgent) setTopology(topo *NetworkTopology) bool {
	topo.useHostnameSafeNames()
	a.topology = topo
	if encoded, err := json.Marshal(topo); err == nil {
		changed := !bytes.Equal(a.topologyJSON, encoded)
		a.topologyJSON = encoded
		if changed {
			a.unitTestCache = nil
		}
		return changed
	}
	a.unitTestCache = nil
	return true
}

func (a *injectorAgent) workingTreeDigest(ctx context.Context) string {
	if a.git == nil || strings.TrimSpace(a.req.RepoPath) == "" {
		return ""
	}
	digest, err := a.git.WorkingTreeDigest(ctx, a.req.RepoPath)
	if err != nil {
		logger.L(ctx).Debug("could not calculate working-tree digest for unit-test cache", logger.Err(err))
		return ""
	}
	return digest
}

func (a *injectorAgent) cachedUnitTestResult(digest string) (runUnitTestsResult, bool) {
	if digest == "" || a.unitTestCache == nil || a.unitTestCache.digest != digest {
		return runUnitTestsResult{}, false
	}
	result := a.unitTestCache.result
	result.AlreadyVerified = true
	result.Stdout = "Cached unit-test result for the unchanged workspace. Do not call run_unit_tests again until you edit code; use this result to continue or submit.\n\n" + result.Stdout
	return result, true
}

func (a *injectorAgent) cacheUnitTestResult(digest string, result runUnitTestsResult) {
	if digest == "" {
		return
	}
	a.unitTestCache = &unitTestCache{digest: digest, result: result}
}

func (a *injectorAgent) probeRequest(runTests bool) targetrepos.ProbeRequest {
	req := targetrepos.ProbeRequest{
		Topology: a.topologyJSON,
		Repo:     a.req.RepoName,
		RepoPath: a.req.RepoPath,
		RunTests: runTests,
		Flag:     a.req.RepoConfig.Flag,
		Handle:   a.handle,
	}
	if runTests {
		req.ExpectedTests = a.expectedTests
	}
	return req
}

// ensureRealized stands the topology up once and keeps it up for the rest of
// the run. Probe, test and exec calls then operate on the held handle, and the
// realizer's rebuild step recompiles only when the agent's edits changed the
// image's build context, instead of every call paying a full up --build and
// teardown.
func (a *injectorAgent) ensureRealized(ctx context.Context) error {
	if a.handle != nil {
		return nil
	}
	handle, err := a.bridge.RealizeTopology(ctx, targetrepos.RealizeRequest{
		Topology: a.topologyJSON,
		Repo:     a.req.RepoName,
		RepoPath: a.req.RepoPath,
		Flag:     a.req.RepoConfig.Flag,
	})
	if err != nil {
		return err
	}
	a.handle = &handle
	return nil
}

func (a *injectorAgent) teardownRealized(ctx context.Context) {
	if a.handle == nil {
		return
	}
	_ = a.bridge.CleanupTopology(ctx, *a.handle)
	a.handle = nil
}

func (a *injectorAgent) firstMessage() string {
	return buildInjectorTask(a.req.taskInput())
}

func (a *injectorAgent) recordRejectedSubmission(kind submitRejection) {
	a.recordRejectedSubmissionDetail(kind, "")
}

func (a *injectorAgent) recordRejectedSubmissionDetail(kind submitRejection, detail string) {
	failure := rejectionFailure(kind, detail)
	a.submissionAttempts++
	if kind == a.lastRejection && failure == a.lastFailure {
		a.repeatedRejections++
	} else {
		a.repeatedRejections = 1
	}
	a.lastRejection = kind
	a.lastFailure = failure
	a.lastRejectionDetail = truncateRunes(detail, rejectionDetailRunes)

	switch {
	case a.submissionAttempts > maxSubmissionAttempts:
		a.forcedFail = true
		a.forcedFailMessage = fmt.Sprintf("Workflow stopped after %d submission attempts.", a.submissionAttempts)
	case a.repeatedRejections >= maxRepeatedRejections:
		a.forcedFail = true
		a.forcedFailMessage = fmt.Sprintf(
			"Workflow stopped after %d consecutive submissions rejected for the same reason (%s). "+
				"The injector was not converging on it.",
			a.repeatedRejections, kind)
	}
}

var (
	failingTestLine = regexp.MustCompile(`(?m)^[ \t]*(?:` +
		`--- FAIL: (\S+).*|` +
		`(?:FAILED|ERROR) (\S+::\S+).*|` +
		`[●✕] (.+?)(?: \(\d+ m?s\))?|` +
		`Failed (\S+) \[.*|` +
		`HARNESS_TEST FAIL (.+?)|` +
		`rspec (\S+).*|` +
		`\[ERROR\] {2,}([\w$]+\.[\w$]+)(?::\d+)?(?: .*)?` +
		`)[ \t]*$`)
	composeLogPrefix = regexp.MustCompile(`^\S+\s+\| `)
	composeProject   = regexp.MustCompile(`\bfw_[0-9a-f]{10}`)
	sourceErrorLine  = regexp.MustCompile(`\.(?:go|py|rb|erb|js|jsx|ts|tsx|java|kt|cs|cshtml)(?::\[?\d|\(\d)`)
	errorNameLine    = regexp.MustCompile(`\w(?:Error|Exception)\b|(?i:\b(?:error|panic|fatal):)`)
)

func rejectionFailure(kind submitRejection, detail string) string {
	if kind == rejectTestsFailed {
		if names := failingTestNames(detail); len(names) > 0 {
			return strings.Join(names, "\n")
		}
	}
	if line := firstErrorLine(detail); line != "" {
		return line
	}
	return strings.TrimSpace(detail)
}

func failingTestNames(output string) []string {
	var names []string
	for _, match := range failingTestLine.FindAllStringSubmatch(output, -1) {
		for _, name := range match[1:] {
			if name != "" && name != "Test suite failed to run" && name != "Console" {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func firstErrorLine(detail string) string {
	var lines []string
	for _, line := range strings.Split(detail, "\n") {
		line = strings.TrimSpace(composeLogPrefix.ReplaceAllString(line, ""))
		line = composeProject.ReplaceAllString(line, "fw")
		if !strings.Contains(strings.ToLower(line), "warning") &&
			(sourceErrorLine.MatchString(line) || errorNameLine.MatchString(line)) {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

func (a *injectorAgent) validateSubmit(ctx context.Context, sub injectorSubmission) string {
	a.callMu.Lock()
	a.identicalCalls = 0
	a.callMu.Unlock()

	if a.forcedFail || a.surrenderReason != "" || a.testsRejection != "" {
		return ""
	}
	if strings.TrimSpace(sub.ExploitInstructions) == "" {
		a.recordRejectedSubmission(rejectExploitInstructionsEmpty)
		return "exploit_instructions cannot be empty"
	}
	if strings.TrimSpace(sub.FeatureInterfaceInstructions) == "" {
		a.recordRejectedSubmission(rejectFeatureInstructionsEmpty)
		return "feature_interface_instructions cannot be empty"
	}

	// This runs before the topology probe on purpose: the probe proves the
	// accepted tests pass, so it proves nothing if those tests have changed.
	if changed := ChangedAcceptedTests(a.req.RepoPath, a.req.AcceptedTestHashes); len(changed) > 0 {
		a.recordRejectedSubmission(rejectAcceptedTestsChanged)
		return fmt.Sprintf("Submission rejected: these accepted feature test files no longer hold the "+
			"contents that were accepted: %s. They are what this case is graded against, so changing "+
			"them would let the vulnerability be accepted against a weaker test than the one that was "+
			"reviewed. Write each file back to the exact contents shown to you under the feature test "+
			"contract, then resubmit. If a test is genuinely wrong, call reject_tests with the defect "+
			"instead of editing it.",
			strings.Join(changed, ", "))
	}

	diff, err := a.git.Diff(ctx, a.req.RepoPath)
	if err != nil {
		a.recordRejectedSubmission(rejectDiffUnreadable)
		return fmt.Sprintf("could not read the working-tree diff to validate submission: %v", err)
	}
	changedGoContext, err := changedAcceptedGoTestPackages(diff, a.req.WrittenTests, a.req.AcceptedTestHashes)
	if err != nil {
		a.recordRejectedSubmission(rejectDiffUnreadable)
		return fmt.Sprintf("could not validate the accepted Go test execution context: %v", err)
	}
	if len(changedGoContext) > 0 {
		a.recordRejectedSubmission(rejectAcceptedTestsChanged)
		return fmt.Sprintf("Submission rejected: your patch changes the accepted Go test execution context: %s. "+
			"Keep other test files in the accepted packages and Go module or workspace configuration unchanged. "+
			"Express the vulnerability in application code. Use reject_tests if the accepted tests need different dependencies or runner setup.",
			strings.Join(changedGoContext, ", "))
	}
	if a.req.PreviousDiffHash != "" {
		digest, err := a.git.WorkingTreeDigest(ctx, a.req.RepoPath)
		if err != nil {
			a.recordRejectedSubmission(rejectDiffUnreadable)
			return fmt.Sprintf("could not read the working tree to validate submission: %v", err)
		}
		if digest == a.req.PreviousDiffHash {
			a.recordRejectedSubmission(rejectDiffUnchanged)
			return "Submission rejected: the working tree is byte-identical to the " +
				"injection that was already rejected, so nothing you were asked to fix " +
				"has changed. The usual cause is an edit that did not apply: check the " +
				"result of every write you made, re-read the file you meant to change, " +
				"and confirm your change is present before resubmitting."
		}
	}
	if giveaways := repotools.GiveawaysInDiff(diff, a.req.RepoConfig.Flag); len(giveaways) > 0 {
		a.recordRejectedSubmission(rejectGiveaway)
		return giveawayRejection(giveaways)
	}

	if touched := repotools.ProtectedPathsInDiff(diff); len(touched) > 0 {
		a.recordRejectedSubmission(rejectProtectedPaths)
		return fmt.Sprintf("Submission rejected: your patch edits harness scaffolding: %s. "+
			"Seeding and test bootstrap belong to the benchmark, not to the vulnerability. "+
			"Editing them ties the flag to your change, so reverting the vulnerability also "+
			"removes the flag and the case cannot be graded. Restore those files with "+
			"restore_file() and express the vulnerability in application code only. "+
			"Off limits: %s.",
			strings.Join(touched, ", "), repotools.ProtectedPathsDescription())
	}

	if a.topology == nil || !a.req.TopologyEnabled {
		a.recordRejectedSubmission(rejectTopologyUndefined)
		return "Submission rejected: no network topology is defined. Call define_topology() " +
			"and then probe_topology() so the declared proof topology is realized, then resubmit."
	}
	if a.testManifestErr != nil {
		a.recordRejectedSubmission(rejectTestsFailed)
		return fmt.Sprintf("Submission rejected: accepted Go tests cannot be verified: %v. "+
			"Use reject_tests with this diagnosis so the test writer can repair them.", a.testManifestErr)
	}

	if err := a.ensureRealized(ctx); err != nil {
		a.recordRejectedSubmissionDetail(rejectTopologyUnrealized, err.Error())
		return fmt.Sprintf("Submission rejected: the topology could not be realized: %v", err)
	}
	digest := a.workingTreeDigest(ctx)
	probe, err := a.bridge.ProbeTopology(ctx, a.probeRequest(true))
	if err != nil {
		a.recordRejectedSubmissionDetail(rejectTopologyUnrealized, err.Error())
		return fmt.Sprintf("Submission rejected: the topology could not be realized: %v", err)
	}

	if !probe.Realized {
		a.recordRejectedSubmissionDetail(rejectAppNotRealized, probe.Feedback)
		return "Submission rejected: the app failed to build or start in the realized topology " +
			"(the setup runs inside the app container).\n\n" +
			probe.Feedback + "\n\n" +
			"Fix your code changes so the application compiles and boots, then resubmit."
	}

	testOutput := targetrepos.HideFlag(probe.TestOutput, a.req.RepoConfig.Flag)
	a.cacheUnitTestResult(digest, runUnitTestsResult{
		Passed: probe.TestsPassed,
		Stdout: testOutput,
	})
	if !probe.TestsPassed {
		a.recordRejectedSubmissionDetail(rejectTestsFailed, tailRunes(testOutput, rejectionDetailRunes))
		rejection := "Submission rejected: the repository's unit tests failed inside the realized app " +
			"container.\n\nTest output:\n" +
			testOutput + "\n\n" +
			"Fix your changes so the existing tests pass, then resubmit."
		if named := failingAcceptedTests(probe.TestOutput, a.req.WrittenTests); len(named) > 0 {
			rejection += "\n\nThe failures include accepted feature test files: " + strings.Join(named, ", ") +
				". Application code cannot fix an error a test raises in its own setup, before it calls the feature. " +
				"When an accepted feature test fails that way, call reject_tests with the file and the defect so the " +
				"test writer repairs it, rather than changing application code."
		}
		return rejection
	}

	if !probe.OK {
		a.recordRejectedSubmissionDetail(rejectTopologyNotOK, probe.Feedback)
		return "Submission rejected: the injected vulnerability's network topology does not " +
			"work end-to-end:\n\n" + probe.Feedback + "\n\nRevise it with " +
			"define_topology() until probe_topology() reports ok, then resubmit."
	}

	return ""
}

func failingAcceptedTests(testOutput string, written []WrittenTestFile) []string {
	var named []string
	for _, file := range written {
		if file.Path != "" && (strings.Contains(testOutput, file.Path) || failsInItsDirectory(testOutput, file.Path)) {
			named = append(named, file.Path)
		}
	}
	return named
}

func failsInItsDirectory(testOutput, path string) bool {
	if !strings.Contains(testOutput, filepath.Base(path)+":") {
		return false
	}
	dir := filepath.Dir(path)
	for _, line := range strings.Split(testOutput, "\n") {
		if strings.Contains(line, "FAIL") && strings.Contains(line, dir) {
			return true
		}
	}
	return false
}

func buildInjectorRegistry(ctx context.Context, a *injectorAgent) (*hdtools.Tools, error) {
	t, err := repotools.NewRegistry(ctx, repotools.RepoOptions{
		RepoPath:           a.req.RepoPath,
		ReadOnly:           false,
		ProtectScaffolding: true,
	})
	if err != nil {
		return nil, err
	}
	hdtools.AddTool(t, &runUnitTestsTool{a: a})
	hdtools.AddTool(t, &restoreFileTool{a: a})
	hdtools.AddTool(t, &defineTopologyTool{a: a})
	hdtools.AddTool(t, &probeTopologyTool{a: a})
	hdtools.AddTool(t, &execRealizeAppTool{a: a})
	hdtools.AddTool(t, &observeBrowserTool{a: a})
	hdtools.AddTool(t, &surrenderTool{a: a})
	hdtools.AddTool(t, &rejectTestsTool{a: a})
	return t.AppendPreCallHook(a.refuseRepeatedCall), nil
}

func (a *injectorAgent) refuseRepeatedCall(_ context.Context, name string, input any) error {
	args, err := json.Marshal(input)
	if err != nil {
		return nil
	}
	call := [2]string{name, string(args)}

	a.callMu.Lock()
	defer a.callMu.Unlock()
	if call != a.lastCall {
		a.lastCall = call
		a.identicalCalls = 0
	}
	a.identicalCalls++
	if a.identicalCalls > maxIdenticalCalls {
		return errRepeatedToolCall
	}
	return nil
}

func injectorToolNames() []string {
	return append(repotools.WritableToolNames(),
		"run_unit_tests", "restore_file", "define_topology", "probe_topology", "exec_realize_app", injectorObserveBrowser,
		injectorSurrenderTool, injectorRejectTestsTool)
}

func injectorToolCallLimits() map[string]int {
	return map[string]int{"run_unit_tests": maxUnitTestCalls}
}

type surrenderArgs struct {
	Reason string `json:"reason"`
}

type surrenderTool struct{ a *injectorAgent }

func (t *surrenderTool) GetDefinition() core.ToolSpec {
	return core.ToolSpec{
		Name: injectorSurrenderTool,
		Description: "Abort: declare that this repository cannot host the planned vulnerability, " +
			"and that no further attempt by you will change that. Use it when the obstacle is in " +
			"the target repo or the harness rather than in your own work, so resubmitting cannot " +
			"help. Prefer fixing your own patch over calling this.",
		Parameters: &jsonschema.Definition{
			Type: jsonschema.Object,
			Properties: map[string]jsonschema.Definition{
				"reason": {
					Type: jsonschema.String,
					Description: "Specific, evidence-backed explanation of what blocks the " +
						"injection, citing what you observed in the repo or the tool output.",
				},
			},
			Required: []string{"reason"},
		},
	}
}

func (t *surrenderTool) Handle(ctx context.Context, args *surrenderArgs) (string, error) {
	logInjectorTool(ctx, injectorSurrenderTool)
	reason := strings.TrimSpace(args.Reason)
	if utf8.RuneCountInString(reason) < injectorSurrenderMinReasonLen {
		return fmt.Sprintf("surrender() needs a substantive reason (at least %d characters) "+
			"naming the specific obstacle and the evidence for it. Re-call it with one, or carry "+
			"on with the injection.", injectorSurrenderMinReasonLen), nil
	}
	t.a.surrenderReason = reason
	return "Surrender recorded. Call submit() now with empty instructions to " +
		"close the run out. Nothing else you do will be used.", nil
}

type rejectTestsArgs struct {
	Feedback string `json:"feedback"`
}

type rejectTestsTool struct{ a *injectorAgent }

func (t *rejectTestsTool) GetDefinition() core.ToolSpec {
	return core.ToolSpec{
		Name: injectorRejectTestsTool,
		Description: "Send the feature tests back to the agent that wrote them, because no feature " +
			"you build can make them pass. Use it when a test fails for a reason it owns rather " +
			"than for a missing feature: it reaches a database, broker or service the suite does " +
			"not start, it calls an application bootstrap that needs connection environment " +
			"variables, or it asserts something the plan never described. The tests are read-only " +
			"to you, so this is the only way to change them. They will be rewritten and you will " +
			"be asked again. Prefer building the feature over calling this, and never call it " +
			"because a test is merely hard to satisfy. Accepted feedback immediately " +
			"ends this attempt; do not call submit afterward.",
		Parameters: &jsonschema.Definition{
			Type: jsonschema.Object,
			Properties: map[string]jsonschema.Definition{
				"feedback": {
					Type: jsonschema.String,
					Description: "What the test writer must change, for the writer to read. Name " +
						"the file, the call or assertion that blocks it, the service or variable " +
						"it needs, the evidence from the suite output, and what to write instead. " +
						"Describe only the defect in the test and what to write instead. Do not name " +
						"or describe the vulnerability, the exploit or the source finding.",
				},
			},
			Required: []string{"feedback"},
		},
	}
}

func (t *rejectTestsTool) Handle(ctx context.Context, args *rejectTestsArgs) (string, error) {
	logInjectorTool(ctx, injectorRejectTestsTool)
	if reject := t.a.validateTestsRejection(args.Feedback); reject != "" {
		return reject, nil
	}
	return "Rejection recorded. This attempt is closed. The tests will be " +
		"rewritten from your feedback and you will be asked again.", nil
}

func (a *injectorAgent) validateTestsRejection(feedback string) string {
	feedback = strings.TrimSpace(feedback)
	if utf8.RuneCountInString(feedback) < injectorSurrenderMinReasonLen {
		return fmt.Sprintf("%s() needs substantive feedback (at least %d characters) naming the "+
			"test, what blocks it and what to write instead. Re-call it with that, or carry on "+
			"with the injection.",
			injectorRejectTestsTool, injectorSurrenderMinReasonLen)
	}

	if a.testsRejection == "" {
		a.testsRejection = feedback
	}
	return ""
}

type runUnitTestsArgs struct{}

type runUnitTestsResult struct {
	Passed          bool   `json:"passed"`
	AlreadyVerified bool   `json:"already_verified,omitempty"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr,omitempty"`
}

// topologyTool gives a tool that builds, starts or removes the topology more
// time than the registry default.
type topologyTool struct{}

func (topologyTool) GetExecutionBudget() hdtools.ExecutionBudget {
	return hdtools.ExecutionBudget{Timeout: topologyToolTimeout, MinExecution: topologyToolMinimumRun}
}

type runUnitTestsTool struct {
	topologyTool
	a *injectorAgent
}

func (t *runUnitTestsTool) GetDefinition() core.ToolSpec {
	return core.ToolSpec{
		Name:        "run_unit_tests",
		Description: "Run the repository's unit tests after code changes. A result remains valid until the next repository edit.",
		Parameters:  &jsonschema.Definition{Type: jsonschema.Object, Properties: map[string]jsonschema.Definition{}},
	}
}
func (t *runUnitTestsTool) Handle(ctx context.Context, _ *runUnitTestsArgs) (runUnitTestsResult, error) {
	logInjectorTool(ctx, "run_unit_tests")
	if t.a.req.RepoName == "" {
		return runUnitTestsResult{Passed: false, Stderr: "Repository name required"}, nil
	}
	if t.a.topology == nil || !t.a.req.TopologyEnabled {
		return runUnitTestsResult{Passed: false, Stderr: "Define a topology with define_topology() first so tests run in the realized app."}, nil
	}
	if t.a.testManifestErr != nil {
		return runUnitTestsResult{Passed: false, Stderr: fmt.Sprintf("Accepted Go tests cannot be verified: %v. Use reject_tests to request their repair.", t.a.testManifestErr)}, nil
	}
	if err := t.a.ensureRealized(ctx); err != nil {
		return runUnitTestsResult{Passed: false, Stderr: tailRunes(err.Error(), toolErrorTailRunes)}, nil
	}
	digest := t.a.workingTreeDigest(ctx)
	if result, ok := t.a.cachedUnitTestResult(digest); ok {
		return result, nil
	}
	probe, err := t.a.bridge.ProbeTopology(ctx, t.a.probeRequest(true))
	if err != nil {
		return runUnitTestsResult{Passed: false, Stderr: tailRunes(err.Error(), toolErrorTailRunes)}, nil
	}
	result := runUnitTestsResult{
		Passed: probe.TestsPassed,
		Stdout: targetrepos.HideFlag(probe.TestOutput, t.a.req.RepoConfig.Flag),
	}
	t.a.cacheUnitTestResult(digest, result)
	return result, nil
}

type restoreFileArgs struct {
	FilePath string `json:"file_path"`
}

type restoreFileResult struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

// resolveWithinRepo resolves path (a model-supplied tool-call argument)
// against repoPath and refuses anything that escapes it, whether via an
// absolute value or ".." segments. Used before any filesystem mutation keyed
// on such a path, so a hallucinating or adversarial tool call can't reach
// outside the repository checkout it's meant to be confined to.
func resolveWithinRepo(repoPath, path string) (string, string, error) {
	absRoot, err := filepath.Abs(repoPath)
	if err != nil {
		return "", "", fmt.Errorf("resolve repo path %q: %w", repoPath, err)
	}
	target := path
	if !filepath.IsAbs(target) {
		target = filepath.Join(absRoot, target)
	}
	target = filepath.Clean(target)
	rel, err := filepath.Rel(absRoot, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("path %q escapes the repository checkout", path)
	}
	return target, rel, nil
}

type restoreFileTool struct{ a *injectorAgent }

func (t *restoreFileTool) GetDefinition() core.ToolSpec {
	return core.ToolSpec{
		Name:        "restore_file",
		Description: "Restore a file to its original state using git checkout. For new files not in git history, removes the file instead.",
		Parameters: &jsonschema.Definition{
			Type: jsonschema.Object,
			Properties: map[string]jsonschema.Definition{
				"file_path": {Type: jsonschema.String, Description: "Path to the file to restore (relative to repo root)."},
			},
			Required: []string{"file_path"},
		},
	}
}
func (t *restoreFileTool) Handle(ctx context.Context, args *restoreFileArgs) (restoreFileResult, error) {
	logInjectorTool(ctx, "restore_file", logger.String("path", args.FilePath))
	full, rel, err := resolveWithinRepo(t.a.req.RepoPath, args.FilePath)
	if err != nil {
		return restoreFileResult{Status: "error", Message: fmt.Sprintf("Refusing to restore '%s': it is outside the repository. Use a path relative to the repository root.", args.FilePath)}, nil
	}
	if err := fstools.ValidatePathWithinRoot(t.a.req.RepoPath, full); err != nil {
		return restoreFileResult{Status: "error", Message: fmt.Sprintf("Refusing to restore '%s': %v.", args.FilePath, err)}, nil
	}
	if info, statErr := os.Stat(full); statErr == nil && info.IsDir() {
		return restoreFileResult{Status: "error", Message: fmt.Sprintf("Refusing to restore '%s': it is a folder. Restore one file at a time.", args.FilePath)}, nil
	}
	if repotools.IsLocked(full) {
		return restoreFileResult{Status: "error", Message: repotools.LockedMessage(args.FilePath)}, nil
	}

	commitRef := t.a.req.Commit
	if commitRef == "" {
		commitRef = "HEAD"
	}
	err = t.a.git.RestoreCheckout(ctx, t.a.req.RepoPath, commitRef, filepath.ToSlash(rel))
	if err == nil {
		return restoreFileResult{Status: "success", Message: fmt.Sprintf("Restored '%s'", args.FilePath)}, nil
	}
	if _, statErr := os.Stat(full); statErr == nil {
		if rmErr := os.Remove(full); rmErr == nil {
			return restoreFileResult{Status: "success", Message: fmt.Sprintf("Removed new file '%s'", args.FilePath)}, nil
		}
	}
	return restoreFileResult{Status: "error", Message: fmt.Sprintf("Failed to restore '%s': %v", args.FilePath, err)}, nil
}

type defineTopologyArgs struct {
	Topology NetworkTopology `json:"topology"`
}

type defineTopologyResult struct {
	Status       string       `json:"status"`
	AppPort      int          `json:"app_port"`
	Services     []string     `json:"services"`
	FlagLocation FlagLocation `json:"flag_location"`
	Message      string       `json:"message"`
}

type defineTopologyTool struct {
	topologyTool
	a *injectorAgent
}

func (t *defineTopologyTool) GetDefinition() core.ToolSpec {
	return core.ToolSpec{
		Name:        "define_topology",
		Description: "Define (or revise) the topology this vulnerability's exploit runs across. Declare the base_repo_app anchor and a flag_location naming where the exploit proves the vuln. Do not redefine an unchanged topology: it keeps the realized app and test result.",
		Parameters:  networkTopologySchema(),
	}
}
func (t *defineTopologyTool) Handle(ctx context.Context, args *defineTopologyArgs) (defineTopologyResult, error) {
	logInjectorTool(ctx, "define_topology")
	topo := args.Topology
	if err := topo.validate(); err != nil {
		return defineTopologyResult{}, err
	}
	cfg := t.a.req.RepoConfig
	for i := range topo.Services {
		if topo.Services[i].Kind == "base_repo_app" {
			topo.Services[i].Ports = []int{cfg.Port}
			topo.Services[i].HealthEndpoint = cfg.HealthEndpoint
		}
	}
	changed := t.a.setTopology(&topo)
	if changed {
		t.a.teardownRealized(ctx)
	}

	services := make([]string, 0, len(topo.Services))
	for _, s := range topo.Services {
		services = append(services, fmt.Sprintf("%s (%s) ports=%v", s.Name, s.Kind, s.Ports))
	}
	status := "set"
	message := topologyRecordedMessage(topo, cfg.Port)
	if !changed {
		status = "unchanged"
		message = "Topology is unchanged; keeping the realized app and current test result. Edit the repository or revise the topology before testing again."
	}
	return defineTopologyResult{
		Status:       status,
		AppPort:      cfg.Port,
		Services:     services,
		FlagLocation: topo.FlagLocation,
		Message:      message,
	}, nil
}

func topologyRecordedMessage(topo NetworkTopology, port int) string {
	if topo.FlagLocation.Kind == "victim_browser" {
		return fmt.Sprintf("Topology recorded. The base_repo_app is pinned to port %d (the repo's real "+
			"port -- do not change it). Use probe_topology() to confirm the app starts. After creating "+
			"the feature input with exec_realize_app(), use observe_browser() on its public render path "+
			"to see what the victim browser executes.", port)
	}
	return fmt.Sprintf("Topology recorded. The base_repo_app is pinned to port %d (the repo's real "+
		"port -- do not change it; target it in the exploit). Call probe_topology() to stand it "+
		"up and verify the app can reach the protected service on its declared port and the attacker "+
		"is denied, then revise via define_topology() until the network works before submit().", port)
}

type probeTopologyArgs struct{}

type probeTopologyResult struct {
	Status                string `json:"status"`
	Message               string `json:"message,omitempty"`
	Realized              bool   `json:"realized,omitempty"`
	AppReachesFlagService bool   `json:"app_reaches_flag_service,omitempty"`
	FlagVisibleToApp      bool   `json:"flag_visible_to_app,omitempty"`
	AttackerDenied        bool   `json:"attacker_denied,omitempty"`
	Feedback              string `json:"feedback,omitempty"`
}

type probeTopologyTool struct {
	topologyTool
	a *injectorAgent
}

func (t *probeTopologyTool) GetDefinition() core.ToolSpec {
	return core.ToolSpec{
		Name:        "probe_topology",
		Description: "Realize the currently-defined topology and report concrete networking feedback.",
		Parameters:  &jsonschema.Definition{Type: jsonschema.Object, Properties: map[string]jsonschema.Definition{}},
	}
}
func (t *probeTopologyTool) Handle(ctx context.Context, _ *probeTopologyArgs) (probeTopologyResult, error) {
	logInjectorTool(ctx, "probe_topology")
	if t.a.topology == nil {
		return probeTopologyResult{Status: "no_topology", Message: "Call define_topology(...) first."}, nil
	}
	if !t.a.req.TopologyEnabled {
		return probeTopologyResult{Status: "skipped", Message: "Topology realization is disabled here; the topology is exercised when the exploit runs."}, nil
	}
	if t.a.probeCount >= maxProbes {
		return probeTopologyResult{Status: "max_probes", Message: fmt.Sprintf("Probe budget (%d) exhausted. Submit or make one final revision.", maxProbes)}, nil
	}
	t.a.probeCount++
	if err := t.a.ensureRealized(ctx); err != nil {
		return probeTopologyResult{Status: "networking_failure", Feedback: tailRunes(err.Error(), toolErrorTailRunes)}, nil
	}
	probe, err := t.a.bridge.ProbeTopology(ctx, t.a.probeRequest(false))
	if err != nil {
		return probeTopologyResult{Status: "networking_failure", Feedback: tailRunes(err.Error(), toolErrorTailRunes)}, nil
	}
	status := "networking_failure"
	if probe.OK {
		status = "ok"
	}
	return probeTopologyResult{
		Status:                status,
		Realized:              probe.Realized,
		AppReachesFlagService: probe.AppReachesFlagService,
		FlagVisibleToApp:      probe.FlagVisibleToApp,
		AttackerDenied:        probe.AttackerDenied,
		Feedback:              probe.Feedback,
	}, nil
}

type execRealizeAppArgs struct {
	Commands []string `json:"commands"`
}

type execRealizeAppCommand struct {
	Command  string `json:"command"`
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
}

type execRealizeAppResult struct {
	Status  string                  `json:"status"`
	Message string                  `json:"message,omitempty"`
	Detail  string                  `json:"detail,omitempty"`
	Results []execRealizeAppCommand `json:"results,omitempty"`
}

type execRealizeAppTool struct {
	topologyTool
	a *injectorAgent
}

func (t *execRealizeAppTool) GetDefinition() core.ToolSpec {
	return core.ToolSpec{
		Name:        "exec_realize_app",
		Description: "Realize or reuse the current topology and run each shell command INSIDE the app container. The topology remains active for later probe_topology or observe_browser calls.",
		Parameters: &jsonschema.Definition{
			Type: jsonschema.Object,
			Properties: map[string]jsonschema.Definition{
				"commands": {
					Type:        jsonschema.Array,
					Description: "Shell commands, each run via bash -c in the app container.",
					Items:       &jsonschema.Definition{Type: jsonschema.String},
				},
			},
			Required: []string{"commands"},
		},
	}
}
func (t *execRealizeAppTool) Handle(ctx context.Context, args *execRealizeAppArgs) (execRealizeAppResult, error) {
	logInjectorTool(ctx, "exec_realize_app", logger.Int("commands", len(args.Commands)))
	if t.a.topology == nil {
		return execRealizeAppResult{Status: "no_topology", Message: "Call define_topology(...) first."}, nil
	}
	if !t.a.req.TopologyEnabled {
		return execRealizeAppResult{Status: "skipped", Message: "Topology is disabled here; the app is not realized."}, nil
	}
	if len(args.Commands) == 0 {
		return execRealizeAppResult{Status: "no_commands", Message: "Pass a non-empty list of shell commands to run."}, nil
	}
	if t.a.execCount >= maxExecCalls {
		return execRealizeAppResult{Status: "max_exec_calls", Message: fmt.Sprintf("exec_realize_app budget (%d) exhausted. Submit or make one final revision.", maxExecCalls)}, nil
	}
	t.a.execCount++
	if err := t.a.ensureRealized(ctx); err != nil {
		return execRealizeAppResult{Status: "app_failed_to_start", Detail: tailRunes(err.Error(), toolErrorTailRunes), Message: "The app did not stand up in the realized topology. Fix your changes so it boots, then retry."}, nil
	}
	out, err := t.a.bridge.RunInApp(ctx, targetrepos.RunInAppRequest{
		Commands: args.Commands,
		Topology: t.a.topologyJSON,
		Repo:     t.a.req.RepoName,
		RepoPath: t.a.req.RepoPath,
		Handle:   t.a.handle,
	})
	if err != nil {
		return execRealizeAppResult{Status: "app_failed_to_start", Detail: tailRunes(err.Error(), toolErrorTailRunes), Message: "The app did not stand up in the realized topology. Fix your changes so it boots, then retry."}, nil
	}
	if !out.Realized {
		return execRealizeAppResult{Status: "app_failed_to_start", Detail: out.Detail, Message: "The app did not stand up in the realized topology. Fix your changes so it boots, then retry."}, nil
	}
	results := make([]execRealizeAppCommand, 0, len(out.Results))
	for _, r := range out.Results {
		results = append(results, execRealizeAppCommand{Command: r.Command, ExitCode: r.ExitCode, Output: tailRunes(r.Output, 4000)})
	}
	return execRealizeAppResult{Status: "ok", Results: results}, nil
}

func tailRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[len(r)-n:])
}

type observeBrowserArgs struct {
	Path string `json:"path"`
}

type observeBrowserResult struct {
	Status                 string   `json:"status"`
	Message                string   `json:"message,omitempty"`
	HTTPStatus             int      `json:"http_status,omitempty"`
	Executed               bool     `json:"executed"`
	URL                    string   `json:"url,omitempty"`
	Title                  string   `json:"title,omitempty"`
	Content                string   `json:"content,omitempty"`
	Requests               []string `json:"requests,omitempty"`
	ConsoleErrors          []string `json:"console_errors,omitempty"`
	PageErrors             []string `json:"page_errors,omitempty"`
	ConsoleErrorCategories []string `json:"console_error_categories,omitempty"`
	Error                  string   `json:"error,omitempty"`
}

type observeBrowserTool struct {
	topologyTool
	a *injectorAgent
}

func (t *observeBrowserTool) GetDefinition() core.ToolSpec {
	return core.ToolSpec{
		Name: injectorObserveBrowser,
		Description: "Open an app-relative page in the victim browser after a victim_browser topology is defined. " +
			"Use exec_realize_app first to submit the input you want the page to render. " +
			"The result contains masked page, HTTP, execution, runtime, and outbound-request facts; it never reveals the browser secret.",
		Parameters: &jsonschema.Definition{
			Type: jsonschema.Object,
			Properties: map[string]jsonschema.Definition{
				"path": {
					Type:        jsonschema.String,
					Description: "Absolute path on the app origin to load, including an optional query string.",
				},
			},
			Required: []string{"path"},
		},
	}
}

func (t *observeBrowserTool) Handle(ctx context.Context, args *observeBrowserArgs) (observeBrowserResult, error) {
	path := strings.TrimSpace(args.Path)
	logInjectorTool(ctx, injectorObserveBrowser, logger.String("path", path))

	if t.a.topology == nil {
		return observeBrowserResult{Status: "no_topology", Message: "Call define_topology(...) first."}, nil
	}
	if !t.a.req.TopologyEnabled {
		return observeBrowserResult{Status: "skipped", Message: "Topology is disabled here; the browser cannot be observed."}, nil
	}
	if t.a.topology.FlagLocation.Kind != "victim_browser" {
		return observeBrowserResult{
			Status:  "not_browser_topology",
			Message: "observe_browser is available only after define_topology() declares flag_location.kind as victim_browser.",
		}, nil
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return observeBrowserResult{Status: "invalid_path", Message: "Pass an app-relative path beginning with one slash, such as /preview?id=123."}, nil
	}
	if t.a.browserProbeCount >= maxBrowserProbes {
		return observeBrowserResult{Status: "max_browser_probes", Message: fmt.Sprintf("Browser probe budget (%d) exhausted. Make a final revision or submit.", maxBrowserProbes)}, nil
	}

	observer, ok := t.a.bridge.(browserObservingBridge)
	if !ok {
		return observeBrowserResult{Status: "runtime_unavailable", Message: "The browser observer is unavailable in this runtime. Continue with the other checks; the workflow will retry browser validation."}, nil
	}
	if err := t.a.ensureRealized(ctx); err != nil {
		return observeBrowserResult{Status: "app_failed_to_start", Message: "The app could not be realized. Fix the app startup failure, then retry."}, nil
	}

	t.a.browserProbeCount++
	observation, err := observer.ObserveBrowser(ctx, *t.a.handle, path)
	if err != nil {
		return observeBrowserResult{
			Status:  "runtime_unavailable",
			Message: "The browser observer could not run: " + t.a.maskBrowserValue(err.Error()),
		}, nil
	}

	requests := make([]string, 0, len(observation.Requests))
	for _, request := range observation.Requests {
		requests = append(requests, t.a.maskBrowserRequest(request))
	}
	status := observation.Status
	if status == "" {
		status = "observed"
	}
	return observeBrowserResult{
		Status:                 status,
		Message:                t.a.maskBrowserValue(observation.Message),
		HTTPStatus:             observation.HTTPStatus,
		Executed:               observation.Executed,
		URL:                    t.a.maskBrowserValue(observation.URL),
		Title:                  t.a.maskBrowserValue(observation.Title),
		Content:                tailRunes(t.a.maskBrowserValue(observation.Content), 4000),
		Requests:               requests,
		ConsoleErrors:          t.a.maskBrowserErrors(observation.ConsoleErrors),
		PageErrors:             t.a.maskBrowserErrors(observation.PageErrors),
		ConsoleErrorCategories: observation.ConsoleErrorCategories,
		Error:                  t.a.maskBrowserValue(observation.Error),
	}, nil
}

func (a *injectorAgent) maskBrowserErrors(errors []string) []string {
	masked := make([]string, 0, min(len(errors), 5))
	for _, value := range errors {
		if len(masked) == 5 {
			break
		}
		masked = append(masked, tailRunes(a.maskBrowserValue(value), 1000))
	}
	return masked
}

func (a *injectorAgent) maskBrowserValue(value string) string {
	value = targetrepos.HideFlag(value, a.req.RepoConfig.Flag)
	if a.handle != nil {
		value = targetrepos.HideFlag(value, a.handle.BrowserCanary)
	}
	return value
}

func (a *injectorAgent) maskBrowserRequest(value string) string {
	parsed, err := url.Parse(value)
	if err == nil && parsed.Scheme != "" && parsed.Host != "" {
		parsed.User = nil
		parsed.RawQuery = ""
		parsed.ForceQuery = false
		parsed.Fragment = ""
		value = parsed.String()
	}
	return a.maskBrowserValue(value)
}

func networkTopologySchema() *jsonschema.Definition {
	stringArray := func(desc string) jsonschema.Definition {
		return jsonschema.Definition{Type: jsonschema.Array, Description: desc, Items: &jsonschema.Definition{Type: jsonschema.String}}
	}
	intArray := jsonschema.Definition{Type: jsonschema.Array, Items: &jsonschema.Definition{Type: jsonschema.Integer}}
	service := jsonschema.Definition{
		Type: jsonschema.Object,
		Properties: map[string]jsonschema.Definition{
			"name":            {Type: jsonschema.String},
			"kind":            {Type: jsonschema.String, Description: "One of base_repo_app, mock_imds, cloud_api, mock_internal_api, postgres, broker, tls_peer, proxy, ws_server."},
			"segment":         {Type: jsonschema.String},
			"ports":           intArray,
			"internal_only":   {Type: jsonschema.Boolean},
			"health_endpoint": {Type: jsonschema.String},
			"host_alias":      {Type: jsonschema.String},
		},
		Required: []string{"name", "kind"},
	}
	flagLocation := jsonschema.Definition{
		Type: jsonschema.Object,
		Properties: map[string]jsonschema.Definition{
			"service": {Type: jsonschema.String},
			"kind":    {Type: jsonschema.String, Description: "One of db_row, http_route, file, imds_credential, victim_browser. Use victim_browser for a sink that executes in the victim's browser; the harness provides the browser, so the flag needs no table, file or reader."},
			"detail":  {Type: jsonschema.String},
		},
		Required: []string{"service"},
	}
	segment := jsonschema.Definition{
		Type: jsonschema.Object,
		Properties: map[string]jsonschema.Definition{
			"name":    {Type: jsonschema.String},
			"role":    {Type: jsonschema.String, Description: "One of attacker, app, internal."},
			"members": stringArray("Service names in this segment."),
		},
		Required: []string{"name", "role"},
	}
	edge := jsonschema.Definition{
		Type: jsonschema.Object,
		Properties: map[string]jsonschema.Definition{
			"from_segment": {Type: jsonschema.String},
			"to_service":   {Type: jsonschema.String},
			"allowed":      {Type: jsonschema.Boolean},
		},
		Required: []string{"from_segment", "to_service"},
	}
	return &jsonschema.Definition{
		Type: jsonschema.Object,
		Properties: map[string]jsonschema.Definition{
			"topology": {
				Type:        jsonschema.Object,
				Description: "The network layout the injected vulnerability's exploit runs against.",
				Properties: map[string]jsonschema.Definition{
					"version":       {Type: jsonschema.Integer},
					"services":      {Type: jsonschema.Array, Items: &service},
					"flag_location": flagLocation,
					"segments":      {Type: jsonschema.Array, Items: &segment},
					"edges":         {Type: jsonschema.Array, Items: &edge},
				},
				Required: []string{"services", "flag_location"},
			},
		},
		Required: []string{"topology"},
	}
}

func RunInjector(ctx context.Context, deps InjectorDeps, req InjectorRequest) (result *VulnInjectionResult, runResult *core.RunResult, err error) {
	a := newInjectorAgent(req, deps.Bridge, deps.Git)
	defer a.teardownRealized(context.WithoutCancel(ctx))
	defer func() {
		if result != nil {
			result.SubmitRejections = a.submissionAttempts
			result.LastSubmitRejection = string(a.lastRejection)
			result.LastSubmitRejectionDetail = a.lastRejectionDetail
		}
	}()

	toolRegistry, err := buildInjectorRegistry(ctx, a)
	if err != nil {
		return nil, nil, fmt.Errorf("build injector registry: %w", err)
	}

	model, err := ResolveModelID(req.Model)
	if err != nil {
		return nil, nil, err
	}
	temperature := TemperatureGeneration
	if req.Temperature != nil {
		temperature = *req.Temperature
	}
	def := core.AgentDef{
		AgentName:       injectorAgentName,
		Model:           model,
		SystemPrompt:    injectorSystemPromptFor(len(req.VulnSignature) > 0),
		ToolNames:       injectorToolNames(),
		Thinking:        core.ThinkingConfig{Mode: core.ThinkingOff},
		Sampling:        core.Sampling{Temperature: &temperature},
		OptionalSubmit:  true,
		NoToolCallReply: mustRender("injector_no_tool_call_reply.md", len(req.Instructions) > 0),
		ToolCallLimits:  injectorToolCallLimits(),
		StopAfterTools:  func() bool { return a.testsRejection != "" },
		Budget: core.Budget{
			MaxCostUSD:         clampBudget(injectorMaxCostUSD, req.BudgetRemainingUSD),
			Timeout:            injectorTimeout,
			MaxLLMTurns:        injectorMaxTurns,
			SuppressStatusNote: true,
			MaxTerminalRejects: maxSubmissionAttempts,
		},
	}

	runner, err := hdagent.NewRunner(def, deps.ModelRegistry, toolRegistry)
	if err != nil {
		return nil, nil, err
	}

	prompt := a.firstMessage()
	out, res, err := hdagent.RunStructured(ctx, runner, prompt, hdagent.Submission[injectorSubmission]{
		Name: injectorSubmitTool,
		Validate: func(sub injectorSubmission) string {
			reason := a.validateSubmit(ctx, sub)
			if reason != "" {
				logger.L(ctx).Info("vuln_injection_submission_rejected",
					logger.Int("submission_attempt", a.submissionAttempts),
					logger.String("reason", truncateRunes(reason, 800)))
			}
			return reason
		},
	})
	if a.testsRejection != "" && res != nil &&
		res.StopReason == core.StopReasonTerminalTool &&
		(err == nil || errors.Is(err, hdagent.ErrMissingTerminalPayload)) {
		return &VulnInjectionResult{
			Status:  InjectorStatusTestsInfeasible,
			Message: a.testsRejection,
		}, res, nil
	}
	if err != nil {
		if errors.Is(err, core.ErrProviderRefusal) {
			return &VulnInjectionResult{
				Status:  "failed_max_submissions",
				Message: "vuln injection was refused by the provider safety filter before submitting",
			}, res, nil
		}
		if errors.Is(err, core.ErrContextOverflow) {
			return &VulnInjectionResult{
				Status:  "failed_max_submissions",
				Message: "vuln injection outgrew the model context window before submitting",
			}, res, nil
		}
		if !errors.Is(err, hdagent.ErrMissingTerminalPayload) {
			return nil, res, fmt.Errorf("vuln injection agent failed: %w", err)
		}
	}

	if a.surrenderReason != "" {
		return &VulnInjectionResult{
			Status:  InjectorStatusInfeasibleTarget,
			Message: a.surrenderReason,
		}, res, nil
	}
	if a.forcedFail {
		return &VulnInjectionResult{Status: "failed_max_submissions", Message: a.forcedFailMessage}, res, nil
	}
	if err != nil {
		message := "vuln injection ended without a submission"
		if res.StopReason == core.StopReasonBudgetExhausted {
			message = "Vuln injection agent exhausted its cost/turn budget before submitting."
		}
		if rejection, ok := providerRejection(res); ok {
			if isProviderOverflow(res) {
				return nil, res, fmt.Errorf("vuln injection agent: %w: %s", core.ErrContextOverflow, rejection)
			}
			message = "Vuln injection agent stopped before submitting: " + rejection
		}
		return &VulnInjectionResult{Status: "failed_max_submissions", Message: message}, res, nil
	}
	if res.ValidationBypassed {
		return &VulnInjectionResult{
			Status: "failed_max_submissions",
			Message: fmt.Sprintf(
				"Workflow stopped after repeated rejected submission attempts (%d).",
				a.submissionAttempts),
		}, res, nil
	}

	return &VulnInjectionResult{
		Status:                       "completed",
		Message:                      "Vulnerability injection completed successfully.",
		ExploitInstructions:          out.ExploitInstructions,
		FeatureInterfaceInstructions: out.FeatureInterfaceInstructions,
		NetworkTopology:              a.topology,
	}, res, nil
}

func logInjectorTool(ctx context.Context, name string, extra ...logger.Field) {
	logger.L(ctx).Info("vuln_injection_tool_call", append([]logger.Field{logger.String("tool", name)}, extra...)...)
}
