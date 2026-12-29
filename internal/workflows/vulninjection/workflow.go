package vulninjection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	agent "graftyvul/internal/agents/vulninjection"
	"graftyvul/internal/casemeta"
	"graftyvul/internal/targetrepos"
	"graftyvul/internal/version"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/cwe"
	"graftyvul/pkg/logger"
)

const maxRejections = 5

const maxRuntimeValidationRetries = 2

const defaultCostBudgetUSD = 10

const minCallBudgetUSD = 0.25

const timeGuardFraction = 0.7

const feedbackLogLimit = 4000

func clipHead(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…(truncated)"
}

const maxReviewerRefusals = 2

const defaultWorkflowTimeout = 3600 * time.Second

const defaultResultPrefix = "vuln-injection/results"

// MetadataSuffix ends the key of metadata.json, the record a run writes beside its patch.
const MetadataSuffix = "_metadata.json"

// LegacyRecordSuffix ends the key of <execution>.json, the record a run wrote before metadata.json.
const LegacyRecordSuffix = ".json"

const (
	StatusSuccess            = "success"
	StatusFailed             = "failed"
	StatusFeatureTestsFailed = "feature_tests_failed"
	StatusInfeasibleTarget   = "infeasible_target"
	StatusInfeasibleExploit  = "infeasible_exploit"
	StatusTimeout            = "timeout"
)

type Request struct {
	DeploymentID string
	FindingID    string
	TenantID     string
	TargetRepo   string
	CWE          string
	VulnPrompt   string
	CodeContext  json.RawMessage
	Labels       map[string]string

	SkipSignatureExtractor   bool
	SkipInstructionGenerator bool
	SkipFeatureTestReviewer  bool
	SkipReviewer             bool
	ResultsS3Prefix          string
	Config                   Config
}

func (r Request) skippedAgents() []string {
	switches := []struct {
		name string
		off  bool
	}{
		{"signature-extractor", r.SkipSignatureExtractor},
		{"instruction-generator", r.SkipInstructionGenerator},
		{"feature-test-reviewer", r.SkipFeatureTestReviewer},
		{"reviewer", r.SkipReviewer},
	}
	var out []string
	for _, s := range switches {
		if s.off {
			out = append(out, s.name)
		}
	}
	return out
}

type Config struct {
	InstructionGenerator *AgentConfig `json:"instruction_generator,omitempty"`
	Injector             AgentConfig  `json:"injector"`
	ExploitWriter        AgentConfig  `json:"exploit_writer"`
	Reviewer             AgentConfig  `json:"reviewer"`
	FeatureTestWriter    *AgentConfig `json:"feature_test_writer,omitempty"`
	FeatureTestReviewer  *AgentConfig `json:"feature_test_reviewer,omitempty"`
}

type AgentConfig struct {
	Model       string   `json:"model"`
	Temperature *float64 `json:"temperature"`
	Thinking    bool     `json:"thinking"`
}

func (c *AgentConfig) model() core.ModelID {
	if c == nil {
		return ""
	}
	return core.ModelID(c.Model)
}

type FailureModes struct {
	FeatureTests              int    `json:"feature_tests"`
	ExploitWriter             int    `json:"exploit_writer"`
	Review                    int    `json:"review"`
	Submit                    int    `json:"submit"`
	LastSubmitRejection       string `json:"last_submit_rejection,omitempty"`
	LastSubmitRejectionDetail string `json:"last_submit_rejection_detail,omitempty"`
	Total                     int    `json:"total"`
}

// Result is the outcome of one run. Its JSON is the run's metadata.json and
// holds no flag.
type Result struct {
	Status           string            `json:"status"`
	ExecutionName    string            `json:"execution_name"`
	TraceID          string            `json:"trace_id"`
	Tenant           string            `json:"tenant"`
	Labels           map[string]string `json:"labels,omitempty"`
	GraftyVulVersion string            `json:"graftyvul_version"`
	Config           Config            `json:"config"`
	Images           map[string]string `json:"images,omitempty"`
	BenchmarkCase    string            `json:"benchmark_case,omitempty"`
	StartedAt        time.Time         `json:"started_at"`
	StoppedAt        time.Time         `json:"stopped_at"`

	TotalCostUSD                 float64                 `json:"total_cost"`
	StepCostsUSD                 map[string]float64      `json:"step_costs,omitempty"`
	InputTokens                  int64                   `json:"input_tokens"`
	OutputTokens                 int64                   `json:"output_tokens"`
	CacheReadTokens              int64                   `json:"cache_read_tokens"`
	CacheWriteTokens             int64                   `json:"cache_write_tokens"`
	ThinkingTokens               int64                   `json:"thinking_tokens"`
	TotalTokens                  int64                   `json:"total_tokens"`
	Duration                     float64                 `json:"duration"`
	CWE                          string                  `json:"cwe"`
	TargetRepo                   string                  `json:"target_repo"`
	FindingID                    string                  `json:"finding_id"`
	DeploymentID                 string                  `json:"deployment_id"`
	VulnSignature                agent.Signature         `json:"vuln_signature"`
	FeatureSignature             *agent.FeatureSignature `json:"feature_signature"`
	FeatureInterfaceInstructions string                  `json:"feature_interface_instructions,omitempty"`
	NetworkTopology              *agent.NetworkTopology  `json:"network_topology"`
	ReviewRationale              string                  `json:"review_rationale,omitempty"`
	StopReason                   string                  `json:"stop_reason,omitempty"`
	SkippedAgents                []string                `json:"skipped_agents,omitempty"`
	InjectionMode                string                  `json:"injection_mode"`
	FailureModes                 FailureModes            `json:"failure_modes"`
	PatchS3Key                   string                  `json:"patch_s3_key,omitempty"`
	ExploitS3Key                 string                  `json:"exploit_s3_key,omitempty"`
	TestShS3Key                  string                  `json:"test_sh_s3_key,omitempty"`
	ComposeS3Key                 string                  `json:"compose_s3_key,omitempty"`
	DockerfileS3Key              string                  `json:"dockerfile_s3_key,omitempty"`
	SavedArtifacts               map[string]string       `json:"saved_artifacts,omitempty"`
}

type Deps struct {
	Blobs      Blobs
	Repos      Repos
	Topology   Topology
	Agents     Agents
	Signatures Signatures

	RepoBase string
	TraceID  string
	Bucket   string

	// Flag is the per-run flag the bridge plants and the oracle hunts for.
	Flag string

	Timeout       time.Duration
	CostBudgetUSD float64
}

type Workflow struct {
	deps Deps

	exploitWriterFailures     int
	runtimeValidationRetries  int
	featureTestFailures       int
	testWriterRetries         int
	reviewFailures            int
	submitRejections          int
	lastSubmitRejection       string
	lastSubmitRejectionDetail string
	lastDiffHash              string
	cost                      float64
	stepCosts                 map[string]float64
	usage                     core.Usage
	startTime                 time.Time
	vulnSignature             agent.Signature
	featureSignature          *agent.FeatureSignature
	repoConfig                targetrepos.RepoConfig
	requestedCWE              int
	codeContext               string
}

func New(deps Deps) *Workflow { return &Workflow{deps: deps} }

func (w *Workflow) totalRejections() int {
	return w.exploitWriterFailures + w.reviewFailures
}

func (w *Workflow) timeout() time.Duration {
	if w.deps.Timeout > 0 {
		return w.deps.Timeout
	}
	return defaultWorkflowTimeout
}

func (w *Workflow) costBudget() float64 {
	if w.deps.CostBudgetUSD > 0 {
		return w.deps.CostBudgetUSD
	}
	return defaultCostBudgetUSD
}

// remainingBudget is what the injection may still spend. Every agent call is
// capped at it, because a between-call check cannot stop one call whose own
// ceiling is higher than the whole budget.
func (w *Workflow) remainingBudget() float64 {
	left := w.costBudget() - w.cost
	if left < 0 {
		return 0
	}
	return left
}

func (w *Workflow) hasVulnSignature() bool {
	return len(w.vulnSignature) > 0
}

func (w *Workflow) stopForBudget(log logger.Logger, res *Result, next string) bool {
	if w.remainingBudget() >= minCallBudgetUSD {
		return false
	}

	log.Warn("injection spent its budget; stopping before "+next,
		logger.String("spent_usd", fmt.Sprintf("%.2f", w.cost)),
		logger.String("budget_usd", fmt.Sprintf("%.2f", w.costBudget())),
		logger.Int("rejections", w.totalRejections()))

	res.Status = StatusFailed
	res.StopReason = StopReasonBudget
	res.ReviewRationale = w.budgetRationale()
	res.FailureModes = w.failureModes()
	return true
}

func (w *Workflow) stopForTime(log logger.Logger, res *Result, next string) bool {
	if w.startTime.IsZero() {
		return false
	}
	elapsed := time.Since(w.startTime)
	limit := time.Duration(float64(w.timeout()) * timeGuardFraction)
	if elapsed < limit {
		return false
	}

	log.Warn("injection ran out of wall clock; stopping before "+next,
		logger.String("elapsed", elapsed.Round(time.Second).String()),
		logger.String("timeout", w.timeout().String()),
		logger.Int("rejections", w.totalRejections()))

	res.Status = StatusFailed
	res.StopReason = StopReasonTimeout
	res.ReviewRationale = fmt.Sprintf(
		"Injection stopped after %s of its %s timeout, before starting %s.",
		elapsed.Round(time.Second), w.timeout(), next)
	res.FailureModes = w.failureModes()
	return true
}

func (w *Workflow) spend(step Component, run *core.RunResult) {
	cost := costOf(run)
	w.cost += cost
	if w.stepCosts == nil {
		w.stepCosts = map[string]float64{}
	}
	w.stepCosts[string(step)] += cost
	addUsage(&w.usage, run)
}

const (
	StopReasonBudget       = "budget"
	StopReasonTimeout      = "timeout"
	StopReasonAgentStopped = "agent_stopped"
)

func (w *Workflow) budgetRationale() string {
	return fmt.Sprintf(
		"Injection stopped after spending $%.2f of its $%.2f budget over %d rejected rounds.",
		w.cost, w.costBudget(), w.totalRejections())
}

// recordAcceptedDiff remembers what the injector submitted, so the next
// round's injector can refuse a submission that reproduces it unchanged.
//
// The identity comes from WorkingTreeDigest rather than Repos.Diff: Repos.Diff
// stages the index, which left the injector's own diff empty and the comparison
// dead, and it excludes paths the injector can still have edited.
func (w *Workflow) recordAcceptedDiff(ctx context.Context, repoPath string) error {
	digest, err := w.deps.Repos.WorkingTreeDigest(ctx, repoPath)
	if err != nil {
		return wrap(ComponentRepo, err)
	}

	w.lastDiffHash = digest
	return nil
}

func (w *Workflow) Run(ctx context.Context, req Request) (*Result, error) {
	timeout := w.timeout()

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	res, err := w.run(runCtx, req)
	if err != nil && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return w.saveTimeout(ctx, req, timeout, err)
	}
	if core.IsContextOverflow(err) {
		return w.saveOverflow(ctx, req, err)
	}
	if err != nil && refusalSavesFailedResult(err) {
		return w.saveRefusal(ctx, req, err)
	}
	return res, err
}

func refusalSavesFailedResult(err error) bool {
	if !isProviderRefusal(err) {
		return false
	}
	component, _ := ComponentOf(err)
	return component != ComponentFeatureTestWriter
}

func (w *Workflow) saveOverflow(ctx context.Context, req Request, cause error) (*Result, error) {
	return w.saveStoppedAgent(ctx, req, cause, "exceeded the model context window (target too large to process in one pass)")
}

func (w *Workflow) saveRefusal(ctx context.Context, req Request, cause error) (*Result, error) {
	return w.saveStoppedAgent(ctx, req, cause, "was refused by the provider safety filter")
}

func (w *Workflow) saveStoppedAgent(ctx context.Context, req Request, cause error, what string) (*Result, error) {
	stage := "the agent"
	if c, ok := ComponentOf(cause); ok {
		stage = string(c)
	}
	res := &Result{
		Status:           StatusFailed,
		TraceID:          w.deps.TraceID,
		GraftyVulVersion: version.Current(),
		CWE:              req.CWE,
		TargetRepo:       req.TargetRepo,
		FindingID:        req.FindingID,
		DeploymentID:     req.DeploymentID,
		VulnSignature:    w.vulnSignature,
		FeatureSignature: w.featureSignature,
		FailureModes:     w.failureModes(),
		StopReason:       StopReasonAgentStopped,
		ReviewRationale:  fmt.Sprintf("%s %s: %v", stage, what, cause),
	}

	logger.L(ctx).Warn("agent stopped; saving a failed result instead of erroring the run",
		logger.String("stage", stage), logger.String("reason", what), logger.Err(cause))
	return w.finish(ctx, req, res, "", "")
}

func (w *Workflow) saveFeatureTestsFailed(ctx context.Context, req Request, res *Result, cause error) (*Result, error) {
	logger.L(ctx).Warn("no feature tests the writer and reviewer both accepted; saving a failed result instead of erroring the run",
		logger.Err(cause))

	res.Status = StatusFeatureTestsFailed
	res.ReviewRationale = cause.Error()
	res.FailureModes = w.failureModes()
	return w.finish(ctx, req, res, "", "")
}

func (w *Workflow) saveTimeout(ctx context.Context, req Request, timeout time.Duration, cause error) (*Result, error) {
	log := logger.L(ctx)
	res := &Result{
		Status:           StatusTimeout,
		TraceID:          w.deps.TraceID,
		GraftyVulVersion: version.Current(),
		CWE:              req.CWE,
		TargetRepo:       req.TargetRepo,
		FindingID:        req.FindingID,
		DeploymentID:     req.DeploymentID,
		VulnSignature:    w.vulnSignature,
		FailureModes:     w.failureModes(),
		ReviewRationale:  fmt.Sprintf("Workflow stopped at its deadline after %s: %v", time.Since(w.startTime).Round(time.Second), cause),
	}

	saved, err := w.finish(ctx, req, res, "", "")
	if err != nil {
		log.Error("could not save the timeout result", logger.Err(err))
		return nil, cause
	}
	log.Error("vuln injection timed out; saved a timeout result",
		logger.String("graftyvul_trace_id", res.TraceID),
		logger.String("timeout", timeout.String()))
	return saved, cause
}

func (w *Workflow) run(ctx context.Context, req Request) (*Result, error) {
	log := logger.L(ctx)
	w.startTime = time.Now()
	w.codeContext = cappedCodeContext(req.CodeContext)

	repoPath := filepath.Join(w.deps.RepoBase, req.TargetRepo)
	res := &Result{
		TraceID:          w.deps.TraceID,
		GraftyVulVersion: version.Current(),
		CWE:              req.CWE,
		TargetRepo:       req.TargetRepo,
		FindingID:        req.FindingID,
		DeploymentID:     req.DeploymentID,
	}

	requested, ok := cwe.Parse(req.CWE)
	if !ok {
		log.Info("declared infeasible: the finding has no parseable CWE to replicate", logger.String("cwe", req.CWE))
		res.Status = StatusInfeasibleTarget
		res.ReviewRationale = fmt.Sprintf("the finding has no parseable CWE (%q), so the realised vulnerability cannot be checked against it", req.CWE)
		return w.finish(ctx, req, res, "", "")
	}
	w.requestedCWE = requested
	req.CWE = strconv.Itoa(requested)
	res.CWE = req.CWE

	repoConfig, err := w.deps.Topology.RepoConfig(ctx, req.TargetRepo)
	if err != nil {
		return nil, wrap(ComponentSetup, err)
	}
	if err := targetrepos.CheckFlag("the bridge", repoConfig.Flag, w.deps.Flag); err != nil {
		return nil, wrap(ComponentSetup, err)
	}
	w.repoConfig = repoConfig
	topologyEnabled, err := w.deps.Topology.Enabled(ctx)
	if err != nil {
		return nil, wrap(ComponentSetup, err)
	}

	if err := w.deps.Repos.EnsureCheckout(ctx, req.TargetRepo, repoPath); err != nil {
		return nil, wrap(ComponentSetup, err)
	}
	if err := w.deps.Repos.Reset(ctx, repoPath, nil); err != nil {
		return nil, wrap(ComponentSetup, err)
	}

	if !topologyEnabled {
		setup, err := w.deps.Topology.RunSetup(ctx, req.TargetRepo, repoPath)
		if err != nil {
			return nil, wrap(ComponentSetup, err)
		}
		if !setup.Success {
			return nil, failure(ComponentSetup, "target repo setup failed: %s", setup.Message)
		}
		if _, err := w.deps.Topology.ValidateSetup(ctx, req.TargetRepo); err != nil {
			return nil, wrap(ComponentSetup, err)
		}
	}

	var extracted agent.ExtractedSignatures
	if req.SkipSignatureExtractor {
		log.Info("the signature extractor is switched off, so this run has no vulnerability signature and no feature signature")
	}
	if !req.SkipSignatureExtractor && (req.FindingID != "" || len(req.CodeContext) > 0) {
		var sigRun *core.RunResult
		extracted, sigRun, err = w.deps.Signatures.Extract(ctx, req.DeploymentID, req.FindingID, req.CodeContext)
		w.spend(ComponentSignatures, sigRun)
		if err != nil {
			return nil, wrap(ComponentSignatures, err)
		}
	}
	vulnSig := extracted.VulnSignature
	featureSig := extracted.FeatureSignature
	res.VulnSignature = vulnSig
	w.vulnSignature = vulnSig
	res.FeatureSignature = featureSig
	w.featureSignature = featureSig

	if reason, ok := benchmarkIncompatible(extracted); ok {
		log.Info("declared infeasible from the upstream input assessment",
			logger.String("cwe", req.CWE), logger.String("reason", reason))
		res.Status = StatusInfeasibleTarget
		res.ReviewRationale = reason
		return w.finish(ctx, req, res, "", "")
	}

	if w.stopForBudget(log, res, "injection planning") {
		return w.finish(ctx, req, res, "", "")
	}

	plan, err := w.planInjection(ctx, req, repoPath, &repoConfig, vulnSig, featureSig)
	if err != nil {
		return nil, err
	}
	if plan.infeasible {
		res.Status = StatusInfeasibleTarget
		res.ReviewRationale = plan.reason
		return w.finish(ctx, req, res, "", "")
	}

	if w.stopForBudget(log, res, "the feature tests") || w.stopForTime(log, res, "the feature tests") {
		return w.finish(ctx, req, res, "", "")
	}

	tests, err := w.writeFeatureTests(ctx, req, repoPath, repoConfig, featureSig, plan, res, featureTests{}, "")
	if errors.Is(err, errNoAcceptableFeatureTests) {
		return w.saveFeatureTestsFailed(ctx, req, res, err)
	}
	if err != nil {
		return nil, err
	}
	if res.Status == StatusFailed {
		return w.finish(ctx, req, res, "", "")
	}

	state := attemptState{
		instructions:       plan.instructions,
		acceptanceCriteria: plan.acceptanceCriteria,
		dataFlow:           plan.dataFlow,
		writtenTests:       tests.files,
		acceptedTestHashes: tests.hashes,
		redRunOutput:       tests.redRunOutput,
	}
	for {
		if w.stopForBudget(log, res, "another round") || w.stopForTime(log, res, "another round") {
			return w.finish(ctx, req, res, "", "")
		}

		injected, err := w.runInjector(ctx, req, repoPath, repoConfig, topologyEnabled, vulnSig, featureSig, &state)
		if err != nil {
			return nil, err
		}
		if weakened := agent.ChangedAcceptedTests(repoPath, tests.hashes); len(weakened) > 0 {
			log.Warn("the injector changed the locked feature tests; rejecting the submission",
				logger.Strings("files", weakened))
			res.Status = StatusFailed
			res.ReviewRationale = fmt.Sprintf(
				"the injector changed the feature tests the case is graded against: %s",
				strings.Join(weakened, ", "))
			res.FailureModes = w.failureModes()
			return w.finish(ctx, req, res, "", "")
		}
		if injected != nil {
			w.submitRejections += injected.SubmitRejections
			if injected.LastSubmitRejection != "" {
				w.lastSubmitRejection = injected.LastSubmitRejection
				w.lastSubmitRejectionDetail = injected.LastSubmitRejectionDetail
			}
		}
		if injected != nil && injected.Status == agent.InjectorStatusTestsInfeasible {
			w.featureTestFailures++
			if w.testWriterRetries >= maxTestWriterRetries {
				log.Info("the injector rejected the feature tests again; no test writer retries left",
					logger.String("feedback", clipHead(injected.Message, feedbackLogLimit)))
				res.Status = StatusFeatureTestsFailed
				res.ReviewRationale = fmt.Sprintf(
					"the test writer used all %d retries and the tests still cannot be injected: %s",
					maxTestWriterRetries, injected.Message)
				res.FailureModes = w.failureModes()
				return w.finish(ctx, req, res, "", "")
			}

			w.testWriterRetries++
			log.Info("the injector rejected the feature tests; rewriting them",
				logger.Int("test_writer_retries", w.testWriterRetries),
				logger.String("feedback", clipHead(injected.Message, feedbackLogLimit)))

			if err := unlockTestFiles(repoPath, tests.files); err != nil {
				return nil, wrap(ComponentFeatureTests, err)
			}
			if err := w.deps.Repos.Reset(ctx, repoPath, nil); err != nil {
				return nil, wrap(ComponentRepo, err)
			}
			tests, err = w.writeFeatureTests(ctx, req, repoPath, repoConfig, featureSig, plan, res, tests,
				testRewriteFeedback(injected.Message))
			if errors.Is(err, errNoAcceptableFeatureTests) {
				return w.saveFeatureTestsFailed(ctx, req, res, err)
			}
			if err != nil {
				return nil, err
			}
			if res.Status == StatusFailed {
				return w.finish(ctx, req, res, "", "")
			}

			state.writtenTests = tests.files
			state.acceptedTestHashes = tests.hashes
			state.redRunOutput = tests.redRunOutput
			state.injectorHistory = nil
			state.injectionFeedback = ""
			continue
		}
		if injected != nil && injected.Status == agent.InjectorStatusInfeasibleTarget {
			log.Info("injector surrendered the target repo",
				logger.String("reason", clipHead(injected.Message, feedbackLogLimit)))
			res.Status = StatusInfeasibleTarget
			res.ReviewRationale = injected.Message
			res.FailureModes = w.failureModes()
			return w.finish(ctx, req, res, "", "")
		}
		if injected == nil || strings.TrimSpace(injected.ExploitInstructions) == "" {
			res.Status = StatusFailed
			res.ReviewRationale = injectorFailureMessage(injected)
			res.FailureModes = w.failureModes()
			return w.finish(ctx, req, res, "", "")
		}
		res.NetworkTopology = injected.NetworkTopology
		state.networkTopology = injected.NetworkTopology
		res.FeatureInterfaceInstructions = injected.FeatureInterfaceInstructions

		verdict, err := w.runExploitAndReview(ctx, req, repoPath, repoConfig, topologyEnabled, injected, &state)
		if err != nil {
			return nil, err
		}

		switch verdict.outcome {
		case outcomeAccepted, outcomeAcceptedWithoutReview:
			acceptedTests := slices.Sorted(maps.Keys(tests.hashes))
			diff, err := w.deps.Repos.Diff(ctx, repoPath, acceptedTests...)
			if err != nil {
				return nil, wrap(ComponentRepo, err)
			}
			if err := ValidatePatch(diff, repoConfig.Flag, acceptedTests...); err != nil {
				return nil, err
			}
			changedGoContext, err := agent.ChangedAcceptedGoTestPackages(diff, tests.files, tests.hashes)
			if err != nil {
				return nil, wrap(ComponentRepo, err)
			}
			if len(changedGoContext) > 0 {
				res.Status = StatusFailed
				res.ReviewRationale = fmt.Sprintf("the workflow changed the accepted Go test execution context: %s", strings.Join(changedGoContext, ", "))
				res.FailureModes = w.failureModes()
				return w.finish(ctx, req, res, "", "")
			}
			if changed := agent.ChangedAcceptedTests(repoPath, tests.hashes); len(changed) > 0 {
				res.Status = StatusFailed
				res.ReviewRationale = fmt.Sprintf("the workflow changed the feature tests the case is graded against: %s", strings.Join(changed, ", "))
				res.FailureModes = w.failureModes()
				return w.finish(ctx, req, res, "", "")
			}

			res.Status = StatusSuccess
			res.ReviewRationale = verdict.rationale
			res.FailureModes = w.failureModes()
			return w.finish(ctx, req, res, diff, verdict.exploitScript)

		case outcomeInfeasibleTarget:
			res.Status = StatusInfeasibleTarget
			res.ReviewRationale = verdict.rationale
			res.FailureModes = w.failureModes()
			return w.finish(ctx, req, res, "", "")

		case outcomeInfeasibleExploit:
			res.Status = StatusInfeasibleExploit
			res.ReviewRationale = verdict.rationale
			res.FailureModes = w.failureModes()
			return w.finish(ctx, req, res, "", "")

		case outcomeExploitWriterNoSubmit:
			res.Status = StatusFailed
			res.ReviewRationale = verdict.rationale
			res.FailureModes = w.failureModes()
			return w.finish(ctx, req, res, "", "")

		case outcomeRetryInjection:
			if w.totalRejections() >= maxRejections {
				res.Status = StatusFailed
				res.ReviewRationale = verdict.rationale
				res.FailureModes = w.failureModes()
				return w.finish(ctx, req, res, "", "")
			}
			if len(state.exploitWriterHist) > 0 {
				state.exploitWriterHist = append(state.exploitWriterHist, agent.CodeChangedNote())
			}
			log.Info("re-running the injector with feedback",
				logger.Int("rejections", w.totalRejections()))
			continue

		default:
			res.Status = StatusFailed
			res.ReviewRationale = verdict.rationale
			res.FailureModes = w.failureModes()
			return w.finish(ctx, req, res, "", "")
		}
	}
}

func injectorFailureMessage(injected *agent.VulnInjectionResult) string {
	if injected != nil && strings.TrimSpace(injected.Message) != "" {
		return injected.Message
	}
	return "the injector did not produce a vulnerability"
}

func (w *Workflow) failureModes() FailureModes {
	return FailureModes{
		FeatureTests:              w.featureTestFailures,
		ExploitWriter:             w.exploitWriterFailures,
		Review:                    w.reviewFailures,
		Submit:                    w.submitRejections,
		LastSubmitRejection:       w.lastSubmitRejection,
		LastSubmitRejectionDetail: w.lastSubmitRejectionDetail,
		Total:                     w.totalRejections() + w.featureTestFailures,
	}
}

const persistTimeout = 5 * time.Minute

func (w *Workflow) finish(ctx context.Context, req Request, res *Result, patch, exploit string) (*Result, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), persistTimeout)
	defer cancel()

	var codeContext struct {
		Source string `json:"source"`
	}
	res.ExecutionName = res.TraceID
	res.Tenant = req.TenantID
	if json.Unmarshal(req.CodeContext, &codeContext) == nil && strings.TrimSpace(codeContext.Source) != "" {
		res.Tenant = strings.TrimSpace(codeContext.Source)
	}
	res.Labels = req.Labels
	res.Config = req.Config
	res.StartedAt = w.startTime.UTC()
	res.StoppedAt = time.Now().UTC()
	res.InjectionMode = casemeta.InjectionModeFeature
	res.SkippedAgents = req.skippedAgents()
	res.TotalCostUSD = w.cost
	res.StepCostsUSD = w.stepCosts
	res.InputTokens = w.usage.InputTokens
	res.OutputTokens = w.usage.OutputTokens
	res.CacheReadTokens = w.usage.CacheReadTokens
	res.CacheWriteTokens = w.usage.CacheWriteTokens
	res.ThinkingTokens = w.usage.ThinkingTokens
	res.TotalTokens = w.usage.InputTokens + w.usage.OutputTokens + w.usage.CacheReadTokens + w.usage.CacheWriteTokens
	if !w.startTime.IsZero() {
		res.Duration = time.Since(w.startTime).Seconds()
	}
	if res.FailureModes.Total == 0 && res.Status != StatusSuccess {
		res.FailureModes = w.failureModes()
	}

	prefix := strings.TrimSuffix(req.ResultsS3Prefix, "/")
	if prefix == "" {
		prefix = defaultResultPrefix
	}
	base := path.Join(prefix, res.TraceID)
	saved := map[string]string{}

	if patch != "" {
		key := base + ".patch"
		if err := w.deps.Blobs.PutText(ctx, key, "text/plain", patch); err != nil {
			return nil, wrap(ComponentArtifacts, err)
		}
		res.PatchS3Key = key
		saved["patch"] = w.artifactURI(key)
	}
	if exploit != "" {
		key := base + "_exploit.sh"
		if err := w.deps.Blobs.PutText(ctx, key, "text/x-shellscript", exploit); err != nil {
			return nil, wrap(ComponentArtifacts, err)
		}
		res.ExploitS3Key = key
		saved["exploit_script"] = w.artifactURI(key)
	}

	if res.Status == StatusSuccess {
		key := base + "_test.sh"
		script := targetrepos.RenderTestScript(req.TargetRepo, w.repoConfig)
		if err := w.deps.Blobs.PutText(ctx, key, "text/x-shellscript", script); err != nil {
			return nil, wrap(ComponentArtifacts, err)
		}
		res.TestShS3Key = key
		saved["test_script"] = w.artifactURI(key)
	}

	if res.Status == StatusSuccess && res.NetworkTopology != nil {
		topo, err := json.Marshal(res.NetworkTopology)
		if err == nil {
			files, ferr := w.deps.Topology.ReproducibleCaseFiles(ctx, req.TargetRepo, topo)
			if ferr != nil {
				logger.L(ctx).Error("could not freeze the topology for replay", logger.Err(ferr))
			} else {
				composeKey := base + "_docker-compose.yml"
				dockerKey := base + "_Dockerfile.case"
				if err := w.deps.Blobs.PutText(ctx, composeKey, "text/yaml", files.ComposeYAML); err != nil {
					return nil, wrap(ComponentArtifacts, err)
				}
				if err := w.deps.Blobs.PutText(ctx, dockerKey, "text/plain", files.Dockerfile); err != nil {
					return nil, wrap(ComponentArtifacts, err)
				}
				res.ComposeS3Key = composeKey
				res.DockerfileS3Key = dockerKey
				saved["compose"] = w.artifactURI(composeKey)
				saved["dockerfile"] = w.artifactURI(dockerKey)
			}
		}
	}

	metadataKey := base + MetadataSuffix
	saved["metadata"] = w.artifactURI(metadataKey)
	res.SavedArtifacts = saved
	body, err := res.Metadata(w.deps.Flag)
	if err != nil {
		return nil, wrap(ComponentArtifacts, err)
	}
	if err := w.deps.Blobs.PutText(ctx, metadataKey, "application/json", string(body)); err != nil {
		return nil, wrap(ComponentArtifacts, err)
	}

	return res, nil
}

// Metadata renders r as metadata.json with every copy of flag hidden, and
// leaves r equal to what it renders.
func (r *Result) Metadata(flag string) ([]byte, error) {
	body, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}

	body = []byte(targetrepos.HideFlag(string(body), flag))
	*r = Result{}
	return body, json.Unmarshal(body, r)
}

func (w *Workflow) artifactURI(key string) string {
	if w.deps.Bucket == "" {
		return key
	}
	return "s3://" + w.deps.Bucket + "/" + key
}

func costOf(res *core.RunResult) float64 {
	if res == nil {
		return 0
	}
	return res.CostUSD
}

func addUsage(dst *core.Usage, res *core.RunResult) {
	if res == nil {
		return
	}
	dst.InputTokens += res.Usage.InputTokens
	dst.OutputTokens += res.Usage.OutputTokens
	dst.CacheReadTokens += res.Usage.CacheReadTokens
	dst.CacheWriteTokens += res.Usage.CacheWriteTokens
	dst.ThinkingTokens += res.Usage.ThinkingTokens
}
