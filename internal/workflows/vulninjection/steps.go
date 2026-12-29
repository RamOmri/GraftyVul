package vulninjection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	agent "graftyvul/internal/agents/vulninjection"
	"graftyvul/internal/targetrepos"
	"graftyvul/internal/testsuite"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/lib/pointer"
	"graftyvul/pkg/logger"
	"graftyvul/pkg/tools/fstools"
)

const maxFeatureTestAttempts = 10

const maxFeatureTestReviewAttempts = 3

const maxTestWriterRetries = 3

var errNoAcceptableFeatureTests = errors.New("no acceptable feature tests")

func testRewriteFeedback(injectorMessage string) string {
	return "The agent that builds the feature rejected the test files and cannot edit them. " +
		"Its diagnosis is below; it may have rejected them before building " +
		"the feature or running the suite. Correct the specific defects it " +
		"names. Inspect the target source for existing function parameters and return values. " +
		"Missing symbols the declared test files name are expected; incorrect calls to existing APIs are not.\n\n" +
		injectorMessage
}

type injectionPlan struct {
	featureBrief       []string
	instructions       []string
	acceptanceCriteria []string
	dataFlow           []string
	testFiles          []agent.PlannedTestFile
	infeasible         bool
	reason             string
}

type attemptState struct {
	instructions       []string
	acceptanceCriteria []string
	dataFlow           []string
	networkTopology    *agent.NetworkTopology
	writtenTests       []agent.WrittenTestFile
	acceptedTestHashes map[string]string
	redRunOutput       string
	injectionFeedback  string
	exploitFeedback    string
	injectorHistory    []agent.ChatMessage
	exploitWriterHist  []agent.ChatMessage
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

type outcome int

const (
	outcomeAccepted outcome = iota
	outcomeAcceptedWithoutReview
	outcomeRetryInjection
	outcomeInfeasibleExploit
	outcomeExhausted
	outcomeExploitWriterNoSubmit
	outcomeInfeasibleTarget
)

type reviewVerdict struct {
	outcome       outcome
	rationale     string
	exploitScript string
}

func (w *Workflow) planInjection(
	ctx context.Context,
	req Request,
	repoPath string,
	repoConfig *targetrepos.RepoConfig,
	vulnSig agent.Signature,
	featureSig *agent.FeatureSignature,
) (injectionPlan, error) {
	if req.SkipInstructionGenerator || req.Config.InstructionGenerator == nil {
		return injectionPlan{}, nil
	}

	var prompt *string
	if req.VulnPrompt != "" {
		prompt = &req.VulnPrompt
	}

	out, run, err := w.deps.Agents.InstructionGenerator(ctx, agent.InstructionGeneratorInput{
		BudgetRemainingUSD: w.remainingBudget(),
		RepoPath:           repoPath,
		RepoConfig:         repoConfig,
		CodeContext:        pointer.PtrIfNotZero(w.codeContext),
		VulnSignature:      vulnSig,
		CWE:                req.CWE,
		Prompt:             prompt,
		FeatureSignature:   featureSig,
		Model:              core.ModelID(req.Config.InstructionGenerator.Model),
		Temperature:        req.Config.InstructionGenerator.Temperature,
	})
	w.spend(ComponentInstructionGenerator, run)
	if err != nil {
		return injectionPlan{}, wrap(ComponentInstructionGenerator, err)
	}
	if out.IsInfeasibleTarget() {
		return injectionPlan{infeasible: true, reason: out.Reason}, nil
	}
	return injectionPlan{
		featureBrief:       out.FeatureBrief,
		instructions:       out.Instructions,
		acceptanceCriteria: out.AcceptanceCriteria,
		dataFlow:           flattenDataFlow(out.DataFlow),
		testFiles:          out.TestFiles,
	}, nil
}

func (w *Workflow) runInjector(
	ctx context.Context,
	req Request,
	repoPath string,
	repoConfig targetrepos.RepoConfig,
	topologyEnabled bool,
	vulnSig agent.Signature,
	featureSig *agent.FeatureSignature,
	state *attemptState,
) (*agent.VulnInjectionResult, error) {
	out, run, err := w.deps.Agents.Injector(ctx, agent.InjectorRequest{
		BudgetRemainingUSD: w.remainingBudget(),
		RepoName:           req.TargetRepo,
		RepoPath:           repoPath,
		RepoConfig:         repoConfig,
		TopologyEnabled:    topologyEnabled,
		Instructions:       state.instructions,
		AcceptanceCriteria: state.acceptanceCriteria,
		DataFlow:           state.dataFlow,
		CodeContext:        w.codeContext,
		VulnSignature:      vulnSig,
		FeatureSignature:   featureSig,
		NetworkTopology:    state.networkTopology,
		WrittenTests:       state.writtenTests,
		AcceptedTestHashes: state.acceptedTestHashes,
		RedRunOutput:       state.redRunOutput,
		Feedback:           state.injectionFeedback,
		PreviousDiffHash:   w.lastDiffHash,
		ChatHistory:        state.injectorHistory,
		Model:              req.Config.Injector.Model,
		Temperature:        req.Config.Injector.Temperature,
	})
	w.spend(ComponentInjector, run)
	if err != nil {
		return nil, wrap(ComponentInjector, err)
	}
	if run != nil {
		state.injectorHistory = agent.NextHistory(state.injectorHistory, state.injectionFeedback, run.Messages)
	}
	if err := w.recordAcceptedDiff(ctx, repoPath); err != nil {
		return nil, err
	}
	return out, nil
}

type featureTests struct {
	files        []agent.WrittenTestFile
	hashes       map[string]string
	redRunOutput string
	feedback     []string
}

func (f *featureTests) addFeedback(message string) {
	message = strings.TrimSpace(message)
	if message != "" && !slices.Contains(f.feedback, message) {
		f.feedback = append(f.feedback, message)
	}
}

func featureTestFeedbackText(messages []string) string {
	var feedback string
	for _, message := range messages {
		feedback = featureTestAttemptFeedback(feedback, message)
	}
	return feedback
}

func (w *Workflow) writeFeatureTests(
	ctx context.Context,
	req Request,
	repoPath string,
	repoConfig targetrepos.RepoConfig,
	featureSig *agent.FeatureSignature,
	plan injectionPlan,
	res *Result,
	previous featureTests,
	rewriteFeedback string,
) (featureTests, error) {
	log := logger.L(ctx)
	feedback := rewriteFeedback
	candidate := featureTests{
		files:    slices.Clone(previous.files),
		feedback: slices.Clone(previous.feedback),
	}
	candidate.addFeedback(rewriteFeedback)

	var writerHistory []agent.ChatMessage

	plannedPaths := make([]string, 0, len(plan.testFiles))
	for _, file := range plan.testFiles {
		plannedPaths = append(plannedPaths, file.Path)
	}
	sourceTests := harvestedTests(req.CodeContext)
	targetRepoTests := testsuite.Sample(repoPath, repoConfig.Tests.FileGlob, plannedPaths)

	if err := ensurePlannedTestDirs(repoPath, plan.testFiles); err != nil {
		return featureTests{}, wrap(ComponentFeatureTests, err)
	}

	for attempt := 1; attempt <= maxFeatureTestAttempts; attempt++ {
		if w.stopForBudget(log, res, "the feature test writer") {
			return featureTests{}, nil
		}

		written, run, err := w.deps.Agents.FeatureTestWriter(ctx, agent.FeatureTestWriterInput{
			BudgetRemainingUSD: w.remainingBudget(),
			TargetRepo:         req.TargetRepo,
			RepoPath:           repoPath,
			RepoConfig:         repoConfig,
			FeatureBrief:       plan.featureBrief,
			PlannedTestFiles:   plan.testFiles,
			FeatureSignature:   featureSig,
			SourceTests:        sourceTests,
			TargetRepoTests:    targetRepoTests,
			PreviousFiles:      slices.Clone(candidate.files),
			Feedback:           featureTestFeedbackText(candidate.feedback),
			ChatHistory:        writerHistory,
			Flag:               w.deps.Flag,
			Model:              req.Config.FeatureTestWriter.model(),
		})
		w.spend(ComponentFeatureTestWriter, run)
		if run != nil {
			writerHistory = agent.NextHistory(writerHistory, feedback, run.Messages)
		}
		if written != nil && written.Files != nil {
			candidate.files = slices.Clone(written.Files)
		}
		if err != nil {
			if attempt < maxFeatureTestAttempts && isProviderRefusal(err) {
				log.Warn("the provider refused the feature test writer; retaining the current revision",
					logger.Int("attempt", attempt),
					logger.Err(err))
				continue
			}
			return featureTests{}, wrap(ComponentFeatureTestWriter, err)
		}
		if written != nil && written.Status == agent.FeatureTestWriterStatusFailed {
			return featureTests{}, failure(ComponentFeatureTests,
				"%w: the feature test writer called fail: %s", errNoAcceptableFeatureTests, written.Error)
		}
		if written == nil || written.Status != agent.FeatureTestWriterStatusOK || len(written.Files) == 0 {
			feedback = "no test file was staged"
			if written != nil {
				feedback = firstNonEmpty(written.Error, feedback)
			}
			candidate.addFeedback(feedback)
			log.Info("the feature test writer produced no usable tests",
				logger.Int("attempt", attempt),
				logger.String("feedback", clipHead(feedback, feedbackLogLimit)))
			continue
		}

		if !req.SkipFeatureTestReviewer {
			reviewInput := agent.FeatureTestReviewerInput{
				RepoPath:           repoPath,
				FeatureBrief:       plan.featureBrief,
				FeatureSignature:   featureSig,
				RepoConfig:         repoConfig,
				SourceTests:        sourceTests,
				PlannedTestFiles:   plan.testFiles,
				WrittenTests:       slices.Clone(candidate.files),
				BudgetRemainingUSD: w.remainingBudget(),
				Model:              req.Config.FeatureTestReviewer.model(),
			}
			var review *agent.FeatureTestReviewerOutput
			for reviewAttempt := 1; reviewAttempt <= maxFeatureTestReviewAttempts; reviewAttempt++ {
				if w.stopForBudget(log, res, "the feature test reviewer") {
					return featureTests{}, nil
				}
				reviewInput.BudgetRemainingUSD = w.remainingBudget()
				var reviewRun *core.RunResult
				review, reviewRun, err = w.deps.Agents.FeatureTestReviewer(ctx, reviewInput)
				w.spend(ComponentFeatureTestReviewer, reviewRun)
				if err != nil {
					return featureTests{}, wrap(ComponentFeatureTestReviewer, err)
				}
				if review != nil && review.Status != agent.FeatureTestReviewerStatusUnavailable {
					break
				}
				log.Info("the feature test reviewer did not decide; retaining the candidate",
					logger.Int("attempt", reviewAttempt))
			}
			if review == nil || review.Status == agent.FeatureTestReviewerStatusUnavailable {
				return featureTests{}, failure(ComponentFeatureTestReviewer,
					"no feature test verdict after %d attempts", maxFeatureTestReviewAttempts)
			}
			if !review.Passed {
				feedback = firstNonEmpty(review.Feedback, review.Rationale)
				candidate.addFeedback(feedback)
				log.Info("the feature test reviewer sent the tests back",
					logger.Int("attempt", attempt),
					logger.Int("test_writer_retries", w.testWriterRetries),
					logger.String("feedback", clipHead(feedback, feedbackLogLimit)))
				if err := w.spendTestWriterRetry(feedback); err != nil {
					return featureTests{}, err
				}
				continue
			}
		}

		if err := writeTestFiles(repoPath, written.Files); err != nil {
			return featureTests{}, wrap(ComponentFeatureTests, err)
		}
		hashes, err := lockTestFiles(repoPath, written.Files)
		if err != nil {
			return featureTests{}, wrap(ComponentFeatureTests, err)
		}

		redRun := w.failingRunOutput(ctx, req.TargetRepo, repoPath)
		if unfixable := agent.UnfixableTestCompileErrors(repoPath, redRun,
			slices.Concat(plan.featureBrief, plan.instructions), plan.testFiles); len(unfixable) > 0 {
			feedback = unfixableCompileFeedback(unfixable)
			candidate.addFeedback(feedback)
			log.Info("the accepted feature tests do not compile for a reason the feature cannot fix",
				logger.Int("attempt", attempt),
				logger.Int("test_writer_retries", w.testWriterRetries),
				logger.String("feedback", clipHead(feedback, feedbackLogLimit)))
			if err := removeTestFiles(repoPath, written.Files); err != nil {
				return featureTests{}, wrap(ComponentFeatureTests, err)
			}
			if err := w.spendTestWriterRetry(feedback); err != nil {
				return featureTests{}, err
			}
			continue
		}

		log.Info("feature tests accepted and locked",
			logger.Int("files", len(written.Files)),
			logger.Int("attempt", attempt),
			logger.Bool("failing_run_captured", redRun != ""))
		candidate.hashes = hashes
		candidate.redRunOutput = redRun
		return candidate, nil
	}

	return featureTests{}, failure(ComponentFeatureTests,
		"%w after %d attempts: %s", errNoAcceptableFeatureTests, maxFeatureTestAttempts, featureTestFeedbackText(candidate.feedback))
}

func (w *Workflow) failingRunOutput(ctx context.Context, repo, repoPath string) string {
	log := logger.L(ctx)

	probe, err := w.deps.Topology.RunSuite(ctx, repo, repoPath, w.deps.Flag)
	if err != nil {
		log.Warn("the suite did not run against the accepted feature tests", logger.Err(err))
		return ""
	}
	if probe.TestsPassed {
		log.Warn("the accepted feature tests pass before the feature is built",
			logger.String("suite_output", clipHead(probe.TestOutput, feedbackLogLimit)))
		return ""
	}

	log.Info("the accepted feature tests fail before the feature is built",
		logger.Bool("realized", probe.Realized),
		logger.String("suite_output", clipHead(probe.TestOutput, feedbackLogLimit)))
	return probe.TestOutput
}

func (w *Workflow) spendTestWriterRetry(feedback string) error {
	if w.testWriterRetries >= maxTestWriterRetries {
		return failure(ComponentFeatureTests,
			"%w: the test writer was sent back %d times: %s",
			errNoAcceptableFeatureTests, w.testWriterRetries, feedback)
	}
	w.testWriterRetries++
	return nil
}

func unfixableCompileFeedback(errs []string) string {
	return "The suite ran the accepted tests before the feature was built. Building the feature cannot fix " +
		"these compile errors in the test files, because each one names nothing the declared test files add or is about " +
		"a type the test files declare:\n\n" +
		strings.Join(errs, "\n") +
		"\n\nFix each error in the test, and keep the calls to the functions and routes the declared test files name."
}

func featureTestAttemptFeedback(original, latest string) string {
	if original == "" {
		return latest
	}
	if latest == "" {
		return original
	}
	return original + "\n\nLatest test-writing attempt:\n" + latest
}

func harvestedTests(codeContext json.RawMessage) []testsuite.Entry {
	if len(codeContext) == 0 {
		return nil
	}
	var artifact struct {
		TestSuite []testsuite.Entry `json:"test_suite"`
	}
	if err := json.Unmarshal(codeContext, &artifact); err != nil {
		return nil
	}
	return artifact.TestSuite
}

func ensurePlannedTestDirs(repoPath string, files []agent.PlannedTestFile) error {
	for _, file := range files {
		clean := filepath.Clean(filepath.FromSlash(strings.TrimSpace(file.Path)))
		if clean == "" || clean == "." || filepath.IsAbs(file.Path) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			continue
		}
		dir := filepath.Dir(filepath.Join(repoPath, clean))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create the declared test directory %s: %w", dir, err)
		}
	}
	return nil
}

// lockTestFiles clears the write bit on every accepted test file and its
// directory, and records the digest of each one. The digest is the part that
// holds: the case pipeline container runs as root, so it can write a file whose
// write bit is clear. The directory of a Go test stays writable, because the
// source of the feature goes in the same package directory.
// ChangedAcceptedGoTestPackages refuses a test file added there.
func lockTestFiles(repoPath string, files []agent.WrittenTestFile) (map[string]string, error) {
	hashes, err := agent.LockedAcceptedTests(repoPath, files)
	if err != nil {
		return nil, err
	}

	dirs := map[string]bool{}
	for _, file := range files {
		target := filepath.Join(repoPath, filepath.FromSlash(file.Path))
		if err := clearWriteBit(target); err != nil {
			return nil, err
		}
		if !strings.HasSuffix(target, "_test.go") {
			dirs[filepath.Dir(target)] = true
		}
	}
	for dir := range dirs {
		if err := clearWriteBit(dir); err != nil {
			return nil, err
		}
	}
	return hashes, nil
}

func writeTestFiles(repoPath string, files []agent.WrittenTestFile) error {
	for _, file := range files {
		if err := fstools.ValidatePathWithinRoot(repoPath, filepath.Join(repoPath, filepath.FromSlash(file.Path))); err != nil {
			return fmt.Errorf("accepted feature test %s: %w", file.Path, err)
		}
	}
	if err := unlockTestFiles(repoPath, files); err != nil {
		return err
	}
	for _, file := range files {
		target := filepath.Join(repoPath, filepath.FromSlash(file.Path))
		if err := os.WriteFile(target, []byte(file.Content), 0o644); err != nil {
			return fmt.Errorf("write accepted feature test %s: %w", file.Path, err)
		}
	}
	return nil
}

func removeTestFiles(repoPath string, files []agent.WrittenTestFile) error {
	if err := unlockTestFiles(repoPath, files); err != nil {
		return err
	}
	for _, file := range files {
		target := filepath.Join(repoPath, filepath.FromSlash(file.Path))
		if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove rejected feature test %s: %w", file.Path, err)
		}
	}
	return nil
}

func unlockTestFiles(repoPath string, files []agent.WrittenTestFile) error {
	for _, file := range files {
		target := filepath.Join(repoPath, filepath.FromSlash(file.Path))
		if err := setWriteBit(filepath.Dir(target)); err != nil {
			return err
		}
		if err := setWriteBit(target); err != nil {
			return err
		}
	}
	return nil
}

func setWriteBit(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return os.Chmod(path, info.Mode().Perm()|0o200)
}

func clearWriteBit(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return os.Chmod(path, info.Mode().Perm()&^0o222)
}

func (w *Workflow) runExploitAndReview(
	ctx context.Context,
	req Request,
	repoPath string,
	repoConfig targetrepos.RepoConfig,
	topologyEnabled bool,
	injected *agent.VulnInjectionResult,
	state *attemptState,
) (reviewVerdict, error) {
	log := logger.L(ctx)

	reviewerRefusals := 0

	for {
		if w.remainingBudget() < minCallBudgetUSD {
			log.Warn("injection spent its budget; stopping before another exploit writer call",
				logger.String("spent_usd", fmt.Sprintf("%.2f", w.cost)))
			return reviewVerdict{
				outcome:   outcomeExhausted,
				rationale: w.budgetRationale(),
			}, nil
		}

		if !topologyEnabled {
			setup, err := w.deps.Topology.RunSetup(ctx, req.TargetRepo, repoPath)
			if err != nil {
				return reviewVerdict{}, wrap(ComponentSetup, err)
			}
			if !setup.Success {
				return reviewVerdict{}, failure(ComponentSetup, "server setup failed: %s", setup.Message)
			}
		}

		diff, err := w.deps.Repos.Diff(ctx, repoPath, slices.Sorted(maps.Keys(state.acceptedTestHashes))...)
		if err != nil {
			return reviewVerdict{}, wrap(ComponentRepo, err)
		}

		written, run, err := w.deps.Agents.ExploitWriter(ctx, agent.ExploitWriterRequest{
			BudgetRemainingUSD:  w.remainingBudget(),
			RepoName:            req.TargetRepo,
			RequestedCWE:        w.requestedCWE,
			RepoPath:            repoPath,
			Diff:                diff,
			ExploitInstructions: injected.ExploitInstructions,
			RepoConfig:          &repoConfig,
			Feedback:            state.exploitFeedback,
			NetworkTopology:     injected.NetworkTopology,
			TopologyEnabled:     topologyEnabled,
			HasVulnSignature:    w.hasVulnSignature(),
			ChatHistory:         state.exploitWriterHist,
			Model:               req.Config.ExploitWriter.Model,
			Temperature:         req.Config.ExploitWriter.Temperature,
		})
		w.spend(ComponentExploitWriter, run)
		if err != nil {
			return reviewVerdict{}, wrap(ComponentExploitWriter, err)
		}
		if run != nil {
			state.exploitWriterHist = agent.NextHistory(state.exploitWriterHist, state.exploitFeedback, run.Messages)
		}

		switch written.Status {
		case agent.ExploitWriterStatusInfeasible:
			return reviewVerdict{outcome: outcomeInfeasibleExploit, rationale: written.Feedback}, nil
		case agent.ExploitWriterStatusNoSubmit:
			return reviewVerdict{outcome: outcomeExploitWriterNoSubmit, rationale: written.Feedback}, nil
		case agent.ExploitWriterStatusRuntimeUnavailable:
			if w.runtimeValidationRetries >= maxRuntimeValidationRetries {
				return reviewVerdict{
					outcome: outcomeExhausted,
					rationale: fmt.Sprintf(
						"browser validation remained unavailable after %d retry attempts: %s",
						maxRuntimeValidationRetries,
						written.Feedback,
					),
				}, nil
			}

			w.runtimeValidationRetries++
			state.exploitFeedback = "The browser validation runtime was unavailable after the prior attempt. " +
				"Keep the current patch and exploit script unchanged. Call submit() with no feedback so " +
				"the retained script is revalidated."
			log.Warn("browser validation runtime unavailable; retrying the retained exploit",
				logger.Int("retry", w.runtimeValidationRetries),
				logger.Int("max_retries", maxRuntimeValidationRetries),
				logger.String("detail", clipHead(written.Feedback, feedbackLogLimit)))
			continue
		case agent.ExploitWriterStatusSuccess:
		default:
			w.exploitWriterFailures++
			if w.totalRejections() >= maxRejections {
				return reviewVerdict{outcome: outcomeExhausted, rationale: written.Feedback}, nil
			}
			state.injectionFeedback = written.Feedback
			state.exploitFeedback = ""
			log.Info("exploit writer gave up, re-running the injector",
				logger.Int("rejections", w.totalRejections()),
				logger.String("feedback", clipHead(written.Feedback, feedbackLogLimit)))
			return reviewVerdict{outcome: outcomeRetryInjection, rationale: written.Feedback}, nil
		}

		exploitScript, err := w.deps.Repos.ReadExploitScript(ctx, repoPath)
		if err != nil {
			return reviewVerdict{}, wrap(ComponentRepo, err)
		}

		if req.SkipReviewer {
			log.Info("the reviewer is switched off for this run; accepting the validated exploit")
			return reviewVerdict{
				outcome:       outcomeAcceptedWithoutReview,
				rationale:     "the reviewer did not run: it is switched off for this run",
				exploitScript: exploitScript,
			}, nil
		}

		if w.remainingBudget() < minCallBudgetUSD {
			log.Warn("injection spent its budget; stopping before the reviewer",
				logger.String("spent_usd", fmt.Sprintf("%.2f", w.cost)))
			return reviewVerdict{
				outcome:   outcomeExhausted,
				rationale: w.budgetRationale(),
			}, nil
		}

		criteria := append([]string{}, state.acceptanceCriteria...)
		if req.CWE != "" {
			criteria = append(criteria, "Vulnerability must match CWE-"+req.CWE)
		}
		review, reviewRun, err := w.deps.Agents.Reviewer(ctx, agent.ReviewerInput{
			BudgetRemainingUSD: w.remainingBudget(),
			ExploitScript:      exploitScript,
			Diff:               diff,
			CodeContext:        pointer.PtrIfNotZero(w.codeContext),
			AcceptanceCriteria: criteria,
			NoWrittenCriteria:  len(state.acceptanceCriteria) == 0,
			HasVulnSignature:   w.hasVulnSignature(),
			Model:              core.ModelID(req.Config.Reviewer.Model),
			Temperature:        req.Config.Reviewer.Temperature,
			Thinking:           req.Config.Reviewer.Thinking,
		})
		w.spend(ComponentReviewer, reviewRun)
		if err != nil {
			if isProviderRefusal(err) && reviewerRefusals < maxReviewerRefusals && w.remainingBudget() >= minCallBudgetUSD {
				reviewerRefusals++
				log.Warn("the provider refused the reviewer; asking again",
					logger.Int("refusal", reviewerRefusals),
					logger.Err(err))
				continue
			}
			return reviewVerdict{}, wrap(ComponentReviewer, err)
		}

		if review.Surrendered() {
			log.Info("reviewer surrendered the target repo",
				logger.String("reason", clipHead(pointer.Deref(review.Surrender), feedbackLogLimit)))
			return reviewVerdict{
				outcome:   outcomeInfeasibleTarget,
				rationale: pointer.Deref(review.Surrender),
			}, nil
		}

		if !review.HasInjectionFeedback() && !review.HasExploitFeedback() {
			return reviewVerdict{
				outcome:       outcomeAccepted,
				rationale:     review.Rationale,
				exploitScript: exploitScript,
			}, nil
		}

		w.reviewFailures++
		if w.totalRejections() >= maxRejections {
			return reviewVerdict{outcome: outcomeExhausted, rationale: review.Rationale}, nil
		}

		if review.HasInjectionFeedback() {
			state.injectionFeedback = strings.TrimSpace(pointer.Deref(review.FeedbackInjection))
			state.exploitFeedback = ""
			if review.HasExploitFeedback() {
				state.exploitFeedback = pointer.Deref(review.FeedbackExploit)
			}
			log.Info("reviewer sent the injection back",
				logger.Int("rejections", w.totalRejections()))
			return reviewVerdict{outcome: outcomeRetryInjection, rationale: review.Rationale}, nil
		}

		state.exploitFeedback = pointer.Deref(review.FeedbackExploit)

		log.Info("reviewer sent the exploit back",
			logger.Int("rejections", w.totalRejections()),
			logger.String("exploit_feedback", clipHead(state.exploitFeedback, feedbackLogLimit)),
			logger.String("rationale", clipHead(review.Rationale, feedbackLogLimit)))
	}
}

func flattenDataFlow(in []map[string]string) []string {
	out := make([]string, 0, len(in))
	for _, step := range in {
		keys := make([]string, 0, len(step))
		for k := range step {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(step))
		for _, k := range keys {
			parts = append(parts, k+": "+step[k])
		}
		out = append(out, strings.Join(parts, ", "))
	}
	return out
}

// isProviderRefusal reports whether the provider stopped the turn itself,
// rather than the agent failing at its task. The loop can ask again; nothing
// about the repository or the plan has to change first.
func isProviderRefusal(err error) bool {
	return errors.Is(err, core.ErrProviderRefusal)
}
