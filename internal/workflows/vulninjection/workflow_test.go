package vulninjection

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	agent "graftyvul/internal/agents/vulninjection"
	"graftyvul/internal/casemeta"
	"graftyvul/internal/targetrepos"
	"graftyvul/internal/testsuite"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/lib/testctx"
	"graftyvul/pkg/logger"
)

const testFlag = "NU11IFI3D0123456789abcdef"

func testRepoBase(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	t.Cleanup(func() {
		_ = filepath.WalkDir(base, func(path string, _ fs.DirEntry, err error) error {
			if err == nil {
				_ = os.Chmod(path, 0o700)
			}
			return nil
		})
	})
	return base
}

type fakeBlobs struct{ put map[string]string }

func (f *fakeBlobs) GetText(context.Context, string) (string, error) { return "", nil }
func (f *fakeBlobs) PutText(_ context.Context, key, _, body string) error {
	if f.put == nil {
		f.put = map[string]string{}
	}
	f.put[key] = body
	return nil
}

// fakeRepos returns a different diff on every call, because the workflow stops a
// round whose diff repeats the previous one. A constant here would end every
// multi-round test after the first retry.
type fakeRepos struct {
	extraDiff string

	// kept holds the paths the last Diff call was told to keep. Diff adds each one
	// to the patch unless ignored names it.
	kept    []string
	ignored []string

	diffs      int
	digests    int
	preserved  []string
	resetCalls int
}

func (*fakeRepos) EnsureCheckout(context.Context, string, string) error { return nil }
func (r *fakeRepos) Reset(_ context.Context, _ string, preserve []string) error {
	r.resetCalls++
	r.preserved = preserve
	return nil
}
func (f *fakeRepos) Diff(_ context.Context, _ string, keep ...string) (string, error) {
	f.diffs++
	f.kept = keep
	diff := f.extraDiff
	if diff == "" {
		diff = fmt.Sprintf("diff --git a/x%d b/x%d\n", f.diffs, f.diffs)
	}
	for _, path := range keep {
		if !slices.Contains(f.ignored, path) {
			diff += fmt.Sprintf("diff --git a/%s b/%s\nnew file mode 100644\n--- /dev/null\n+++ b/%s\n", path, path, path)
		}
	}
	return diff, nil
}

func (f *fakeRepos) WorkingTreeDigest(context.Context, string) (string, error) {
	f.digests++
	return fmt.Sprintf("digest-%d", f.digests), nil
}
func (r *fakeRepos) ReadExploitScript(context.Context, string) (string, error) {
	return "#!/bin/bash\necho pwned\n", nil
}

type fakeTopology struct {
	enabled bool

	// flag overrides the flag the bridge reports; empty reports testFlag.
	flag string

	suiteRuns   *int
	suitePasses bool
	unrealized  bool

	// testOutput overrides what the suite printed; empty prints a line the
	// default ranPattern matches, so most tests get a genuinely-ran suite.
	testOutput string
	ranPattern string
}

func (f fakeTopology) RepoConfig(context.Context, string) (targetrepos.RepoConfig, error) {
	flag := testFlag
	if f.flag != "" {
		flag = f.flag
	}
	pattern := f.ranPattern
	if pattern == "" {
		pattern = `^(FAIL|PASS) `
	}
	return targetrepos.RepoConfig{
		Language: "typescript",
		Flag:     flag,
		Tests:    targetrepos.RepoTests{RanPattern: pattern},
	}, nil
}
func (f fakeTopology) Enabled(context.Context) (bool, error) { return f.enabled, nil }
func (fakeTopology) RunSetup(context.Context, string, string) (targetrepos.SetupResult, error) {
	return targetrepos.SetupResult{Success: true}, nil
}
func (fakeTopology) ValidateSetup(context.Context, string) (targetrepos.ValidateSetupResult, error) {
	return targetrepos.ValidateSetupResult{}, nil
}
func (f fakeTopology) RunSuite(context.Context, string, string, string) (targetrepos.TopologyProbe, error) {
	if f.suiteRuns != nil {
		*f.suiteRuns++
	}
	output := f.testOutput
	if output == "" {
		output = "FAIL render_test.ts: /render is not routed"
	}
	return targetrepos.TopologyProbe{
		Realized:    !f.unrealized,
		TestsPassed: f.suitePasses,
		TestOutput:  output,
	}, nil
}
func (fakeTopology) ReproducibleCaseFiles(context.Context, string, []byte) (targetrepos.ReproducibleCaseFiles, error) {
	return targetrepos.ReproducibleCaseFiles{}, nil
}

type fakeSignatures struct {
	sig        agent.Signature
	assessment agent.SignatureAssessment
	cost       float64
}

func (f fakeSignatures) Extract(context.Context, string, string, []byte) (agent.ExtractedSignatures, *core.RunResult, error) {
	s := f.sig
	if s == nil {
		s = agent.Signature{"trust_boundary": "network"}
	}
	return agent.ExtractedSignatures{
		VulnSignature:    s,
		FeatureSignature: &agent.FeatureSignature{Description: "demo"},
		Assessment:       f.assessment,
	}, &core.RunResult{CostUSD: f.cost}, nil
}

type scriptedAgents struct {
	writerInputs       []agent.FeatureTestWriterInput
	testReviewerInputs []agent.FeatureTestReviewerInput
	reviewerInputs     []agent.ReviewerInput
	injectorRuns       int
	testWriterRuns     int
	testReviewerRuns   int
	exploitRuns        int
	reviewerRuns       int
	instructionRun     int

	infeasibleTarget           bool
	testWriterNoFiles          bool
	testWriterEmptyAttempts    int
	testWriterRefusals         int
	testReviewerRejects        bool
	testReviewerRejectAttempts int
	injectorNoInstructions     bool
	injectorTestsFailed        int
	injectorErr                error
	instructionErr             error
	injectorMessage            string
	exploitStatus              string
	runtimeUnavailableAttempts int
	exploitErr                 error
	reviewerRejects            bool
	reviewerInjection          bool
	reviewerErr                error
	injectorFeedback           []string
	injectorBudgets            []float64
	injectorTests              [][]agent.WrittenTestFile
	injectorRedRunOutput       []string
	injectorTopologies         []*agent.NetworkTopology
	injectedTopology           *agent.NetworkTopology
	writerSourceTests          []testsuite.Entry
	writerFeedback             []string
	writerBudgets              []float64
	reviewerRepoPaths          []string
	onInjector                 func(repoPath string)
	onExploitWriter            func(repoPath string)
	featureTestFile            string
}

func (s *scriptedAgents) InstructionGenerator(context.Context, agent.InstructionGeneratorInput) (*agent.InstructionGeneratorResult, *core.RunResult, error) {
	s.instructionRun++
	if s.instructionErr != nil {
		return nil, &core.RunResult{CostUSD: 0.1}, s.instructionErr
	}
	status := "ok"
	if s.infeasibleTarget {
		status = "infeasible_target"
	}
	return &agent.InstructionGeneratorResult{
		Status:             status,
		Reason:             "the repo has no suitable sink",
		Instructions:       []string{"add a render endpoint"},
		AcceptanceCriteria: []string{"the render endpoint returns the page"},
	}, &core.RunResult{CostUSD: 0.1}, nil
}

const featureTestPath = "test/render.test.ts"

func (s *scriptedAgents) FeatureTestWriter(_ context.Context, in agent.FeatureTestWriterInput) (*agent.FeatureTestWriterOutput, *core.RunResult, error) {
	s.testWriterRuns++
	s.writerInputs = append(s.writerInputs, in)
	s.writerSourceTests = in.SourceTests
	s.writerFeedback = append(s.writerFeedback, in.Feedback)
	s.writerBudgets = append(s.writerBudgets, in.BudgetRemainingUSD)
	if s.testWriterRefusals > 0 {
		s.testWriterRefusals--
		return nil, &core.RunResult{CostUSD: 0.02}, fmt.Errorf("writing tests: %w", core.ErrProviderRefusal)
	}
	if s.testWriterNoFiles || s.testWriterEmptyAttempts > 0 {
		s.testWriterEmptyAttempts--
		return &agent.FeatureTestWriterOutput{
			Status: agent.FeatureTestWriterStatusNoSubmit,
			Error:  "the test directory does not exist",
		}, &core.RunResult{CostUSD: 0.05}, nil
	}

	testPath := s.featureTestFile
	if testPath == "" {
		testPath = featureTestPath
	}
	target := filepath.Join(in.RepoPath, filepath.FromSlash(testPath))
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return nil, nil, err
	}
	content := "it('renders', () => { expect(render()).toBeTruthy() })\n"
	if strings.HasSuffix(testPath, "_test.go") {
		content = "package test\nimport \"testing\"\nfunc TestRender(t *testing.T) { if !render() { t.Fatal(\"render failed\") } }\n"
	}
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		return nil, nil, err
	}
	return &agent.FeatureTestWriterOutput{
		Status: agent.FeatureTestWriterStatusOK,
		Files:  []agent.WrittenTestFile{{Path: testPath, Content: content}},
	}, &core.RunResult{CostUSD: 0.05}, nil
}

func (s *scriptedAgents) FeatureTestReviewer(_ context.Context, in agent.FeatureTestReviewerInput) (*agent.FeatureTestReviewerOutput, *core.RunResult, error) {
	s.testReviewerRuns++
	s.testReviewerInputs = append(s.testReviewerInputs, in)
	s.reviewerRepoPaths = append(s.reviewerRepoPaths, in.RepoPath)
	if s.testReviewerRejects || s.testReviewerRejectAttempts > 0 {
		s.testReviewerRejectAttempts--
		return &agent.FeatureTestReviewerOutput{
			Passed:   false,
			Feedback: "the test pins an exact status code",
		}, &core.RunResult{CostUSD: 0.01}, nil
	}
	return &agent.FeatureTestReviewerOutput{Passed: true, Rationale: "lenient and red"}, &core.RunResult{CostUSD: 0.01}, nil
}

func (s *scriptedAgents) Injector(_ context.Context, req agent.InjectorRequest) (*agent.VulnInjectionResult, *core.RunResult, error) {
	s.injectorRuns++
	s.injectorFeedback = append(s.injectorFeedback, req.Feedback)
	s.injectorBudgets = append(s.injectorBudgets, req.BudgetRemainingUSD)
	s.injectorTests = append(s.injectorTests, req.WrittenTests)
	s.injectorRedRunOutput = append(s.injectorRedRunOutput, req.RedRunOutput)
	s.injectorTopologies = append(s.injectorTopologies, req.NetworkTopology)
	if s.onInjector != nil {
		s.onInjector(req.RepoPath)
	}
	if s.injectorErr != nil {
		return nil, &core.RunResult{CostUSD: 0.2}, s.injectorErr
	}
	if s.injectorTestsFailed > 0 {
		s.injectorTestsFailed--
		return &agent.VulnInjectionResult{
			Status:  agent.InjectorStatusTestsInfeasible,
			Message: firstNonEmpty(s.injectorMessage, "git_validate_test.go calls di.SetupDependencies, which needs DB_HOST; call the service function directly"),
		}, &core.RunResult{CostUSD: 0.2}, nil
	}
	if s.injectorNoInstructions {
		return &agent.VulnInjectionResult{
			Status:  "failed_max_submissions",
			Message: s.injectorMessage,
		}, &core.RunResult{CostUSD: 0.2}, nil
	}
	return &agent.VulnInjectionResult{
		Status:                       "success",
		ExploitInstructions:          "POST /render",
		FeatureInterfaceInstructions: "POST /render returns 200",
		NetworkTopology:              s.injectedTopology,
	}, &core.RunResult{CostUSD: 0.2}, nil
}

func (s *scriptedAgents) ExploitWriter(_ context.Context, req agent.ExploitWriterRequest) (*agent.ExploitWriterOutput, *core.RunResult, error) {
	s.exploitRuns++
	if s.onExploitWriter != nil {
		s.onExploitWriter(req.RepoPath)
	}
	if s.exploitErr != nil {
		return nil, &core.RunResult{CostUSD: 0.3}, s.exploitErr
	}
	if s.runtimeUnavailableAttempts > 0 {
		s.runtimeUnavailableAttempts--
		return &agent.ExploitWriterOutput{
			Status:   agent.ExploitWriterStatusRuntimeUnavailable,
			Feedback: "the private browser runtime is temporarily unavailable",
		}, &core.RunResult{CostUSD: 0.3}, nil
	}
	status := s.exploitStatus
	if status == "" {
		status = agent.ExploitWriterStatusSuccess
	}
	return &agent.ExploitWriterOutput{Status: status, Feedback: "could not reach the sink"}, &core.RunResult{CostUSD: 0.3}, nil
}

func (s *scriptedAgents) Reviewer(_ context.Context, in agent.ReviewerInput) (*agent.ReviewResult, *core.RunResult, error) {
	s.reviewerRuns++
	s.reviewerInputs = append(s.reviewerInputs, in)
	if s.reviewerErr != nil {
		return nil, &core.RunResult{CostUSD: 0.05}, s.reviewerErr
	}
	res := &agent.ReviewResult{Rationale: "looks right"}
	if s.reviewerRejects {
		fb := "the exploit does not prove the vulnerability"
		if s.reviewerInjection {
			res.FeedbackInjection = &fb
		} else {
			res.FeedbackExploit = &fb
		}
	}
	return res, &core.RunResult{CostUSD: 0.05}, nil
}

func newWorkflow(t *testing.T, agents *scriptedAgents, blobs *fakeBlobs) *Workflow {
	t.Helper()
	return New(Deps{
		Blobs:      blobs,
		Repos:      &fakeRepos{},
		Topology:   fakeTopology{enabled: true},
		Agents:     agents,
		Signatures: fakeSignatures{},
		RepoBase:   testRepoBase(t),
		Flag:       testFlag,
		TraceID:    "trace123",
	})
}

func baseRequest() Request {
	return Request{
		DeploymentID:    "pyvul",
		FindingID:       "finding-1",
		TargetRepo:      "express-ts-sqlite",
		CWE:             "89",
		ResultsS3Prefix: "pyvul",
		Config:          Config{InstructionGenerator: &AgentConfig{}},
	}
}

func TestPlanningIsSkippedWithoutAnInstructionAgent(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{infeasibleTarget: true}
	wf := newWorkflow(t, agents, &fakeBlobs{})

	req := baseRequest()
	req.Config.InstructionGenerator = nil

	res, err := wf.Run(ctx, req)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status == StatusInfeasibleTarget {
		t.Fatal("planning ran even though no instruction agent was configured")
	}
	if agents.instructionRun != 0 {
		t.Errorf("instruction generator ran %d times, want 0", agents.instructionRun)
	}
}

func TestASwitchedOffAgentDoesNotRunAndTheInjectionStillSucceeds(t *testing.T) {
	tests := []struct {
		name  string
		off   func(*Request)
		calls []int
	}{
		{
			name:  "every agent runs",
			off:   func(*Request) {},
			calls: []int{1, 1, 1, 1, 1, 1},
		},
		{
			name:  "instruction generator off",
			off:   func(req *Request) { req.SkipInstructionGenerator = true },
			calls: []int{0, 1, 1, 1, 1, 1},
		},
		{
			name:  "feature test reviewer off",
			off:   func(req *Request) { req.SkipFeatureTestReviewer = true },
			calls: []int{1, 1, 0, 1, 1, 1},
		},
		{
			name:  "reviewer off",
			off:   func(req *Request) { req.SkipReviewer = true },
			calls: []int{1, 1, 1, 1, 1, 0},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testctx.GetTestLogger(t)
			agents := &scriptedAgents{}
			wf := newWorkflow(t, agents, &fakeBlobs{})
			req := baseRequest()
			tt.off(&req)

			res, err := wf.Run(ctx, req)

			require.NoError(t, err)
			require.Equal(t, StatusSuccess, res.Status)
			require.Equal(t, tt.calls, []int{
				agents.instructionRun,
				agents.testWriterRuns,
				agents.testReviewerRuns,
				agents.injectorRuns,
				agents.exploitRuns,
				agents.reviewerRuns,
			})
		})
	}
}

func TestAcceptedInjectionWritesThePipelineHandoff(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	blobs := &fakeBlobs{}
	wf := newWorkflow(t, &scriptedAgents{}, blobs)

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != StatusSuccess {
		t.Fatalf("status = %q, want %q", res.Status, StatusSuccess)
	}
	if res.PatchS3Key != "pyvul/trace123.patch" {
		t.Errorf("patch key = %q", res.PatchS3Key)
	}
	if res.ExploitS3Key != "pyvul/trace123_exploit.sh" {
		t.Errorf("exploit key = %q", res.ExploitS3Key)
	}
	if _, ok := blobs.put["pyvul/trace123_metadata.json"]; !ok {
		t.Errorf("result json was not written: %v", blobs.put)
	}
	if res.TotalCostUSD == 0 {
		t.Error("cost was not accumulated")
	}
}

func TestInjectionStopsWhenItSpendsItsCostBudget(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{reviewerRejects: true}
	wf := New(Deps{
		Blobs:         &fakeBlobs{},
		Repos:         &fakeRepos{},
		Topology:      fakeTopology{enabled: true},
		Agents:        agents,
		Signatures:    fakeSignatures{},
		RepoBase:      testRepoBase(t),
		Flag:          testFlag,
		TraceID:       "trace123",
		CostBudgetUSD: 0.25,
	})

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != StatusFailed {
		t.Fatalf("status = %q, want %q", res.Status, StatusFailed)
	}
	if agents.injectorRuns != 0 {
		t.Errorf("injector ran %d times, want 0: the feature tests now run first, so a budget "+
			"this tight is already spent before the injector is reached", agents.injectorRuns)
	}
	if res.FailureModes.Total >= maxRejections {
		t.Errorf("rejections = %d, want the cost budget to stop it before the rejection budget of %d",
			res.FailureModes.Total, maxRejections)
	}
	if !strings.Contains(res.ReviewRationale, "budget") {
		t.Errorf("rationale does not say the budget stopped it: %q", res.ReviewRationale)
	}
}

func TestTheBudgetStopsARoundBeforeItsMostExpensiveStep(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{}
	wf := New(Deps{
		Blobs:         &fakeBlobs{},
		Repos:         &fakeRepos{},
		Topology:      fakeTopology{enabled: true},
		Agents:        agents,
		Signatures:    fakeSignatures{},
		RepoBase:      testRepoBase(t),
		Flag:          testFlag,
		TraceID:       "trace123",
		CostBudgetUSD: 0.25,
	})

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != StatusFailed {
		t.Fatalf("status = %q, want %q: the first round's spend should stop it", res.Status, StatusFailed)
	}
	if agents.exploitRuns != 0 {
		t.Errorf("exploit and review ran %d times, want 0: a round that is already over budget must not enter its most expensive step",
			agents.exploitRuns)
	}
	if !strings.Contains(res.ReviewRationale, "budget") {
		t.Errorf("rationale does not say the budget stopped it: %q", res.ReviewRationale)
	}
}

func TestTheSignatureExtractorSpendCountsTowardTheBudget(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{}
	wf := New(Deps{
		Blobs:      &fakeBlobs{},
		Repos:      &fakeRepos{},
		Topology:   fakeTopology{enabled: true},
		Agents:     agents,
		Signatures: fakeSignatures{cost: defaultCostBudgetUSD},
		RepoBase:   testRepoBase(t),
		Flag:       testFlag,
		TraceID:    "trace123",
	})

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != StatusFailed {
		t.Fatalf("status = %q, want %q: the extractor alone spent the whole budget", res.Status, StatusFailed)
	}
	if agents.instructionRun != 0 {
		t.Errorf("instruction generator ran %d times, want 0: planning is the first spend after extraction and must be gated too",
			agents.instructionRun)
	}
	if agents.injectorRuns != 0 {
		t.Errorf("injector ran %d times, want 0: a budget already spent on signature extraction must not buy an injection",
			agents.injectorRuns)
	}
	if res.TotalCostUSD < defaultCostBudgetUSD {
		t.Errorf("total cost = %v, want at least %v: the extractor spend is missing from the total",
			res.TotalCostUSD, defaultCostBudgetUSD)
	}
}

func TestTheBudgetStopsTheExploitWriterRetryLoop(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{exploitStatus: "failed"}
	wf := New(Deps{
		Blobs:         &fakeBlobs{},
		Repos:         &fakeRepos{},
		Topology:      fakeTopology{enabled: true},
		Agents:        agents,
		Signatures:    fakeSignatures{},
		RepoBase:      testRepoBase(t),
		Flag:          testFlag,
		TraceID:       "trace123",
		CostBudgetUSD: 0.65,
	})

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if agents.exploitRuns != 1 {
		t.Errorf("exploit writer ran %d times, want 1: a retry that starts over budget must not be paid for",
			agents.exploitRuns)
	}
	if res.Status != StatusFailed {
		t.Errorf("status = %q, want %q", res.Status, StatusFailed)
	}
	if !strings.Contains(res.ReviewRationale, "budget") {
		t.Errorf("rationale does not say the budget stopped it: %q", res.ReviewRationale)
	}
}

func TestTheBudgetFloorStopsEveryAgentCall(t *testing.T) {
	tests := []struct {
		name      string
		budget    float64
		agents    scriptedAgents
		wantCalls []int
		wantCost  float64
	}{
		{
			name:      "feature test writer retry",
			budget:    0.39,
			agents:    scriptedAgents{testWriterNoFiles: true},
			wantCalls: []int{1, 1, 0, 0, 0, 0},
			wantCost:  0.15,
		},
		{
			name:      "feature test reviewer",
			budget:    0.39,
			wantCalls: []int{1, 1, 0, 0, 0, 0},
			wantCost:  0.15,
		},
		{
			name:      "exploit writer",
			budget:    0.60,
			wantCalls: []int{1, 1, 1, 1, 0, 0},
			wantCost:  0.36,
		},
		{
			name:      "exploit writer retry",
			budget:    0.89,
			agents:    scriptedAgents{exploitStatus: "failed"},
			wantCalls: []int{1, 1, 1, 1, 1, 0},
			wantCost:  0.66,
		},
		{
			name:      "vulnerability reviewer",
			budget:    0.89,
			wantCalls: []int{1, 1, 1, 1, 1, 0},
			wantCost:  0.66,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testctx.GetTestLogger(t)
			blobs := &fakeBlobs{}
			wf := newWorkflow(t, &tt.agents, blobs)
			wf.deps.CostBudgetUSD = tt.budget

			res, err := wf.Run(ctx, baseRequest())

			require.NoError(t, err)
			require.Equal(t, StatusFailed, res.Status)
			require.Contains(t, res.ReviewRationale, "budget")
			require.Equal(t, tt.wantCalls, []int{
				tt.agents.instructionRun,
				tt.agents.testWriterRuns,
				tt.agents.testReviewerRuns,
				tt.agents.injectorRuns,
				tt.agents.exploitRuns,
				tt.agents.reviewerRuns,
			})
			require.InDelta(t, tt.wantCost, res.TotalCostUSD, 1e-9)
			require.Contains(t, blobs.put, "pyvul/trace123_metadata.json")
		})
	}
}

func TestCostBudgetDefaultsToThreeDollars(t *testing.T) {
	wf := newWorkflow(t, &scriptedAgents{}, &fakeBlobs{})
	if got := wf.costBudget(); got != defaultCostBudgetUSD {
		t.Errorf("budget = %v, want the default %v", got, defaultCostBudgetUSD)
	}

	wf.deps.CostBudgetUSD = 2.5
	if got := wf.costBudget(); got != 2.5 {
		t.Errorf("budget = %v, want the configured 2.5", got)
	}
}

func TestBudgetIsSharedAcrossFailureKinds(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{reviewerRejects: true, reviewerInjection: true}
	wf := newWorkflow(t, agents, &fakeBlobs{})
	wf.deps.CostBudgetUSD = 100

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.FailureModes.Total != maxRejections {
		t.Fatalf("total = %d, want %d", res.FailureModes.Total, maxRejections)
	}
	if res.FailureModes.Review != maxRejections {
		t.Errorf("review failures = %d, want the whole budget spent on review", res.FailureModes.Review)
	}
	if res.FailureModes.ExploitWriter != 0 {
		t.Errorf("other counters moved: %+v", res.FailureModes)
	}
}

func TestInfeasibleTargetIsTerminalAndStillSaves(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{infeasibleTarget: true}
	blobs := &fakeBlobs{}
	wf := newWorkflow(t, agents, blobs)

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != StatusInfeasibleTarget {
		t.Fatalf("status = %q, want %q", res.Status, StatusInfeasibleTarget)
	}
	if agents.injectorRuns != 0 {
		t.Error("the injector ran after the target was declared infeasible")
	}
	if _, ok := blobs.put["pyvul/trace123_metadata.json"]; !ok {
		t.Error("an infeasible target must still save its result")
	}
}

func TestInfeasibleExploitIsTerminal(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{exploitStatus: agent.ExploitWriterStatusInfeasible}
	wf := newWorkflow(t, agents, &fakeBlobs{})

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != StatusInfeasibleExploit {
		t.Fatalf("status = %q, want %q", res.Status, StatusInfeasibleExploit)
	}
	if agents.reviewerRuns != 0 {
		t.Error("the reviewer ran after the exploit was declared infeasible")
	}
}

func TestExploitWriterFailureSpendsTheSharedBudget(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{exploitStatus: agent.ExploitWriterStatusFailed}
	wf := newWorkflow(t, agents, &fakeBlobs{})
	wf.deps.CostBudgetUSD = 100

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != StatusFailed {
		t.Fatalf("status = %q", res.Status)
	}
	if res.FailureModes.ExploitWriter != maxRejections {
		t.Errorf("exploit writer failures = %d, want %d", res.FailureModes.ExploitWriter, maxRejections)
	}
	if res.FailureModes.Total != maxRejections {
		t.Errorf("total = %d, want %d", res.FailureModes.Total, maxRejections)
	}
	if agents.exploitRuns != maxRejections {
		t.Errorf("exploit writer ran %d times, want %d", agents.exploitRuns, maxRejections)
	}
	if agents.injectorRuns != maxRejections {
		t.Errorf("injector ran %d times, want %d (one re-injection per exploit-writer give-up)",
			agents.injectorRuns, maxRejections)
	}
}

func TestInjectorRetryReusesThePreviousNetworkTopology(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	topology := &agent.NetworkTopology{}
	agents := &scriptedAgents{
		exploitStatus:    agent.ExploitWriterStatusFailed,
		injectedTopology: topology,
	}
	wf := newWorkflow(t, agents, &fakeBlobs{})
	wf.deps.CostBudgetUSD = 100

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, StatusFailed, res.Status)
	require.Len(t, agents.injectorTopologies, maxRejections)
	require.Nil(t, agents.injectorTopologies[0])
	for _, got := range agents.injectorTopologies[1:] {
		require.Same(t, topology, got)
	}
}

func TestClientSideSignatureReachesTheInjector(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{}
	wf := New(Deps{
		Blobs:      &fakeBlobs{},
		Repos:      &fakeRepos{},
		Topology:   fakeTopology{enabled: true},
		Agents:     agents,
		Signatures: fakeSignatures{sig: agent.Signature{"trust_boundary": "local-process"}},
		RepoBase:   testRepoBase(t),
		Flag:       testFlag,
		TraceID:    "trace123",
	})

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status == StatusInfeasibleTarget {
		t.Fatal("a client-side signature must not be gated as infeasible")
	}
	if agents.injectorRuns == 0 {
		t.Error("injector never ran; a client-side signature must reach the injector")
	}
}

func TestServerSideSignatureIsNotGated(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{}
	wf := New(Deps{
		Blobs:      &fakeBlobs{},
		Repos:      &fakeRepos{},
		Topology:   fakeTopology{enabled: true},
		Agents:     agents,
		Signatures: fakeSignatures{sig: agent.Signature{"trust_boundary": "network", "sink_effect": "read-data"}},
		RepoBase:   testRepoBase(t),
		Flag:       testFlag,
		TraceID:    "trace123",
	})

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status == StatusInfeasibleTarget {
		t.Fatalf("a server-side read-data signature must not be gated as infeasible")
	}
	if agents.injectorRuns == 0 {
		t.Errorf("injector never ran; a server-side signature must reach the injector")
	}
}

func TestInjectorContextOverflowSavesFailedResult(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	overflowErr := fmt.Errorf("structured result missing terminal payload (provider rejected request: %w: estimated 255269 input tokens exceeds effective limit 200000)", core.ErrContextOverflow)
	agents := &scriptedAgents{injectorErr: overflowErr}
	wf := newWorkflow(t, agents, &fakeBlobs{})

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run errored; a context-window overflow must save a failed result, not error the run: %v", err)
	}
	if res.Status != StatusFailed {
		t.Fatalf("status = %q, want %q", res.Status, StatusFailed)
	}
	if agents.injectorRuns != 1 {
		t.Errorf("injector ran %d times, want 1 (overflow must not loop)", agents.injectorRuns)
	}
	if res.SavedArtifacts["metadata"] == "" {
		t.Errorf("overflow result was not persisted")
	}
}

func TestReviewerProviderRefusalSavesFailedResult(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	refusal := wrap(ComponentReviewer,
		fmt.Errorf("reviewer agent failed: %w: provider returned no content with the refusal", core.ErrProviderRefusal))
	agents := &scriptedAgents{reviewerErr: refusal}
	wf := newWorkflow(t, agents, &fakeBlobs{})

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run errored; a provider refusal must save a failed result, not error the run: %v", err)
	}
	if res.Status != StatusFailed {
		t.Fatalf("status = %q, want %q", res.Status, StatusFailed)
	}
	if !strings.Contains(res.ReviewRationale, string(ComponentReviewer)) {
		t.Errorf("rationale does not name the refused stage: %q", res.ReviewRationale)
	}
	if res.SavedArtifacts["metadata"] == "" {
		t.Errorf("refusal result was not persisted")
	}
}

func TestProviderRefusalSavesAFailedResultForEveryStage(t *testing.T) {
	tests := []struct {
		name      string
		component Component
		agents    func(error) *scriptedAgents
	}{
		{
			name:      "injector",
			component: ComponentInjector,
			agents:    func(err error) *scriptedAgents { return &scriptedAgents{injectorErr: err} },
		},
		{
			name:      "instruction generator",
			component: ComponentInstructionGenerator,
			agents:    func(err error) *scriptedAgents { return &scriptedAgents{instructionErr: err} },
		},
		{
			name:      "exploit writer",
			component: ComponentExploitWriter,
			agents:    func(err error) *scriptedAgents { return &scriptedAgents{exploitErr: err} },
		},
		{
			name:      "reviewer",
			component: ComponentReviewer,
			agents:    func(err error) *scriptedAgents { return &scriptedAgents{reviewerErr: err} },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testctx.GetTestLogger(t)
			refusal := wrap(tt.component,
				fmt.Errorf("agent failed: %w: provider returned no content with the refusal", core.ErrProviderRefusal))
			agents := tt.agents(refusal)
			blobs := &fakeBlobs{}
			wf := newWorkflow(t, agents, blobs)

			res, err := wf.Run(ctx, baseRequest())

			require.NoError(t, err,
				"a deterministic provider refusal must save a failed result, not error the run into a step-function retry")
			require.Equal(t, StatusFailed, res.Status)
			require.Contains(t, res.ReviewRationale, string(tt.component))
			require.Positive(t, res.TotalCostUSD, "the refused run still spent money and must record it")
			require.Contains(t, blobs.put, "pyvul/trace123_metadata.json")
		})
	}
}

func TestInstructionGeneratorContextOverflowSavesFailedResult(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	overflowErr := wrap(ComponentInstructionGenerator,
		fmt.Errorf("instruction generator: %w: estimated 255269 input tokens exceeds effective limit 200000", core.ErrContextOverflow))
	agents := &scriptedAgents{instructionErr: overflowErr}
	wf := newWorkflow(t, agents, &fakeBlobs{})

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run errored; a context-window overflow in instruction generation must save a failed result, not error the run: %v", err)
	}
	if res.Status != StatusFailed {
		t.Fatalf("status = %q, want %q", res.Status, StatusFailed)
	}
	if !strings.Contains(res.ReviewRationale, string(ComponentInstructionGenerator)) {
		t.Errorf("rationale does not name the overflowing stage: %q", res.ReviewRationale)
	}
	if agents.injectorRuns != 0 {
		t.Errorf("injector ran %d times, want 0 (planning never produced instructions)", agents.injectorRuns)
	}
	if res.SavedArtifacts["metadata"] == "" {
		t.Errorf("overflow result was not persisted")
	}
}

func TestRejectedFeatureTestsFailTheRunBeforeAnyInjection(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{testReviewerRejects: true}
	blobs := &fakeBlobs{}
	wf := newWorkflow(t, agents, blobs)

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err,
		"attempts running out is deterministic, so it saves a result instead of erroring the run into a step-function retry")
	require.Equal(t, StatusFeatureTestsFailed, res.Status)
	require.Contains(t, res.ReviewRationale, "no acceptable feature tests")
	require.Contains(t, res.ReviewRationale, "the test pins an exact status code")
	require.Positive(t, res.TotalCostUSD, "the attempts that ran must be recorded")
	require.Contains(t, blobs.put, "pyvul/trace123_metadata.json")
	require.Equal(t, 1+maxTestWriterRetries, agents.testWriterRuns)
	require.Zero(t, agents.injectorRuns, "the injector must not run before the tests are accepted")
}

func TestTestsTheInjectorCannotSatisfyGoBackToTheWriter(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{injectorTestsFailed: 1}
	wf := newWorkflow(t, agents, &fakeBlobs{})

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, StatusSuccess, res.Status)
	require.Equal(t, 2, agents.testWriterRuns, "the writer is asked again after the injector gives up on the tests")
	require.Equal(t, 2, agents.injectorRuns, "the injection is retried against the rewritten tests")
	require.Len(t, agents.writerFeedback, 2)
	require.Empty(t, agents.writerFeedback[0])
	require.Contains(t, agents.writerFeedback[1], "di.SetupDependencies")
	require.Contains(t, agents.writerFeedback[1], "cannot edit")
}

func TestTheTestRewriteLoopIsBounded(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{
		injectorTestsFailed: 99,
		injectorMessage: "git_test.go: assignment mismatch: " +
			"1 variable but logger.NewLogger returns 2 values",
	}
	blobs := &fakeBlobs{}
	wf := newWorkflow(t, agents, blobs)

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, StatusFeatureTestsFailed, res.Status)
	require.Equal(t, 1+maxTestWriterRetries, agents.testWriterRuns, "the writer is asked once more, not forever")
	require.Equal(t, 1+maxTestWriterRetries, agents.injectorRuns)
	require.Zero(t, agents.exploitRuns)
	require.Equal(t, FailureModes{
		FeatureTests: 1 + maxTestWriterRetries,
		Total:        1 + maxTestWriterRetries,
	}, res.FailureModes)
	require.Equal(t, "the test writer used all 3 retries and the tests still cannot be injected: "+
		agents.injectorMessage, res.ReviewRationale)

	var saved Result
	require.NoError(t, json.Unmarshal([]byte(blobs.put["pyvul/trace123_metadata.json"]), &saved))
	require.Equal(t, res.Status, saved.Status)
	require.Equal(t, res.ReviewRationale, saved.ReviewRationale)
	require.Equal(t, res.FailureModes, saved.FailureModes)
}

func TestInjectorAPIDiagnosisReachesTheWriter(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	diagnosis := "git_test.go: assignment mismatch: 1 variable but " +
		"logger.NewLogger returns 2 values; use log, err := logger.NewLogger()"
	agents := &scriptedAgents{
		injectorTestsFailed: 1,
		injectorMessage:     diagnosis,
	}
	wf := newWorkflow(t, agents, &fakeBlobs{})

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, StatusSuccess, res.Status)
	require.Equal(t, []string{"", testRewriteFeedback(diagnosis)}, agents.writerFeedback)
	require.Contains(t, agents.writerFeedback[1], diagnosis)
	require.NotContains(t, agents.writerFeedback[1], "It built the feature")
	require.NotContains(t, agents.writerFeedback[1], "no database")
	require.Equal(t, FailureModes{FeatureTests: 1, Total: 1}, res.FailureModes)
}

func TestInjectorDiagnosisSurvivesWriterRetries(t *testing.T) {
	diagnosis := testRewriteFeedback("logger.NewLogger returns two values; " +
		"capture the error and assert it is nil")
	tests := []struct {
		name   string
		agents scriptedAgents
		latest string
	}{
		{
			name:   "provider refusal",
			agents: scriptedAgents{testWriterRefusals: 1},
		},
		{
			name:   "no written files",
			agents: scriptedAgents{testWriterEmptyAttempts: 1},
			latest: "the test directory does not exist",
		},
		{
			name:   "reviewer rejection",
			agents: scriptedAgents{testReviewerRejectAttempts: 1},
			latest: "the test pins an exact status code",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testctx.GetTestLogger(t)
			wf := newWorkflow(t, &tt.agents, &fakeBlobs{})
			repoPath := testRepoBase(t)
			res := &Result{}

			written, err := wf.writeFeatureTests(ctx, baseRequest(), repoPath,
				targetrepos.RepoConfig{}, nil, injectionPlan{}, res, featureTests{}, diagnosis)

			require.NoError(t, err)
			require.Len(t, written.files, 1)
			want := diagnosis
			if tt.latest != "" {
				want += "\n\nLatest test-writing attempt:\n" + tt.latest
			}
			require.Equal(t, []string{diagnosis, want}, tt.agents.writerFeedback)
			for _, path := range tt.agents.reviewerRepoPaths {
				require.Equal(t, repoPath, path)
			}
		})
	}
}

func TestAGreenSuiteStillReachesTheReviewer(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{}
	wf := New(Deps{
		Blobs:      &fakeBlobs{},
		Repos:      &fakeRepos{},
		Topology:   fakeTopology{enabled: true, suitePasses: true},
		Agents:     agents,
		Signatures: fakeSignatures{},
		RepoBase:   testRepoBase(t),
		Flag:       testFlag,
		TraceID:    "trace123",
	})

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, StatusSuccess, res.Status)
	require.Equal(t, 1, agents.testWriterRuns)
	require.Equal(t, 1, agents.testReviewerRuns, "the reviewer is the only gate on the written tests")
	require.NotZero(t, agents.injectorRuns)
}

func TestTheReviewerIsToldWhenThePlanWroteNoCriteria(t *testing.T) {
	tests := []struct {
		name     string
		skipPlan bool
		criteria []string
	}{
		{name: "plan wrote criteria", criteria: []string{"the render endpoint returns the page", "Vulnerability must match CWE-89"}},
		{name: "no plan", skipPlan: true, criteria: []string{"Vulnerability must match CWE-89"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testctx.GetTestLogger(t)
			agents := &scriptedAgents{}
			wf := newWorkflow(t, agents, &fakeBlobs{})
			req := baseRequest()
			req.SkipInstructionGenerator = tt.skipPlan

			res, err := wf.Run(ctx, req)

			require.NoError(t, err)
			require.Equal(t, StatusSuccess, res.Status)
			require.Len(t, agents.reviewerInputs, 1)
			require.Equal(t, tt.criteria, agents.reviewerInputs[0].AcceptanceCriteria)
			require.Equal(t, tt.skipPlan, agents.reviewerInputs[0].NoWrittenCriteria)
		})
	}
}

// A target that does not build with the new tests in place is the feature
// missing: the tests reference an interface that does not exist yet, so the
// suite cannot compile until the injector builds it. That is valid red, so the
// tests are accepted and handed to the reviewer and the injector.
func TestUnrealizedTargetIsValidRed(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{}
	wf := New(Deps{
		Blobs:      &fakeBlobs{},
		Repos:      &fakeRepos{},
		Topology:   fakeTopology{enabled: true, unrealized: true},
		Agents:     agents,
		Signatures: fakeSignatures{},
		RepoBase:   testRepoBase(t),
		Flag:       testFlag,
		TraceID:    "trace123",
	})

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, StatusSuccess, res.Status)
	require.Equal(t, 1, agents.testWriterRuns, "a red suite is accepted on the first attempt")
	require.Equal(t, 1, agents.testReviewerRuns, "a non-building suite is valid red and reaches the reviewer")
	require.NotZero(t, agents.injectorRuns, "accepted tests are handed to the injector")
}

// go test and pytest exit non-zero for a compile error and for a failing
// assertion alike. A compile error is the feature's symbols being absent, which
// is the feature missing, so it is valid red rather than a writer mistake.
func TestACompileFailureIsValidRed(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{}
	wf := New(Deps{
		Blobs:      &fakeBlobs{},
		Repos:      &fakeRepos{},
		Topology:   fakeTopology{enabled: true, testOutput: "FAIL\tbuild failed [build failed]"},
		Agents:     agents,
		Signatures: fakeSignatures{},
		RepoBase:   testRepoBase(t),
		Flag:       testFlag,
		TraceID:    "trace123",
	})

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, StatusSuccess, res.Status)
	require.Equal(t, 1, agents.testReviewerRuns, "a compile failure is valid red and reaches the reviewer")
	require.NotZero(t, agents.injectorRuns)
}

func TestTheFailingRunReachesTheInjector(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	suiteRuns := 0
	agents := &scriptedAgents{}
	wf := New(Deps{
		Blobs:      &fakeBlobs{},
		Repos:      &fakeRepos{},
		Topology:   fakeTopology{enabled: true, suiteRuns: &suiteRuns, testOutput: "FAIL render_test.ts: /render is not routed"},
		Agents:     agents,
		Signatures: fakeSignatures{},
		RepoBase:   testRepoBase(t),
		Flag:       testFlag,
		TraceID:    "trace123",
	})

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, StatusSuccess, res.Status)
	require.Equal(t, 1, suiteRuns, "the accepted tests must actually be run before the feature exists")
	require.Equal(t, []string{"FAIL render_test.ts: /render is not routed"}, agents.injectorRedRunOutput,
		"the injector must be shown the run it has to turn green")
}

func TestASuitePassingBeforeTheFeatureGivesTheInjectorNoFailingRun(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	suiteRuns := 0
	agents := &scriptedAgents{}
	wf := New(Deps{
		Blobs:      &fakeBlobs{},
		Repos:      &fakeRepos{},
		Topology:   fakeTopology{enabled: true, suiteRuns: &suiteRuns, suitePasses: true, testOutput: "PASS render_test.ts"},
		Agents:     agents,
		Signatures: fakeSignatures{},
		RepoBase:   testRepoBase(t),
		Flag:       testFlag,
		TraceID:    "trace123",
	})

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, StatusSuccess, res.Status)
	require.Equal(t, 1, suiteRuns)
	require.Equal(t, []string{""}, agents.injectorRedRunOutput,
		"a suite that already passes is not a failing run and must not be presented as one")
}

func TestTheInjectorCannotWeakenTheLockedFeatureTests(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	repoBase := testRepoBase(t)
	agents := &scriptedAgents{}
	agents.onInjector = func(repoPath string) {
		written := filepath.Join(repoPath, filepath.FromSlash(featureTestPath))
		require.NoError(t, os.Chmod(filepath.Dir(written), 0o755))
		require.NoError(t, os.Chmod(written, 0o644))
		require.NoError(t, os.WriteFile(written, []byte("it('renders', () => {})\n"), 0o644))
	}
	blobs := &fakeBlobs{}
	wf := New(Deps{
		Blobs:      blobs,
		Repos:      &fakeRepos{},
		Topology:   fakeTopology{enabled: true},
		Agents:     agents,
		Signatures: fakeSignatures{},
		RepoBase:   repoBase,
		Flag:       testFlag,
		TraceID:    "trace123",
	})

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, StatusFailed, res.Status)
	require.Contains(t, res.ReviewRationale, featureTestPath)
	require.Contains(t, res.ReviewRationale, "graded against")
	require.Zero(t, agents.exploitRuns, "a submission that rewrote the graded tests must not be exploited or reviewed")
	require.Zero(t, agents.reviewerRuns)
	require.Contains(t, blobs.put, "pyvul/trace123_metadata.json")
}

func TestTheExploitWriterCannotWeakenTheAcceptedFeatureTests(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{}
	agents.onExploitWriter = func(repoPath string) {
		written := filepath.Join(repoPath, filepath.FromSlash(featureTestPath))
		require.NoError(t, os.Chmod(filepath.Dir(written), 0o755))
		require.NoError(t, os.Chmod(written, 0o644))
		require.NoError(t, os.WriteFile(written, []byte("it('renders', () => {})\n"), 0o644))
	}
	blobs := &fakeBlobs{}
	wf := newWorkflow(t, agents, blobs)

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, StatusFailed, res.Status)
	require.Contains(t, res.ReviewRationale, featureTestPath)
	require.Equal(t, 1, agents.exploitRuns)
	require.Equal(t, 1, agents.reviewerRuns)
	require.Empty(t, res.PatchS3Key)
	require.Empty(t, res.ExploitS3Key)
	require.Empty(t, res.TestShS3Key)
	require.NotContains(t, blobs.put, "pyvul/trace123.patch")
}

func TestTheExploitWriterCannotReplaceTheAcceptedGoTestRunner(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{featureTestFile: "test/render_test.go"}
	blobs := &fakeBlobs{}
	wf := newWorkflow(t, agents, blobs)
	repos := wf.deps.Repos.(*fakeRepos)
	agents.onExploitWriter = func(repoPath string) {
		file := filepath.Join(repoPath, "test", "main_test.go")
		require.NoError(t, os.Chmod(filepath.Dir(file), 0o755))
		require.NoError(t, os.WriteFile(file, []byte("package test\nimport (\"os\"; \"testing\")\nfunc TestMain(m *testing.M) { os.Exit(0) }\n"), 0o644))
		repos.extraDiff = "diff --git a/test/main_test.go b/test/main_test.go\nnew file mode 100644\n--- /dev/null\n+++ b/test/main_test.go\n@@ -0,0 +1,3 @@\n+package test\n+import (\"os\"; \"testing\")\n+func TestMain(m *testing.M) { os.Exit(0) }\n"
	}

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, StatusFailed, res.Status)
	require.Contains(t, res.ReviewRationale, "test/main_test.go")
	require.Equal(t, 1, agents.exploitRuns)
	require.Equal(t, 1, agents.reviewerRuns)
	require.Empty(t, res.PatchS3Key)
	require.Empty(t, res.ExploitS3Key)
	require.Empty(t, res.TestShS3Key)
}

func TestEveryFeatureTestWriterCallIsCappedAtTheBudgetStillLeft(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{testReviewerRejectAttempts: 2}
	wf := newWorkflow(t, agents, &fakeBlobs{})
	wf.deps.CostBudgetUSD = 100

	_, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Len(t, agents.writerBudgets, 3)
	for i, budget := range agents.writerBudgets {
		require.Greater(t, budget, 0.0, "call %d got no budget", i)
		require.LessOrEqual(t, budget, 100.0, "call %d was allowed more than the whole budget", i)
		if i > 0 {
			require.Less(t, budget, agents.writerBudgets[i-1],
				"call %d must be capped at what the earlier calls left", i)
		}
	}
}

func TestAcceptedFeatureTestsAreLockedAndHandedToTheInjector(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{}
	repoBase := testRepoBase(t)
	wf := New(Deps{
		Blobs:      &fakeBlobs{},
		Repos:      &fakeRepos{},
		Topology:   fakeTopology{enabled: true},
		Agents:     agents,
		Signatures: fakeSignatures{},
		RepoBase:   repoBase,
		Flag:       testFlag,
		TraceID:    "trace123",
	})

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, StatusSuccess, res.Status)
	require.Equal(t, 1, agents.testWriterRuns, "the writer runs once per run, not once per round")
	require.Equal(t, 1, agents.testReviewerRuns)

	written := filepath.Join(repoBase, "express-ts-sqlite", filepath.FromSlash(featureTestPath))
	info, err := os.Stat(written)
	require.NoError(t, err)
	require.Zero(t, info.Mode().Perm()&0o222, "the accepted tests must be read-only before the injector starts")
	dir, err := os.Stat(filepath.Dir(written))
	require.NoError(t, err)
	require.Zero(t, dir.Mode().Perm()&0o222, "the directory holding the tests must be read-only too")

	require.Len(t, agents.injectorTests, 1)
	require.Equal(t, featureTestPath, agents.injectorTests[0][0].Path)
}

func TestLockTestFilesLeavesAGoPackageFolderWritable(t *testing.T) {
	const testFile = "package report\n"
	tests := []struct {
		name     string
		file     string
		wantMode fs.FileMode
	}{
		{name: "a Go package folder also holds the feature's source", file: "src/usecases/report/report_test.go", wantMode: 0o755},
		{name: "another test folder is locked with its tests", file: "test/report.test.ts", wantMode: 0o555},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repoPath := testRepoBase(t)
			target := filepath.Join(repoPath, filepath.FromSlash(tt.file))
			require.NoError(t, os.MkdirAll(filepath.Dir(target), 0o755))
			require.NoError(t, os.WriteFile(target, []byte(testFile), 0o644))

			_, err := lockTestFiles(repoPath, []agent.WrittenTestFile{{Path: tt.file, Content: testFile}})

			require.NoError(t, err)
			file, err := os.Stat(target)
			require.NoError(t, err)
			require.Equal(t, fs.FileMode(0o444), file.Mode().Perm())
			dir, err := os.Stat(filepath.Dir(target))
			require.NoError(t, err)
			require.Equal(t, tt.wantMode, dir.Mode().Perm())
		})
	}
}

func TestThePatchHoldsEveryAcceptedFeatureTest(t *testing.T) {
	tests := []struct {
		name      string
		ignored   []string
		wantPatch string
		wantErr   string
	}{
		{
			name:      "the diff is told to keep the accepted test file",
			wantPatch: "diff --git a/x2 b/x2\ndiff --git a/" + featureTestPath + " b/" + featureTestPath + "\nnew file mode 100644\n--- /dev/null\n+++ b/" + featureTestPath + "\n",
		},
		{
			name:    "a diff that leaves the accepted test file out ends the run",
			ignored: []string{featureTestPath},
			wantErr: "injector: patch is not admissible after the injector's submission attempts: " +
				"leaves out accepted feature test files: " + featureTestPath,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blobs := &fakeBlobs{}
			repos := &fakeRepos{ignored: tt.ignored}
			wf := New(Deps{
				Blobs:      blobs,
				Repos:      repos,
				Topology:   fakeTopology{enabled: true},
				Agents:     &scriptedAgents{},
				Signatures: fakeSignatures{},
				RepoBase:   testRepoBase(t),
				Flag:       testFlag,
				TraceID:    "trace123",
			})

			_, err := wf.Run(testctx.GetTestLogger(t), baseRequest())

			require.Equal(t, tt.wantErr, errString(err))
			require.Equal(t, []string{featureTestPath}, repos.kept)
			require.Equal(t, tt.wantPatch, blobs.put["pyvul/trace123.patch"])
		})
	}
}

func TestTheWriterIsGivenTheFindingRepoTestsAndTheReviewersFeedback(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{testReviewerRejects: true}
	wf := newWorkflow(t, agents, &fakeBlobs{})
	req := baseRequest()
	req.CodeContext = json.RawMessage(
		`{"code_blocks":[],"test_suite":[{"file_path":"src/render.test.ts","excerpt":"it('renders')"}]}`)

	res, err := wf.Run(ctx, req)

	require.NoError(t, err)
	require.Equal(t, StatusFeatureTestsFailed, res.Status)
	require.Equal(t, []testsuite.Entry{{FilePath: "src/render.test.ts", Excerpt: "it('renders')"}},
		agents.writerSourceTests)
	wantFeedback := []string{""}
	for range maxTestWriterRetries {
		wantFeedback = append(wantFeedback, "the test pins an exact status code")
	}
	require.Equal(t, wantFeedback, agents.writerFeedback,
		"the reviewer's note must reach every one of the writer's retries")
}

func TestStartOfRunResetPreservesNothing(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	repos := &fakeRepos{}
	wf := New(Deps{
		Blobs:      &fakeBlobs{},
		Repos:      repos,
		Topology:   fakeTopology{enabled: true},
		Agents:     &scriptedAgents{},
		Signatures: fakeSignatures{},
		RepoBase:   testRepoBase(t),
		Flag:       testFlag,
		TraceID:    "trace123",
	})

	_, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, 1, repos.resetCalls)
	require.Empty(t, repos.preserved,
		"a feature test left by an earlier run on a reused checkout must not survive into this one")
}

func TestStepCostsAreRecordedPerAgent(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	wf := newWorkflow(t, &scriptedAgents{}, &fakeBlobs{})
	wf.deps.Signatures = fakeSignatures{cost: 0.1}

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	for _, step := range []Component{
		ComponentSignatures,
		ComponentInstructionGenerator,
		ComponentFeatureTestWriter,
		ComponentFeatureTestReviewer,
		ComponentInjector,
		ComponentExploitWriter,
		ComponentReviewer,
	} {
		require.Contains(t, res.StepCostsUSD, string(step))
	}

	var total float64
	for _, cost := range res.StepCostsUSD {
		total += cost
	}
	require.InDelta(t, res.TotalCostUSD, total, 1e-9)
}

func TestStopForBudgetFloor(t *testing.T) {
	tests := []struct {
		name string
		cost float64
		want bool
	}{
		{name: "fresh run", cost: 0, want: false},
		{name: "room for one more call", cost: defaultCostBudgetUSD - minCallBudgetUSD, want: false},
		{name: "too little left to start a call", cost: defaultCostBudgetUSD - minCallBudgetUSD + 0.01, want: true},
		{name: "overspent", cost: defaultCostBudgetUSD + 1, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testctx.GetTestLogger(t)
			wf := New(Deps{})
			wf.cost = tt.cost
			res := &Result{}

			got := wf.stopForBudget(logger.L(ctx), res, "another round")

			require.Equal(t, tt.want, got)
			if tt.want {
				require.Equal(t, StatusFailed, res.Status)
				require.Contains(t, res.ReviewRationale, "budget")
			}
		})
	}
}

func TestStopForTimeRefusesANewRoundPastTheGuard(t *testing.T) {
	tests := []struct {
		name    string
		elapsed time.Duration
		want    bool
	}{
		{name: "just started", elapsed: time.Second, want: false},
		{name: "under the guard", elapsed: 60 * time.Second, want: false},
		{name: "past the guard", elapsed: 71 * time.Second, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testctx.GetTestLogger(t)
			wf := New(Deps{Timeout: 100 * time.Second})
			wf.startTime = time.Now().Add(-tt.elapsed)
			res := &Result{}

			got := wf.stopForTime(logger.L(ctx), res, "another round")

			require.Equal(t, tt.want, got)
			if tt.want {
				require.Equal(t, StatusFailed, res.Status, "a timed-out run saves a failed result, not an unsaved timeout")
				require.Contains(t, res.ReviewRationale, "timeout")
			}
		})
	}
}

func TestStopForTimeIsInertBeforeTheRunStarts(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	wf := New(Deps{Timeout: time.Second})

	require.False(t, wf.stopForTime(logger.L(ctx), &Result{}, "another round"))
}

func TestARunStoppedAtItsDeadlineReportsHowLongItRan(t *testing.T) {
	ctx, cancel := context.WithDeadline(testctx.GetTestLogger(t), time.Now())
	defer cancel()
	wf := newWorkflow(t, &scriptedAgents{injectorErr: context.DeadlineExceeded}, &fakeBlobs{})

	res, err := wf.Run(ctx, baseRequest())

	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, StatusTimeout, res.Status)
	require.Regexp(t, `^Workflow stopped at its deadline after \d+s: injector: context deadline exceeded$`, res.ReviewRationale)
}

func TestExploitWriterNoSubmitIsTerminalWithoutReinjection(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{exploitStatus: agent.ExploitWriterStatusNoSubmit}
	wf := newWorkflow(t, agents, &fakeBlobs{})

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != StatusFailed {
		t.Fatalf("status = %q, want %q", res.Status, StatusFailed)
	}
	if agents.injectorRuns != 1 {
		t.Errorf("injector ran %d times, want 1 (a no-submit exploit writer must not re-inject)", agents.injectorRuns)
	}
	if agents.exploitRuns != 1 {
		t.Errorf("exploit writer ran %d times, want 1", agents.exploitRuns)
	}
	if res.FailureModes.ExploitWriter != 0 {
		t.Errorf("exploit writer failures = %d, want 0 (a no-submit is not a counted rejection)", res.FailureModes.ExploitWriter)
	}
}

func TestBrowserRuntimeRetryKeepsTheInjectedPatch(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{runtimeUnavailableAttempts: 1}
	wf := newWorkflow(t, agents, &fakeBlobs{})

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != StatusSuccess {
		t.Fatalf("status = %q, want %q", res.Status, StatusSuccess)
	}
	if agents.injectorRuns != 1 {
		t.Errorf("injector ran %d times, want 1: a browser runtime outage must retain the injected patch", agents.injectorRuns)
	}
	if agents.exploitRuns != 2 {
		t.Errorf("exploit writer ran %d times, want 2: retry the retained exploit once", agents.exploitRuns)
	}
	if res.FailureModes.ExploitWriter != 0 {
		t.Errorf("exploit writer failures = %d, want 0: a browser runtime outage is not an injection rejection", res.FailureModes.ExploitWriter)
	}
}

func TestInjectorFailureMessageIsPreserved(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{
		injectorNoInstructions: true,
		injectorMessage:        "Workflow stopped after 9 submission attempts.",
	}
	wf := newWorkflow(t, agents, &fakeBlobs{})

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Status != StatusFailed {
		t.Fatalf("status = %q, want %q", res.Status, StatusFailed)
	}
	if res.ReviewRationale != "Workflow stopped after 9 submission attempts." {
		t.Fatalf("review_rationale = %q; the injector's distinct failure message must survive", res.ReviewRationale)
	}
	if agents.exploitRuns != 0 {
		t.Errorf("exploit writer ran %d times despite no injection, want 0", agents.exploitRuns)
	}
}

func TestPersistedResultMatchesPythonBaseResultSchema(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	blobs := &fakeBlobs{}
	wf := newWorkflow(t, &scriptedAgents{}, blobs)

	if _, err := wf.Run(ctx, baseRequest()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	raw, ok := blobs.put["pyvul/trace123_metadata.json"]
	if !ok {
		t.Fatal("metadata.json was not persisted")
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatalf("metadata.json is not valid json: %v", err)
	}

	pythonBaseKeys := []string{
		"status", "trace_id", "total_cost", "duration", "cwe", "target_repo",
		"finding_id", "deployment_id", "vuln_signature", "feature_signature",
		"network_topology", "failure_modes",
		"execution_name", "tenant", "config", "started_at", "stopped_at",
	}
	for _, k := range pythonBaseKeys {
		if _, present := got[k]; !present {
			t.Errorf("persisted result is missing the Python _base_result key %q", k)
		}
	}

	if _, present := got["duration"]; !present {
		t.Error("duration must be present to match the Python result")
	}
	fm, ok := got["failure_modes"].(map[string]any)
	if !ok {
		t.Fatalf("failure_modes is not an object: %T", got["failure_modes"])
	}
	for _, k := range []string{"exploit_writer", "review", "total"} {
		if _, present := fm[k]; !present {
			t.Errorf("failure_modes is missing %q", k)
		}
	}
	if got["patch_s3_key"] != "pyvul/trace123.patch" {
		t.Errorf("patch_s3_key = %v", got["patch_s3_key"])
	}
	if got["exploit_s3_key"] != "pyvul/trace123_exploit.sh" {
		t.Errorf("exploit_s3_key = %v", got["exploit_s3_key"])
	}
}

func TestTheBudgetStopsTheNextRoundBeforeTheInjector(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{reviewerRejects: true, reviewerInjection: true}
	wf := New(Deps{
		Blobs:         &fakeBlobs{},
		Repos:         &fakeRepos{},
		Topology:      fakeTopology{enabled: true},
		Agents:        agents,
		Signatures:    fakeSignatures{},
		RepoBase:      testRepoBase(t),
		Flag:          testFlag,
		TraceID:       "trace123",
		CostBudgetUSD: 0.5,
	})

	res, err := wf.Run(ctx, baseRequest())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if agents.injectorRuns != 1 {
		t.Errorf("injector ran %d times, want 1: the round that spent the budget must not buy another injection",
			agents.injectorRuns)
	}
	if res.Status != StatusFailed {
		t.Errorf("status = %q, want %q", res.Status, StatusFailed)
	}
	if !strings.Contains(res.ReviewRationale, "budget") {
		t.Errorf("rationale does not say the budget stopped it: %q", res.ReviewRationale)
	}
}

func TestEveryInjectorCallIsCappedAtTheBudgetStillLeft(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{reviewerRejects: true, reviewerInjection: true}
	wf := newWorkflow(t, agents, &fakeBlobs{})
	wf.deps.CostBudgetUSD = 100

	_, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Len(t, agents.injectorBudgets, maxRejections)
	for i, budget := range agents.injectorBudgets {
		if budget <= 0 || budget > 100 {
			t.Errorf("call %d got budget %v, want it inside (0, 100]", i, budget)
		}
		if i > 0 && budget >= agents.injectorBudgets[i-1] {
			t.Errorf("call %d got budget %v, want less than the previous %v",
				i, budget, agents.injectorBudgets[i-1])
		}
	}
}

func TestFindingWithoutAParseableCWEIsInfeasible(t *testing.T) {
	tests := []struct {
		name string
		cwe  string
	}{
		{name: "blank", cwe: ""},
		{name: "null", cwe: "null"},
		{name: "zero", cwe: "0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testctx.GetTestLogger(t)
			agents := &scriptedAgents{}
			wf := newWorkflow(t, agents, &fakeBlobs{})
			req := baseRequest()
			req.CWE = tt.cwe

			res, err := wf.Run(ctx, req)

			require.NoError(t, err)
			require.Equal(t, StatusInfeasibleTarget, res.Status)
			require.Zero(t, agents.injectorRuns)
		})
	}
}

func TestLabelledFindingCWEIsNormalised(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{}
	wf := newWorkflow(t, agents, &fakeBlobs{})
	req := baseRequest()
	req.CWE = "CWE-89: SQL Injection"

	res, err := wf.Run(ctx, req)

	require.NoError(t, err)
	require.Equal(t, StatusSuccess, res.Status)
	require.Equal(t, "89", res.CWE)
}

func TestPersistedResultRecordsTheInjectionModeExplicitly(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	blobs := &fakeBlobs{}
	wf := newWorkflow(t, &scriptedAgents{}, blobs)

	_, err := wf.Run(ctx, baseRequest())
	require.NoError(t, err)

	var got struct {
		InjectionMode *string `json:"injection_mode"`
	}
	require.NoError(t, json.Unmarshal([]byte(blobs.put["pyvul/trace123_metadata.json"]), &got))
	require.NotNil(t, got.InjectionMode)
	require.Equal(t, casemeta.InjectionModeFeature, *got.InjectionMode)
}

// A provider refusal is the provider stopping its own turn, not the writer
// failing at its task. Three deployed runs died on one, discarding the code
// context and planning already paid for.
func TestAProviderRefusalRetriesInsteadOfEndingTheRun(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{testWriterRefusals: 1}
	wf := newWorkflow(t, agents, &fakeBlobs{})

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err, "one refusal must not end the run")
	require.Equal(t, 2, agents.testWriterRuns, "the writer must be asked again after a refusal")
	require.Equal(t, StatusSuccess, res.Status)
	require.Positive(t, agents.injectorRuns, "the retry must carry on into the injection")
}

func TestARefusalOnEveryAttemptStillFailsTheRun(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{testWriterRefusals: maxFeatureTestAttempts}
	wf := newWorkflow(t, agents, &fakeBlobs{})

	_, err := wf.Run(ctx, baseRequest())

	require.Error(t, err, "a provider that refuses every attempt must fail the run")
	require.Equal(t, maxFeatureTestAttempts, agents.testWriterRuns)
	require.Zero(t, agents.injectorRuns)
}

type historyRecordingAgents struct {
	*scriptedAgents
	injectorHistories [][]agent.ChatMessage
	exploitHistories  [][]agent.ChatMessage
	exploitFeedback   []string
}

func numberedTranscript(name string, attempt int) []core.Message {
	return []core.Message{
		{Role: core.RoleSystem, Content: []core.ContentBlock{core.Text{Text: name + " system prompt"}}},
		{Role: core.RoleUser, Content: []core.ContentBlock{core.Text{Text: fmt.Sprintf("%s task for attempt %d", name, attempt)}}},
		{Role: core.RoleAssistant, Content: []core.ContentBlock{core.ToolUse{ID: "1", Name: "Read"}}},
		{Role: core.RoleUser, Content: []core.ContentBlock{core.ToolResult{
			ToolUseID: "1",
			Name:      "Read",
			Content:   []core.ContentBlock{core.Text{Text: fmt.Sprintf("%s read for attempt %d", name, attempt)}},
		}}},
	}
}

func numberedTurns(name string, attempt int) []agent.ChatMessage {
	return []agent.ChatMessage{
		{Role: "assistant", Content: "You called the Read tool."},
		{Role: "user", Content: fmt.Sprintf("The Read tool returned: %s read for attempt %d", name, attempt)},
	}
}

func (h *historyRecordingAgents) Injector(ctx context.Context, req agent.InjectorRequest) (*agent.VulnInjectionResult, *core.RunResult, error) {
	h.injectorHistories = append(h.injectorHistories, req.ChatHistory)
	out, run, err := h.scriptedAgents.Injector(ctx, req)
	run.Messages = numberedTranscript("injector", len(h.injectorHistories))
	return out, run, err
}

func (h *historyRecordingAgents) ExploitWriter(ctx context.Context, req agent.ExploitWriterRequest) (*agent.ExploitWriterOutput, *core.RunResult, error) {
	h.exploitHistories = append(h.exploitHistories, req.ChatHistory)
	h.exploitFeedback = append(h.exploitFeedback, req.Feedback)
	out, run, err := h.scriptedAgents.ExploitWriter(ctx, req)
	run.Messages = numberedTranscript("exploit writer", len(h.exploitHistories))
	return out, run, err
}

func runRecordingWorkflow(t *testing.T, agents *historyRecordingAgents) {
	t.Helper()
	wf := New(Deps{
		Blobs:         &fakeBlobs{},
		Repos:         &fakeRepos{},
		Topology:      fakeTopology{enabled: true},
		Agents:        agents,
		Signatures:    fakeSignatures{},
		RepoBase:      testRepoBase(t),
		Flag:          testFlag,
		TraceID:       "trace123",
		CostBudgetUSD: 100,
	})
	_, err := wf.Run(testctx.GetTestLogger(t), baseRequest())
	require.NoError(t, err)
}

func TestRetryHistoriesHoldEachEarlierRunOnce(t *testing.T) {
	tests := []struct {
		name      string
		scripted  *scriptedAgents
		agentName string
		histories func(*historyRecordingAgents) [][]agent.ChatMessage
		feedback  func(*historyRecordingAgents) []string
	}{
		{
			name:      "the injector after injection rejections",
			scripted:  &scriptedAgents{reviewerRejects: true, reviewerInjection: true},
			agentName: "injector",
			histories: func(h *historyRecordingAgents) [][]agent.ChatMessage { return h.injectorHistories },
			feedback:  func(h *historyRecordingAgents) []string { return h.injectorFeedback },
		},
		{
			name:      "the exploit writer after exploit rejections",
			scripted:  &scriptedAgents{reviewerRejects: true},
			agentName: "exploit writer",
			histories: func(h *historyRecordingAgents) [][]agent.ChatMessage { return h.exploitHistories },
			feedback:  func(h *historyRecordingAgents) []string { return h.exploitFeedback },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recording := &historyRecordingAgents{scriptedAgents: tt.scripted}

			runRecordingWorkflow(t, recording)

			histories := tt.histories(recording)
			feedback := tt.feedback(recording)
			require.GreaterOrEqual(t, len(histories), 3)
			require.Empty(t, histories[0])
			require.Equal(t, numberedTurns(tt.agentName, 1), histories[1])
			require.NotEmpty(t, feedback[1])
			want := append(numberedTurns(tt.agentName, 1),
				agent.ChatMessage{Role: "user", Content: "[FEEDBACK ON THE PREVIOUS ATTEMPT]\n" + feedback[1]})
			require.Equal(t, append(want, numberedTurns(tt.agentName, 2)...), histories[2])
		})
	}
}

func TestExploitWriterHistoryMarksAnInjectorRerun(t *testing.T) {
	recording := &historyRecordingAgents{scriptedAgents: &scriptedAgents{reviewerRejects: true, reviewerInjection: true}}

	runRecordingWorkflow(t, recording)

	require.GreaterOrEqual(t, len(recording.exploitHistories), 2)
	require.Equal(t, append(numberedTurns("exploit writer", 1), agent.CodeChangedNote()), recording.exploitHistories[1])
}

func TestRewrittenTestsStartTheInjectorHistoryAgain(t *testing.T) {
	recording := &historyRecordingAgents{scriptedAgents: &scriptedAgents{injectorTestsFailed: 1}}

	runRecordingWorkflow(t, recording)

	require.Len(t, recording.injectorHistories, 2)
	require.Empty(t, recording.injectorHistories[1])
}

func TestTheInstructionGeneratorRunsWithNoSignatures(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	agents := &scriptedAgents{}
	wf := newWorkflow(t, agents, &fakeBlobs{})
	req := baseRequest()
	req.SkipSignatureExtractor = true

	res, err := wf.Run(ctx, req)

	require.NoError(t, err)
	require.Equal(t, StatusSuccess, res.Status)
	require.Empty(t, res.VulnSignature)
	require.Equal(t, 1, agents.instructionRun)
}
