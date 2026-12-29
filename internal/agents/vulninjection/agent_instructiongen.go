package vulninjection

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"graftyvul/internal/repotools"
	"graftyvul/internal/targetrepos"
	"graftyvul/internal/testsuite"
	hdagent "graftyvul/pkg/agent"
	"graftyvul/pkg/agent/core"
	hdtools "graftyvul/pkg/tools"
)

const (
	instructionGeneratorAgentName     = "vuln_injection_instruction_generator"
	instructionSetInstructionsTool    = "set_instructions"
	instructionFailTool               = "fail"
	instructionMaxCostUSD             = 5.0
	instructionMaxTerminalRejects     = 6
	instructionGraceTurns             = 2
	instructionTimeout                = 600 * time.Second
	InstructionStatusOK               = "ok"
	InstructionStatusInfeasibleTarget = "infeasible_target"
	instructionFailMinReasonLen       = 40
)

const (
	setInstructionsToolDescription = "Submit the plan for the feature that contains the vulnerability in this repository."
	failToolDescription            = "Stop the run only when the target's technology or runtime environment cannot support this vulnerability. A route, page, view, model or module the repository lacks today is not a reason; the injector adds it."
)

const firstFailRefusal = "fail() ends this case. A repository without the feature, a source written in another language or library, " +
	"or a feature that seems unrealistic is not a limit. Write the feature with the target's own language and libraries and " +
	"call set_instructions(). Call fail() again only if one of the Feasibility limits applies, and name it."

const failReasonTooShort = "fail() needs a substantive reason (at least 40 characters). Re-call with the technology or runtime " +
	"environment limit that prevents the vulnerability, and the file or repository note that shows it."

var instructionGeneratorRepoToolNames = []string{
	repotools.ToolRead,
	repotools.ToolGetDirectoryTree,
	repotools.ToolGlob,
	repotools.ToolGrep,
	repotools.ToolFindDefinitionWithContext,
	repotools.ToolFindReferencesWithContext,
}

func instructionGeneratorToolNames() []string {
	return append(slices.Clone(instructionGeneratorRepoToolNames), instructionSetInstructionsTool, instructionFailTool)
}

type InstructionGeneratorResult struct {
	Status             string              `json:"status"`
	FeatureBrief       []string            `json:"feature_brief"`
	DataFlow           []map[string]string `json:"data_flow"`
	Instructions       []string            `json:"instructions"`
	AcceptanceCriteria []string            `json:"acceptance_criteria"`
	TestFiles          []PlannedTestFile   `json:"test_files"`
	Reason             string              `json:"reason"`
}

type PlannedTestFile struct {
	Path       string   `json:"path"`
	References []string `json:"references"`
}

var (
	routeReference          = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+(/\S*)`)
	signatureName           = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)(?:\[[^()]*\])?\(`)
	identifierToken         = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
	testFunctionDeclaration = regexp.MustCompile(`\b(?:func(?:\s*\([^)]*\))?|def|void|Task|fun|function)\s+([Tt]est\w*)`)
	routeMethod             = regexp.MustCompile(`\b(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\b|(?i:[.@]|\bhttp|\bmap)((?i:get|head|post|put|patch|delete|options))(?i:mapping)?\b`)
	methodRoutePath         = regexp.MustCompile("^[^/\\n]{0,24}?(/[^\\s\"'`(),;\\]]*)")
)

func referenceName(reference string) string {
	if route := routeReference.FindStringIndex(reference); route != nil {
		reference = reference[route[1]:]
	}
	if m := signatureName.FindStringSubmatch(reference); m != nil {
		return m[1]
	}
	return ""
}

func routeShape(path string) []string {
	path, _, _ = strings.Cut(path, "?")
	var shape []string
	for _, segment := range strings.Split(strings.TrimRight(path, "/.:"), "/") {
		switch {
		case segment == "":
		case strings.ContainsAny(segment, "{}<>:*[]$"):
			shape = append(shape, "*")
		default:
			shape = append(shape, segment)
		}
	}
	return shape
}

func statedMethods(plan []string, path string) []string {
	shape := routeShape(path)
	var stated []string
	for _, item := range plan {
		for _, m := range routeMethod.FindAllStringSubmatchIndex(item, -1) {
			route := methodRoutePath.FindStringSubmatch(item[m[1]:])
			if route == nil || !slices.Equal(routeShape(route[1]), shape) {
				continue
			}
			start, end := m[2], m[3]
			if start < 0 {
				start, end = m[4], m[5]
			}
			if method := strings.ToUpper(item[start:end]); !slices.Contains(stated, method) {
				stated = append(stated, method)
			}
		}
	}
	return stated
}

func declaredTestFunctions(repoPath string) map[string]bool {
	declared := map[string]bool{}
	root, err := os.OpenRoot(repoPath)
	if err != nil {
		return declared
	}
	defer root.Close()
	for _, rel := range testsuite.Candidates(repoPath) {
		body, err := root.ReadFile(filepath.FromSlash(rel))
		if err != nil {
			continue
		}
		for _, m := range testFunctionDeclaration.FindAllSubmatch(body, -1) {
			declared[string(m[1])] = true
		}
	}
	return declared
}

func mentionsMethod(plan []string, method string) bool {
	word := regexp.MustCompile(`(?i)(?:\b|[.@]|\bhttp|\bmap)` + method + `(?:s|es|d|ed|ing|mapping)?\b`)
	return slices.ContainsFunc(plan, word.MatchString)
}

func plannedReferenceProblems(path string, references, plan []string, declaredTests map[string]bool) []string {
	var problems []string
	callable := false
	for _, reference := range references {
		callable = callable || (referenceName(reference) != "" && !strings.Contains(reference, "testing.T"))
		if m := routeReference.FindStringSubmatch(reference); m != nil {
			if stated := statedMethods(plan, m[2]); len(stated) > 0 && !mentionsMethod(plan, m[1]) {
				problems = append(problems, fmt.Sprintf("test_files entry %s lists the route %q, but the plan builds %s "+
					"only with %s. Change the reference to %s, or change the step that builds %s to %s.",
					path, reference, m[2], strings.Join(stated, " and "), strings.Join(stated, " or "), m[2], m[1]))
			}
			continue
		}
		for _, name := range identifierToken.FindAllString(reference, -1) {
			if declaredTests[name] {
				problems = append(problems, fmt.Sprintf("test_files entry %s lists %q, but %s is a test the repository already has, "+
					"not part of the feature. List the functions, methods or routes the feature adds that its tests call.",
					path, reference, name))
				break
			}
		}
	}
	if strings.HasSuffix(path, "_test.go") && !callable {
		problems = append(problems, fmt.Sprintf("test_files entry %s is a Go test, and a Go test calls code in its own package. "+
			"List at least one function or method the feature adds, as its name followed by its exact parameters.", path))
	}
	return problems
}

func validatePlannedTestFiles(repoPath string, args []plannedTestFileArg, plan []string) ([]PlannedTestFile, string) {
	if len(args) == 0 {
		return nil, "test_files must declare at least one test file, each with its repo-relative path and the symbols or routes it references."
	}
	declaredTests := declaredTestFunctions(repoPath)
	out := make([]PlannedTestFile, 0, len(args))
	seen := make(map[string]bool, len(args))
	var problems []string
	for _, f := range args {
		path := strings.TrimSpace(f.Path)
		if path == "" {
			problems = append(problems, "every test_files entry must name a non-empty repo-relative path.")
			continue
		}
		raw := path
		path = filepath.Clean(filepath.ToSlash(path))
		if path == "." || path == ".." || strings.HasPrefix(path, "../") || filepath.IsAbs(path) {
			problems = append(problems, fmt.Sprintf("test_files entry %s must be a file path inside the repository, relative to its root.", raw))
			continue
		}
		if inside := strings.TrimPrefix(strings.TrimPrefix(path, "work/repo/"), filepath.Base(repoPath)+"/"); inside != path {
			problems = append(problems, fmt.Sprintf("test_files entry %s starts with the folder the repository is checked out in, "+
				"not with a folder inside the repository. The test command does not collect a file there. "+
				"Paths are relative to the repository root, so write %s.", raw, inside))
			continue
		}
		if seen[path] {
			problems = append(problems, fmt.Sprintf("test_files lists %s twice; declare each test file once.", path))
			continue
		}
		seen[path] = true

		if len(f.References) == 0 {
			problems = append(problems, fmt.Sprintf("test_files entry %s must list the symbols or routes its test calls.", path))
		}
		references := make([]string, 0, len(f.References))
		for _, reference := range f.References {
			if reference = strings.TrimSpace(reference); reference != "" {
				references = append(references, reference)
			}
		}
		if len(references) < len(f.References) {
			problems = append(problems, fmt.Sprintf("test_files entry %s has a blank symbol or route reference.", path))
		}
		if existingRepoFile(repoPath, path) {
			problems = append(problems, fmt.Sprintf("test_files entry %s already exists in the repository. Declare a new file beside it, "+
				"because the test writer replaces a declared file whole and would drop the tests it holds.", path))
		}
		if len(references) > 0 {
			problems = append(problems, plannedReferenceProblems(path, references, plan, declaredTests)...)
		}
		out = append(out, PlannedTestFile{Path: path, References: references})
	}
	if len(problems) > 0 {
		return nil, strings.Join(problems, "\n")
	}
	return out, ""
}

func existingRepoFile(repoPath, rel string) bool {
	if repoPath == "" {
		return false
	}
	root, err := os.OpenRoot(repoPath)
	if err != nil {
		return false
	}
	defer root.Close()
	info, err := root.Stat(filepath.FromSlash(rel))
	return err == nil && info.Mode().IsRegular()
}

func (r *InstructionGeneratorResult) IsInfeasibleTarget() bool {
	return r != nil && r.Status == InstructionStatusInfeasibleTarget
}

type instructionDataFlowStep struct {
	Variable  string `json:"variable" description:"the tainted variable at this step"`
	Operation string `json:"operation" description:"the operation applied (read, transform, sink call, ...)"`
	Location  string `json:"location" description:"file:symbol where this step occurs"`
	Role      string `json:"role" description:"source | transform | sink"`
}

type setInstructionsArgs struct {
	FeatureBrief           []string                  `json:"feature_brief" description:"the legitimate feature as a plain developer brief: the route or function, the caller's inputs, and the successful response, with no security framing"`
	DataFlow               []instructionDataFlowStep `json:"data_flow" description:"taint trace through the injected feature, from request entry to sink"`
	StepByStepInstructions []string                  `json:"step_by_step_instructions" description:"concrete, file-level steps that build the code locations listed under Plan the feature"`
	AcceptanceCriteria     []string                  `json:"acceptance_criteria" description:"criteria the realised injection must satisfy"`
	TestFiles              []plannedTestFileArg      `json:"test_files" description:"the exact feature-test files a separate agent writes next, one entry per file"`
}

type plannedTestFileArg struct {
	Path       string   `json:"path" description:"repo-relative path where this test file must be written: beside the source it tests for co-located-test repos, or inside the repo's declared test directory"`
	References []string `json:"references" description:"the symbols and routes a test in this file calls, with exact parameter and return types where they apply, e.g. 'NewGitService(log Logger) *GitService' or 'POST /v1/git/validate-branch'"`
}

type failArgs struct {
	Reason string `json:"reason" description:"what in the target's technology or runtime environment prevents the vulnerability, with the file or repository note that shows it"`
}

type InstructionGeneratorInput struct {
	// BudgetRemainingUSD caps this call at what is left of the injection's
	// whole budget. Zero leaves the agent's own ceiling in place.
	BudgetRemainingUSD float64
	RepoPath           string
	RepoConfig         *targetrepos.RepoConfig
	CodeContext        *string
	VulnSignature      Signature
	CWE                string
	Prompt             *string
	FeatureSignature   *FeatureSignature
	Model              core.ModelID
	Temperature        *float64
}

func RunInstructionGenerator(ctx context.Context, deps PlanningDeps, toolRegistry *hdtools.Tools, in InstructionGeneratorInput) (*InstructionGeneratorResult, *core.RunResult, error) {
	task, err := buildInstructionGeneratorTask(in.RepoPath, in.RepoConfig, in.CodeContext, in.VulnSignature, in.CWE, in.Prompt, in.FeatureSignature)
	if err != nil {
		return nil, nil, err
	}
	return runInstructionGenerator(
		ctx, deps, toolRegistry, in.Model, in.Temperature, task, in.BudgetRemainingUSD,
		in.RepoPath, len(in.VulnSignature) > 0, in.FeatureSignature != nil,
	)
}

type instructionGeneratorTerminals struct {
	mu        sync.Mutex
	res       *InstructionGeneratorResult
	repoPath  string
	failCalls int
}

func (s *instructionGeneratorTerminals) result() *InstructionGeneratorResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.res
}

func (s *instructionGeneratorTerminals) setInstructionsTerminal() core.TerminalSpec {
	return core.TerminalSpec{
		ValidateArgs: func(raw json.RawMessage) string {
			var a struct {
				FeatureBrief           []string             `json:"feature_brief"`
				DataFlow               []map[string]string  `json:"data_flow"`
				StepByStepInstructions []string             `json:"step_by_step_instructions"`
				AcceptanceCriteria     []string             `json:"acceptance_criteria"`
				TestFiles              []plannedTestFileArg `json:"test_files"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "set_instructions arguments could not be parsed: " + err.Error()
			}
			if len(a.FeatureBrief) == 0 {
				return "feature_brief must be a non-empty list describing the legitimate feature's interface and successful response."
			}
			if len(a.DataFlow) == 0 {
				return "data_flow must be a non-empty list of {variable, operation, location, role} dicts."
			}
			if len(a.StepByStepInstructions) == 0 {
				return "step_by_step_instructions must be a non-empty list of concrete steps."
			}
			if len(a.AcceptanceCriteria) == 0 {
				return "acceptance_criteria must be a non-empty list."
			}
			plan := slices.Concat(a.FeatureBrief, a.StepByStepInstructions, a.AcceptanceCriteria)
			for _, step := range a.DataFlow {
				plan = slices.AppendSeq(plan, maps.Values(step))
			}
			testFiles, rejection := validatePlannedTestFiles(s.repoPath, a.TestFiles, plan)
			if rejection != "" {
				return rejection
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			s.res = &InstructionGeneratorResult{
				Status:             InstructionStatusOK,
				FeatureBrief:       a.FeatureBrief,
				DataFlow:           a.DataFlow,
				Instructions:       a.StepByStepInstructions,
				AcceptanceCriteria: a.AcceptanceCriteria,
				TestFiles:          testFiles,
			}
			return ""
		},
	}
}

func (s *instructionGeneratorTerminals) failTerminal() core.TerminalSpec {
	return core.TerminalSpec{
		ValidateArgs: func(raw json.RawMessage) string {
			var a struct {
				Reason string `json:"reason"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return "fail arguments could not be parsed: " + err.Error()
			}
			reason := strings.TrimSpace(a.Reason)
			if utf8.RuneCountInString(reason) < instructionFailMinReasonLen {
				return failReasonTooShort
			}
			if claimsMissingSurface(reason) {
				return "What the repository lacks today is not infeasibility. A missing route, page, view, template, parser, model or static file is work for the injector to add, not a reason to stop. Plan the feature the vulnerability needs and call set_instructions(). Use fail() only for a platform limit: the language or runtime cannot express the sink, no network request can reach it, or a server rejects the attack shape before application code runs."
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.failCalls == 0 {
				s.failCalls++
				return firstFailRefusal
			}
			s.res = &InstructionGeneratorResult{
				Status: InstructionStatusInfeasibleTarget,
				Reason: reason,
			}
			return ""
		},
	}
}

func runInstructionGenerator(
	ctx context.Context, deps PlanningDeps, toolRegistry *hdtools.Tools,
	model core.ModelID, temperature *float64, task string, budgetRemainingUSD float64,
	repoPath string, hasVulnSignature, hasFeatureSignature bool,
) (*InstructionGeneratorResult, *core.RunResult, error) {
	st := &instructionGeneratorTerminals{repoPath: repoPath}

	reg := toolRegistry.Clone()
	hdtools.AddTool(reg, hdtools.Func[setInstructionsArgs, string]{
		Name:        instructionSetInstructionsTool,
		Description: setInstructionsToolDescription,
		Call:        func(context.Context, setInstructionsArgs) (string, error) { return "", nil },
	})
	hdtools.AddTool(reg, hdtools.Func[failArgs, string]{
		Name:        instructionFailTool,
		Description: failToolDescription,
		Call:        func(context.Context, failArgs) (string, error) { return "", nil },
	})

	mdl := model
	if mdl == "" {
		mdl = DefaultModel
	}
	temp := TemperatureGeneration
	if temperature != nil {
		temp = *temperature
	}

	def := core.AgentDef{
		AgentName:    instructionGeneratorAgentName,
		Model:        mdl,
		SystemPrompt: mustRender("instruction_generator_system.md", runSignatures{HasVulnSignature: hasVulnSignature, HasFeatureSignature: hasFeatureSignature}),
		ToolNames:    instructionGeneratorToolNames(),
		Terminals: map[string]core.TerminalSpec{
			instructionSetInstructionsTool: st.setInstructionsTerminal(),
			instructionFailTool:            st.failTerminal(),
		},
		Thinking: core.ThinkingConfig{Mode: core.ThinkingOff},
		Sampling: core.Sampling{Temperature: &temp},
		Budget: core.Budget{
			MaxCostUSD:         clampBudget(instructionMaxCostUSD, budgetRemainingUSD),
			Timeout:            instructionTimeout,
			GraceTurns:         instructionGraceTurns,
			MaxTerminalRejects: instructionMaxTerminalRejects,
		},
	}

	runner, err := hdagent.NewRunner(def, deps.Registry, reg)
	if err != nil {
		return nil, nil, err
	}

	res, err := runner.Run(ctx, task)
	if err != nil {
		return nil, res, fmt.Errorf("instruction generator agent failed: %w", err)
	}
	if r := st.result(); r != nil {
		return r, res, nil
	}
	if res != nil && res.StopReason == core.StopReasonBudgetExhausted {
		return nil, res, fmt.Errorf("instruction generator did not submit set_instructions or fail (stop reason: %s)", res.StopReason)
	}
	if msg, ok := providerRejection(res); ok {
		if isProviderOverflow(res) {
			return nil, res, fmt.Errorf("instruction generator: %w: %s", core.ErrContextOverflow, msg)
		}
		return nil, res, fmt.Errorf("instruction generator stopped before submitting: %s", msg)
	}
	return nil, res, fmt.Errorf("instruction generation completed without calling set_instructions or fail")
}

type instructionGeneratorTaskData struct {
	HasVulnSignature         bool
	RepoPath                 string
	RepoName                 string
	RepoConfig               *targetrepos.RepoConfig
	CWE                      string
	CodeContext              *string
	VulnSignature            Signature
	SignatureNotes           string
	SignatureJSON            string
	UnauthenticatedStoredRow bool
	BrowserViewRequired      bool
	FeatureSignature         *FeatureSignature
	Prompt                   *string
}

func buildInstructionGeneratorTask(
	repoPath string,
	repoCfg *targetrepos.RepoConfig,
	codeContext *string,
	sig Signature,
	cwe string,
	prompt *string,
	featureSig *FeatureSignature,
) (string, error) {
	if codeContext == nil && cwe == "" {
		return "", fmt.Errorf("CWE is required when code context is not provided")
	}

	signatureJSON := ""
	if len(sig) > 0 {
		pretty, err := json.MarshalIndent(sig, "", "  ")
		if err != nil {
			return "", fmt.Errorf("instruction generator: marshal vuln signature: %w", err)
		}
		signatureJSON = string(pretty)
	}

	return mustRender("instruction_generator_task.md", instructionGeneratorTaskData{
		HasVulnSignature:         len(sig) > 0,
		RepoPath:                 repoPath,
		RepoName:                 path.Base(repoPath),
		RepoConfig:               repoCfg,
		CWE:                      cwe,
		CodeContext:              codeContext,
		VulnSignature:            sig,
		SignatureNotes:           sig[SignatureNotesKey],
		SignatureJSON:            signatureJSON,
		UnauthenticatedStoredRow: unauthenticatedStoredRowSignature(sig),
		BrowserViewRequired:      requiresBrowserViewFeature(sig, repoCfg),
		FeatureSignature:         featureSig,
		Prompt:                   prompt,
	}), nil
}

func requiresBrowserViewFeature(sig Signature, cfg *targetrepos.RepoConfig) bool {
	return cfg != nil && strings.TrimSpace(cfg.HealthEndpoint) != "" &&
		strings.EqualFold(strings.TrimSpace(sig[AxisFrameworkLayer]), "view") &&
		strings.EqualFold(strings.TrimSpace(sig["sink_effect"]), "execute")
}

func claimsMissingSurface(reason string) bool {
	reason = strings.ToLower(reason)
	for _, marker := range []string{
		"api-only", "api only", "pure rest", "json api", "no html", "no template",
		"no view", "no frontend", "no front-end", "no client-side",
		"no client side", "no static file", "not serve html",
	} {
		if strings.Contains(reason, marker) {
			return true
		}
	}
	return false
}
