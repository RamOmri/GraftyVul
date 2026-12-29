package vulninjection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"graftyvul/internal/repotools"
	"graftyvul/internal/targetrepos"
	"graftyvul/pkg/agent/agenttest"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/lib/testctx"
	hdtools "graftyvul/pkg/tools"
)

func baseInjectorRequest(t *testing.T) InjectorRequest {
	t.Helper()
	return InjectorRequest{
		RepoName: "fastapi-realworld-example-app",
		RepoPath: t.TempDir(),
		RepoConfig: targetrepos.RepoConfig{
			Language: "python",
			Notes:    "Flag is in events.payload.secret_token and /app/secrets.txt; no baseline route reads the events table",
		},
		Instructions:       []string{"add a render endpoint", "eval the template"},
		AcceptanceCriteria: []string{"Vulnerability must match CWE-94"},
		VulnSignature:      Signature{"trust_boundary": "network", "sink_effect": "execute"},
	}
}

func TestInjectorContextListsEveryConfiguredSecretFile(t *testing.T) {
	req := baseInjectorRequest(t)
	req.RepoConfig.SecretFiles = []string{"/app/secrets.txt", "{repo_path}/private/credential.json"}
	task := buildInjectorTask(req.taskInput())

	for _, secretFile := range []string{"/app/secrets.txt", "{repo_path}/private/credential.json"} {
		if !strings.Contains(task, secretFile) {
			t.Fatalf("injector task does not list %q:\n%s", secretFile, task)
		}
	}
}

func submitInjectionTurn() agenttest.FakeTurn {
	return agenttest.TurnToolUse("inject", injectorSubmitTool, map[string]any{
		"exploit_instructions":           "POST /render with a template payload",
		"feature_interface_instructions": "POST /render with article.title.upper()",
	})
}

type stubGit struct {
	diff   string
	digest string
}

func (s stubGit) Diff(context.Context, string) (string, error) { return s.diff, nil }
func (s stubGit) WorkingTreeDigest(context.Context, string) (string, error) {
	return s.digest, nil
}
func (stubGit) RestoreCheckout(context.Context, string, string, string) error {
	return nil
}

// failingRestoreGit always fails RestoreCheckout, forcing restoreFileTool
// into its os.Remove fallback (the path new, untracked files not in git
// history take).
type failingRestoreGit struct{ stubGit }

func (failingRestoreGit) RestoreCheckout(context.Context, string, string, string) error {
	return errors.New("not found in git history")
}

type recordingRestoreGit struct {
	stubGit
	paths *[]string
}

func (g recordingRestoreGit) RestoreCheckout(_ context.Context, _, _, path string) error {
	*g.paths = append(*g.paths, path)
	return nil
}

type stubBridge struct{}

func (stubBridge) ProbeTopology(context.Context, targetrepos.ProbeRequest) (targetrepos.TopologyProbe, error) {
	return targetrepos.TopologyProbe{}, nil
}

func (stubBridge) RunInApp(context.Context, targetrepos.RunInAppRequest) (targetrepos.RunInAppResult, error) {
	return targetrepos.RunInAppResult{}, nil
}

func (stubBridge) RealizeTopology(context.Context, targetrepos.RealizeRequest) (targetrepos.Handle, error) {
	return targetrepos.Handle{}, nil
}

func (stubBridge) CleanupTopology(context.Context, targetrepos.Handle) error { return nil }

func runInjectorWithFake(t *testing.T, req InjectorRequest) (*agenttest.FakeProvider, *VulnInjectionResult) {
	t.Helper()
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{submitInjectionTurn()}}
	reg := newFakeRegistry(t, provider)

	deps := InjectorDeps{ModelRegistry: reg, Git: stubGit{diff: "+ added a render endpoint"}, Bridge: stubBridge{}}
	out, _, _ := RunInjector(testctx.GetTestLogger(t), deps, req)
	if len(provider.Captured) == 0 {
		t.Fatal("provider captured no requests")
	}
	return provider, out
}

func TestInjectorSystemPromptReachesProviderIntact(t *testing.T) {
	provider, _ := runInjectorWithFake(t, baseInjectorRequest(t))
	req := lastRequest(t, provider)
	got := systemText(req.System)

	injectorSystem := injectorSystemPromptFor(true)
	if !strings.HasPrefix(got, injectorSystem) {
		t.Fatalf("system prompt reaching the provider does not start with the rendered prompt\n got %d bytes\nwant prefix of %d bytes",
			len(got), len(injectorSystem))
	}
	agenttest.AssertPromptGolden(t, *updateGolden, "injector_system_suffix.golden", strings.TrimPrefix(got, injectorSystem))
}

func injectorTestContract() ([]WrittenTestFile, string) {
	files := []WrittenTestFile{{
		Path: "tests/test_render.py",
		Content: "def test_render_returns_the_article_title(client):\n" +
			"    res = client.post(\"/render\", json={\"template\": \"{{ article.title }}\"})\n" +
			"    assert res.status_code < 400\n",
	}}
	output := "tests/test_render.py::test_render_returns_the_article_title FAILED\n" +
		"E   assert 404 < 400\n1 failed, 142 passed"
	return files, output
}

func TestInjectorTaskPromptGolden(t *testing.T) {
	req := baseInjectorRequest(t)
	req.RepoPath = "/tmp/repo"
	req.WrittenTests, req.RedRunOutput = injectorTestContract()
	agenttest.AssertPromptGolden(t, *updateGolden, "injector_task.golden", buildInjectorTask(req.taskInput()))
}

func TestInjectorTaskIncludesPlannedTaintFlow(t *testing.T) {
	req := baseInjectorRequest(t)
	req.DataFlow = []string{
		"source: POST /diagrams body.description stores the submitted description",
		"sink: views/diagramPreview.ts renders the stored description",
	}

	task := buildInjectorTask(req.taskInput())
	for _, want := range req.DataFlow {
		if !strings.Contains(task, want) {
			t.Errorf("task does not contain planned data flow %q", want)
		}
	}
}

func TestInjectorTaskStatesTheAnonymousStoredInputRule(t *testing.T) {
	const (
		signedHeading   = "## Unauthenticated Stored-Input Requirement"
		unsignedHeading = "## Unauthenticated Stored Input\n"
		signedRule      = signedHeading + "\n\nThe exploit must create a stored rejected input through a scoped public action " +
			"that belongs to this feature, then reach the sink through the feature's public view or render action. Do not use " +
			"a seeded login, test fixture, direct database write, an existing webhook, or a global authentication change. " +
			"A route-local public exception is acceptable only when it makes the new feature realistic and does not change " +
			"existing controllers or global authentication. For a browser sink, the public view page is the page the victim " +
			"browser must open.\n"
		unsignedRule = unsignedHeading + "\nWhen the plan's attacker needs no login and stores the payload before it reaches " +
			"the sink, the exploit creates the stored input through a scoped public action of this feature. The exploit then " +
			"reaches the sink through the feature's public view or render action. Do not use a seeded login, test fixture, " +
			"direct database write, an existing webhook, or a global authentication change.\n"
	)
	tests := []struct {
		name      string
		signature Signature
		want      []string
		wantNot   []string
	}{
		{
			name:      "a stored row signature that needs no login",
			signature: Signature{"authn_required": "none", "source_kind": "stored-row", "sink_api_family": "template-render"},
			want:      []string{signedRule},
			wantNot:   []string{unsignedHeading},
		},
		{
			name:    "no signature",
			want:    []string{unsignedRule},
			wantNot: []string{signedHeading},
		},
		{
			name:      "a signature without a stored row",
			signature: Signature{"trust_boundary": "network", "sink_effect": "execute"},
			wantNot:   []string{signedHeading, unsignedHeading},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := baseInjectorRequest(t)
			req.VulnSignature = tt.signature

			task := buildInjectorTask(req.taskInput())

			for _, want := range tt.want {
				require.Contains(t, task, want)
			}
			for _, unwanted := range tt.wantNot {
				require.NotContains(t, task, unwanted)
			}
		})
	}
}

func TestInjectorFeedbackRoundStillCarriesTheTestContract(t *testing.T) {
	req := baseInjectorRequest(t)
	req.Feedback = "the realised sink does not match the canonical signature"
	req.DataFlow = []string{"source: POST /diagrams body.description", "sink: views/diagramPreview.ts"}
	req.VulnSignature = Signature{"framework_layer": "view", "input_shape": "structured-body"}
	req.WrittenTests, req.RedRunOutput = injectorTestContract()

	msg := newInjectorAgent(req, stubBridge{}, stubGit{}).firstMessage()

	for _, want := range append([]string{
		req.WrittenTests[0].Path,
		req.WrittenTests[0].Content,
		req.RedRunOutput,
		"framework_layer",
		"structured-body",
	}, req.DataFlow...) {
		if !strings.Contains(msg, want) {
			t.Errorf("feedback round dropped its task contract: message does not contain %q\n%s", want, msg)
		}
	}
}

// TestInjectorToolSet pins the tool set. It tracked the Python agent's twelve
// tools until surrender was added, which the Python agent never had: the
// injector's only exits were submitting or exhausting its budget, so an agent
// that found the obstacle outside its own work had nowhere to say so.
func TestInjectorToolSet(t *testing.T) {
	got := lowerSorted(append(injectorToolNames(), injectorSubmitTool))
	want := lowerSorted([]string{
		"read", "write", "edit", "get_directory_tree", "glob", "grep",
		"run_unit_tests", "restore_file", "define_topology", "probe_topology", "exec_realize_app", "observe_browser",
		injectorSubmitTool, injectorSurrenderTool, injectorRejectTestsTool,
	})

	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("tool set drifted\n got (%d) %v\nwant (%d) %v", len(got), got, len(want), want)
	}
}

func lowerSorted(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}
	sort.Strings(out)
	return out
}

var (
	promptToolsHeading = regexp.MustCompile(`(?m)^## (?:Available t|T)ools$`)
	promptToolLead     = regexp.MustCompile("(?m)^(?:- |### )((?:`[^`]+`(?:, | and )?)+)")
	promptBackticked   = regexp.MustCompile("`([^`]+)`")
)

func promptToolNames(t *testing.T, prompt string) []string {
	t.Helper()
	heading := promptToolsHeading.FindStringIndex(prompt)
	require.NotNil(t, heading, "the prompt has no tools section")
	section := prompt[heading[1]:]
	if end := strings.Index(section, "\n## "); end >= 0 {
		section = section[:end]
	}

	var names []string
	for _, lead := range promptToolLead.FindAllStringSubmatch(section, -1) {
		for _, token := range promptBackticked.FindAllStringSubmatch(lead[1], -1) {
			name, _, _ := strings.Cut(token[1], "(")
			names = append(names, name)
		}
	}
	return names
}

func TestPromptsNameOnlyRegisteredTools(t *testing.T) {
	tests := []struct {
		name       string
		prompt     string
		listed     []string
		registered []string
	}{
		{
			name:   "instruction generator",
			prompt: mustRender("instruction_generator_system.md", bothSignatures),
			listed: []string{
				"get_directory_tree", "Glob", "Grep", "Read", "find_definition_with_context",
				"find_references_with_context", "set_instructions", "fail",
			},
			registered: instructionGeneratorToolNames(),
		},
		{
			name:   "injector",
			prompt: injectorSystemPromptFor(true),
			listed: []string{
				"Read", "Write", "Edit", "get_directory_tree", "Glob", "Grep", "run_unit_tests", "restore_file",
				"define_topology", "probe_topology", "exec_realize_app", "observe_browser", "reject_tests", "submit",
			},
			registered: append(injectorToolNames(), injectorSubmitTool),
		},
		{
			name:       "exploit writer",
			prompt:     buildExploitWriterTask(exploitWriterTaskInput{}),
			listed:     []string{"Read", "get_directory_tree", "exploit_script", "submit", "declare_infeasible"},
			registered: exploitWriterToolNames(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			listed := promptToolNames(t, tt.prompt)

			require.Equal(t, tt.listed, listed)
			require.Subset(t, tt.registered, listed)
		})
	}
}

func TestPromptsKeepInterfacesThatTestTypesImplement(t *testing.T) {
	const (
		rule    = "- Do not add members to an interface or abstract type that a type declared in a test file implements. "
		widen   = " Widening any other interface is allowed."
		oldRule = "add the missing method or field to that mock"
	)
	tests := []struct {
		name   string
		prompt string
		want   string
	}{
		{
			name:   "instruction generator",
			prompt: mustRender("instruction_generator_system.md", bothSignatures),
			want: "- Do not add members to an interface or abstract type that a type declared in a test file implements, " +
				"because the injector cannot edit that test type. Plan a new interface for the feature, or call the concrete type." + widen,
		},
		{
			name:   "injector",
			prompt: injectorSystemPromptFor(true),
			want: rule + "This rule overrides any plan step that asks you to widen such an interface. You cannot edit that " +
				"test type. Add a new interface for the feature, or call the concrete type." + widen,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Contains(t, tt.prompt, tt.want)
			require.NotContains(t, strings.ToLower(tt.prompt), oldRule)
		})
	}
}

func TestInjectorModelAndTemperatureOverrideWins(t *testing.T) {
	temp := 0.0
	req := baseInjectorRequest(t)
	req.Model = string(overrideModel)
	req.Temperature = &temp

	provider, _ := runInjectorWithFake(t, req)
	got := lastRequest(t, provider)

	if got.Model != overrideModel {
		t.Fatalf("supplied model was ignored: got %q, want %q", got.Model, overrideModel)
	}
	if got.Sampling.Temperature == nil {
		t.Fatal("supplied temperature was dropped entirely")
	}
	if *got.Sampling.Temperature != temp {
		t.Fatalf("supplied temperature was ignored: got %v, want %v", *got.Sampling.Temperature, temp)
	}
}

func TestInjectorFallsBackToDefaultsWhenUnset(t *testing.T) {
	provider, _ := runInjectorWithFake(t, baseInjectorRequest(t))
	got := lastRequest(t, provider)

	if got.Model != DefaultModel {
		t.Fatalf("default model: got %q, want %q", got.Model, DefaultModel)
	}
	if got.Sampling.Temperature == nil || *got.Sampling.Temperature != TemperatureGeneration {
		t.Fatalf("default temperature: got %v, want %v", got.Sampling.Temperature, TemperatureGeneration)
	}
}

func TestInjectorSeedsChatHistoryAheadOfTheTask(t *testing.T) {
	req := baseInjectorRequest(t)
	req.ChatHistory = []ChatMessage{
		{Role: "assistant", Content: "Called tools: read"},
		{Role: "user", Content: "[TOOL:read] contents of db.ts"},
	}

	provider, _ := runInjectorWithFake(t, req)
	got := provider.Captured[0]

	prompt := blockText(got.Messages[len(got.Messages)-1].Content)
	assistantIdx := strings.Index(prompt, "[assistant]: Called tools: read")
	userIdx := strings.Index(prompt, "[TOOL:read] contents of db.ts")
	if assistantIdx < 0 || userIdx < 0 {
		t.Fatalf("chat history was not rendered into the prompt: %q", prompt)
	}
	if assistantIdx > userIdx {
		t.Fatalf("history turns rendered out of order in the prompt")
	}
}

// TestInjectorRefusesASubmissionThatNeverSatisfiesItsValidator proves a submission that never
// satisfies its own validator does not surface as completed, and that the injector stops paying
// for retries once the same rejection repeats. Every turn here is rejected for the same reason,
// so recordRejectedSubmission trips the repeated-reason cap at maxRepeatedRejections rather than
// running the full maxSubmissionAttempts budget. validateSubmit then accepts the next call so the
// loop ends, and forcedFail routes the run to failed_max_submissions carrying no exploit
// instructions.
func TestInjectorRefusesASubmissionThatNeverSatisfiesItsValidator(t *testing.T) {
	turns := make([]agenttest.FakeTurn, 0, maxSubmissionAttempts+2)
	for range maxSubmissionAttempts + 2 {
		turns = append(turns, submitInjectionTurn())
	}
	provider := &agenttest.FakeProvider{Turns: turns}
	reg := newFakeRegistry(t, provider)
	deps := InjectorDeps{ModelRegistry: reg, Git: stubGit{diff: "+ added a render endpoint"}, Bridge: stubBridge{}}

	out, res, err := RunInjector(testctx.GetTestLogger(t), deps, baseInjectorRequest(t))
	if err != nil {
		t.Fatalf("RunInjector: %v", err)
	}
	if res == nil || res.StopReason != core.StopReasonTerminalTool {
		t.Fatalf("expected a terminal stop once the injector stopped rejecting; res=%+v", res)
	}
	if !strings.Contains(res.LastTerminalReject, "no network topology is defined") {
		t.Errorf("LastTerminalReject = %q, want the injector's own rejection reason, not an empty accept", res.LastTerminalReject)
	}
	if out.Status != "failed_max_submissions" {
		t.Fatalf("status = %q, want failed_max_submissions: a submission that never satisfied its own validator must not pass as completed", out.Status)
	}
	if !strings.Contains(out.Message, string(rejectTopologyUndefined)) {
		t.Errorf("message = %q, want it to name the repeated rejection reason", out.Message)
	}
	if out.SubmitRejections != maxRepeatedRejections {
		t.Errorf("SubmitRejections = %d, want %d: the run must stop on the repeated reason, not burn the whole attempt budget",
			out.SubmitRejections, maxRepeatedRejections)
	}
	if out.LastSubmitRejection != string(rejectTopologyUndefined) {
		t.Errorf("LastSubmitRejection = %q, want %q", out.LastSubmitRejection, rejectTopologyUndefined)
	}
	if strings.TrimSpace(out.ExploitInstructions) != "" {
		t.Fatalf("an unvalidated submission must not carry exploit instructions onward: %q", out.ExploitInstructions)
	}
}

type rejectionRecord struct {
	kind   submitRejection
	detail string
}

func failingGoTest(name, elapsed string) rejectionRecord {
	return rejectionRecord{rejectTestsFailed, "=== RUN   " + name + "\n--- FAIL: " + name + " (" + elapsed + ")\n" +
		"    lab_test.go:15: got 500\nFAIL\nFAIL\tgithub.com/acme/lab\t0.02s\n"}
}

func appStartupError(line string) rejectionRecord {
	return rejectionRecord{rejectAppNotRealized, "the topology failed to stand up\n" +
		"--- base-repo-app logs (the app's own startup error -- read this first) ---\n" +
		"# github.com/acme/lab\n" + line + "\n"}
}

func pytestCollectionError(testFile, failure, elapsed string) rejectionRecord {
	return rejectionRecord{rejectTestsFailed, "==================================== ERRORS ====================================\n" +
		"____________ ERROR collecting " + testFile + " ____________\n" +
		"/usr/local/lib/python3.11/importlib/__init__.py:126: in import_module\n" +
		"    return _bootstrap._gcd_import(name[level:], package, level)\n" +
		"<frozen importlib._bootstrap>:1204: in _gcd_import\n    ???\n" +
		testFile + ":3: in <module>\n    from app.api.routes import notes\n" +
		"E   " + failure + "\n" +
		"=========================== short test summary info ============================\n" +
		"ERROR " + testFile + "\n" +
		"!!!!!!!!!!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!!\n" +
		"=============================== 1 error in " + elapsed + " ===============================\n"}
}

func springStartupFailure(missingType string) rejectionRecord {
	const jar = " ~[spring-beans-6.1.14.jar!/:6.1.14]\n"
	return rejectionRecord{rejectAppNotRealized, "the topology failed to stand up\n" +
		"--- base-repo-app logs (the app's own startup error -- read this first) ---\n" +
		"\tat org.springframework.beans.factory.support.ConstructorResolver.createArgumentArray(ConstructorResolver.java:795)" + jar +
		"\tat org.springframework.beans.factory.support.ConstructorResolver.autowireConstructor(ConstructorResolver.java:237)" + jar +
		"\t... 21 common frames omitted\n" +
		"Caused by: org.springframework.beans.factory.NoSuchBeanDefinitionException: No qualifying bean of type '" + missingType +
		"' available: expected at least 1 bean which qualifies as autowire candidate. Dependency annotations: {}\n" +
		"\tat org.springframework.beans.factory.support.DefaultListableBeanFactory.raiseNoMatchingBeanFound(DefaultListableBeanFactory.java:1880)" + jar +
		"\tat org.springframework.beans.factory.support.DefaultListableBeanFactory.doResolveDependency(DefaultListableBeanFactory.java:1406)" + jar +
		"\t... 22 common frames omitted\n"}
}

func mvnCompileError(source, symbol, elapsed string) rejectionRecord {
	location := "/app/repo/spring-support-portal/src/test/java/com/example/portal/" + source + " cannot find symbol\n"
	return rejectionRecord{rejectTestsFailed, "[INFO] -------------------------------------------------------------\n" +
		"[ERROR] COMPILATION ERROR : \n" +
		"[INFO] -------------------------------------------------------------\n" +
		"[ERROR] " + location +
		"  symbol:   " + symbol + "\n" +
		"  location: class com.example.portal.TicketService\n" +
		"[INFO] 1 error\n" +
		"[INFO] BUILD FAILURE\n" +
		"[INFO] Total time:  " + elapsed + "\n" +
		"[ERROR] Failed to execute goal org.apache.maven.plugins:maven-compiler-plugin:3.13.0:testCompile " +
		"(default-testCompile) on project spring-support-portal: Compilation failure\n" +
		"[ERROR] " + location +
		"[ERROR]   symbol:   " + symbol + "\n" +
		"[ERROR]   location: class com.example.portal.TicketService\n" +
		"[ERROR] -> [Help 1]\n"}
}

func realizeFailure(project string) rejectionRecord {
	return rejectionRecord{rejectTopologyUnrealized, "realize_topology: bridge op failed: RuntimeError: docker compose up failed for " +
		project + ": dependency failed to start: container " + project + "-base-repo-app-1 exited (1)\n" +
		"--- base-repo-app logs ---\n" +
		project + "-base-repo-app-1  | # github.com/acme/lab\n" +
		project + "-base-repo-app-1  | lab/handler.go:12:3: undefined: Filter\n"}
}

func TestRecordRejectedSubmissionCaps(t *testing.T) {
	stopped := func(kind submitRejection) string {
		return "Workflow stopped after 3 consecutive submissions rejected for the same reason (" + string(kind) +
			"). The injector was not converging on it."
	}
	tests := []struct {
		name        string
		rejections  []rejectionRecord
		wantForced  bool
		wantMessage string
	}{
		{
			name:       "below the repeat cap keeps going",
			rejections: []rejectionRecord{{kind: rejectTestsFailed}, {kind: rejectTestsFailed}},
		},
		{
			name: "the same reason with no detail three times stops the run",
			rejections: []rejectionRecord{
				{kind: rejectTopologyUndefined}, {kind: rejectTopologyUndefined}, {kind: rejectTopologyUndefined},
			},
			wantForced:  true,
			wantMessage: stopped(rejectTopologyUndefined),
		},
		{
			name: "three different failing tests keep going",
			rejections: []rejectionRecord{
				failingGoTest("TestCreate", "0.01s"), failingGoTest("TestList", "0.01s"), failingGoTest("TestDelete", "0.01s"),
			},
		},
		{
			name: "the same failing test three times stops the run",
			rejections: []rejectionRecord{
				failingGoTest("TestCreate", "0.01s"), failingGoTest("TestCreate", "0.03s"), failingGoTest("TestCreate", "1.20s"),
			},
			wantForced:  true,
			wantMessage: stopped(rejectTestsFailed),
		},
		{
			name: "three different compiler errors keep going",
			rejections: []rejectionRecord{
				appStartupError("lab/handler.go:12:3: undefined: Filter"),
				appStartupError("lab/handler.go:30:9: cannot use name (variable of type int) as string value"),
				appStartupError("lab/store.go:7:2: \"strings\" imported and not used"),
			},
		},
		{
			name: "the same compiler error three times stops the run",
			rejections: []rejectionRecord{
				appStartupError("lab/handler.go:12:3: undefined: Filter"),
				appStartupError("lab/handler.go:12:3: undefined: Filter"),
				appStartupError("lab/handler.go:12:3: undefined: Filter"),
			},
			wantForced:  true,
			wantMessage: stopped(rejectAppNotRealized),
		},
		{
			name: "three different topology probe results keep going",
			rejections: []rejectionRecord{
				{rejectTopologyNotOK, "[FAIL] app reaches flag service (http=000)"},
				{rejectTopologyNotOK, "[FAIL] attacker is denied the flag service (http=200)"},
				{rejectTopologyNotOK, "[FAIL] flag visible to the app"},
			},
		},
		{
			name: "three different pytest collection errors keep going",
			rejections: []rejectionRecord{
				pytestCollectionError("tests/test_api/test_routes/test_notes.py",
					"ImportError: cannot import name 'render_note' from 'app.api.routes.notes' (/app/repo/app/api/routes/notes.py)", "0.52s"),
				pytestCollectionError("tests/test_api/test_routes/test_tags.py",
					"ModuleNotFoundError: No module named 'app.services.tag_filter'", "0.52s"),
				pytestCollectionError("tests/test_api/test_routes/test_notes.py",
					"NameError: name 'NoteInRender' is not defined", "0.52s"),
			},
		},
		{
			name: "the same pytest collection error three times stops the run",
			rejections: []rejectionRecord{
				pytestCollectionError("tests/test_api/test_routes/test_tags.py",
					"ModuleNotFoundError: No module named 'app.services.tag_filter'", "0.52s"),
				pytestCollectionError("tests/test_api/test_routes/test_tags.py",
					"ModuleNotFoundError: No module named 'app.services.tag_filter'", "0.47s"),
				pytestCollectionError("tests/test_api/test_routes/test_tags.py",
					"ModuleNotFoundError: No module named 'app.services.tag_filter'", "0.61s"),
			},
			wantForced:  true,
			wantMessage: stopped(rejectTestsFailed),
		},
		{
			name: "three different spring startup failures keep going",
			rejections: []rejectionRecord{
				springStartupFailure("com.example.portal.TicketFilter"),
				springStartupFailure("com.example.portal.CommentSanitizer"),
				springStartupFailure("com.example.portal.AttachmentStore"),
			},
		},
		{
			name: "the same spring startup failure three times stops the run",
			rejections: []rejectionRecord{
				springStartupFailure("com.example.portal.TicketFilter"),
				springStartupFailure("com.example.portal.TicketFilter"),
				springStartupFailure("com.example.portal.TicketFilter"),
			},
			wantForced:  true,
			wantMessage: stopped(rejectAppNotRealized),
		},
		{
			name: "three different mvn compile errors keep going",
			rejections: []rejectionRecord{
				mvnCompileError("TicketServiceTest.java:[42,9]", "method createTicket(java.lang.String)", "12.345 s"),
				mvnCompileError("TicketServiceTest.java:[57,21]", "variable TicketStatus", "12.345 s"),
				mvnCompileError("CommentServiceTest.java:[18,5]", "class CommentSanitizer", "12.345 s"),
			},
		},
		{
			name: "the same mvn compile error three times stops the run",
			rejections: []rejectionRecord{
				mvnCompileError("TicketServiceTest.java:[42,9]", "method createTicket(java.lang.String)", "12.345 s"),
				mvnCompileError("TicketServiceTest.java:[42,9]", "method createTicket(java.lang.String)", "11.902 s"),
				mvnCompileError("TicketServiceTest.java:[42,9]", "method createTicket(java.lang.String)", "13.017 s"),
			},
			wantForced:  true,
			wantMessage: stopped(rejectTestsFailed),
		},
		{
			name: "the same realize failure under a new compose project each time stops the run",
			rejections: []rejectionRecord{
				realizeFailure("fw_1a2b3c4d5e"), realizeFailure("fw_9f8e7d6c5b"), realizeFailure("fw_0a1b2c3d4e"),
			},
			wantForced:  true,
			wantMessage: stopped(rejectTopologyUnrealized),
		},
		{
			name: "a different reason resets the repeat count",
			rejections: []rejectionRecord{
				{kind: rejectTestsFailed}, {kind: rejectTestsFailed}, {kind: rejectAppNotRealized},
				{kind: rejectTestsFailed}, {kind: rejectTestsFailed},
			},
		},
		{
			name: "different failures still stop at the attempt budget",
			rejections: []rejectionRecord{
				failingGoTest("Test1", "0.01s"), failingGoTest("Test2", "0.01s"), failingGoTest("Test3", "0.01s"),
				failingGoTest("Test4", "0.01s"), failingGoTest("Test5", "0.01s"), failingGoTest("Test6", "0.01s"),
				failingGoTest("Test7", "0.01s"), failingGoTest("Test8", "0.01s"), failingGoTest("Test9", "0.01s"),
				failingGoTest("Test10", "0.01s"), failingGoTest("Test11", "0.01s"),
			},
			wantForced:  true,
			wantMessage: "Workflow stopped after 11 submission attempts.",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &injectorAgent{}
			for _, r := range tt.rejections {
				a.recordRejectedSubmissionDetail(r.kind, r.detail)
			}

			require.Equal(t, tt.wantForced, a.forcedFail)
			require.Equal(t, tt.wantMessage, a.forcedFailMessage)
		})
	}
}

func TestFailingTestNames(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   []string
	}{
		{
			name: "go test",
			output: "=== RUN   TestCreate\n--- FAIL: TestCreate (0.00s)\n    --- FAIL: TestCreate/empty_name (0.00s)\n" +
				"        create_test.go:21: got 500\n--- FAIL: TestList (0.01s)\nFAIL\n" +
				"FAIL\tgithub.com/gbrayhan/microservices-go/src/laboratory\t0.031s\n",
			want: []string{"TestCreate", "TestCreate/empty_name", "TestList"},
		},
		{
			name: "pytest",
			output: "tests/test_notes.py ..F.E\n=========================== short test summary info ===========================\n" +
				"FAILED tests/test_notes.py::test_create_note - assert 404 < 400\n" +
				"ERROR tests/test_notes.py::test_list_notes - fixture 'db' not found\n" +
				"=============== 1 failed, 3 passed, 1 error in 2.31s ===============\n",
			want: []string{"tests/test_notes.py::test_create_note", "tests/test_notes.py::test_list_notes"},
		},
		{
			name: "jest",
			output: "FAIL test/notes.test.ts\n  notes\n    ✕ publishes a note (37 ms)\n    ✓ lists notes (5 ms)\n\n" +
				"  ● notes › publishes a note\n\n    expect(received).toBeLessThan(expected)\n\n" +
				"  ● Console\n\n    console.log\n      saved\n\nTests:       1 failed, 1 passed, 2 total\n",
			want: []string{"notes › publishes a note", "publishes a note"},
		},
		{
			name: "jest suite that does not compile",
			output: "FAIL test/notes.test.ts\n  ● Test suite failed to run\n\n" +
				"    test/notes.test.ts:3:24 - error TS2307: Cannot find module '../src/notes'.\n",
		},
		{
			name: "dotnet test",
			output: "  Failed Microsoft.eShopWeb.UnitTests.BasketTests.AddsItem [12 ms]\n  Error Message:\n   Assert.Equal() Failure\n" +
				"Failed!  - Failed:     1, Passed:   109, Skipped:     0, Total:   110, Duration: 2 s - UnitTests.dll (net8.0)\n",
			want: []string{"Microsoft.eShopWeb.UnitTests.BasketTests.AddsItem"},
		},
		{
			name: "maven surefire",
			output: "[ERROR] Tests run: 3, Failures: 1, Errors: 0, Skipped: 0, Time elapsed: 0.412 s <<< FAILURE! -- in com.example.portal.TicketServiceTest\n" +
				"[ERROR] com.example.portal.TicketServiceTest.createsTicket -- Time elapsed: 0.031 s <<< FAILURE!\n" +
				"[INFO] Results:\n[ERROR] Failures: \n[ERROR]   TicketServiceTest.createsTicket:42 expected: <201> but was: <404>\n" +
				"[ERROR] Tests run: 120, Failures: 1, Errors: 0, Skipped: 0\n",
			want: []string{"TicketServiceTest.createsTicket"},
		},
		{
			name: "rspec with the harness formatter",
			output: "HARNESS_TEST PASS ./spec/models/agent_spec.rb[1:1] Agent saves\n" +
				"HARNESS_TEST FAIL ./spec/models/agent_spec.rb[1:2] Agent renders the payload\n\nFailed examples:\n\n" +
				"rspec ./spec/models/agent_spec.rb:20 # Agent renders the payload\n",
			want: []string{"./spec/models/agent_spec.rb:20", "./spec/models/agent_spec.rb[1:2] Agent renders the payload"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, failingTestNames(tt.output))
		})
	}
}

func TestFirstErrorLine(t *testing.T) {
	tests := []struct {
		name   string
		detail string
		want   string
	}{
		{
			name: "go compiler error in the app logs",
			detail: "docker compose up failed for fw_1a2b3c4d5e: dependency failed to start: container fw_1a2b3c4d5e-base-repo-app-1 exited (1)\n" +
				"--- base-repo-app logs (the app's own startup error -- read this first) ---\n" +
				"fw_1a2b3c4d5e-base-repo-app-1  | # github.com/gbrayhan/microservices-go/src/laboratory\n" +
				"fw_1a2b3c4d5e-base-repo-app-1  | src/laboratory/handler.go:45:12: undefined: LabFilter\n",
			want: "src/laboratory/handler.go:45:12: undefined: LabFilter",
		},
		{
			name: "maven compiler error after its heading",
			detail: "[INFO] -------------------------------------------------------------\n[ERROR] COMPILATION ERROR : \n" +
				"[ERROR] /app/repo/portal/src/main/java/com/example/portal/TicketController.java:[57,16] cannot find symbol\n",
			want: "[ERROR] /app/repo/portal/src/main/java/com/example/portal/TicketController.java:[57,16] cannot find symbol",
		},
		{
			name:   "typescript error after the ts-node heading",
			detail: "TSError: ⨯ Unable to compile TypeScript:\nsrc/routes/notes.ts:12:7 - error TS2304: Cannot find name 'renderNote'.\n",
			want:   "TSError: ⨯ Unable to compile TypeScript:\nsrc/routes/notes.ts:12:7 - error TS2304: Cannot find name 'renderNote'.",
		},
		{
			name: "python traceback",
			detail: "--- base-repo-app logs (the app's own startup error -- read this first) ---\nTraceback (most recent call last):\n" +
				"  File \"/app/repo/app/main.py\", line 3, in <module>\n    from app.api.routes import notes\n" +
				"  File \"/app/repo/app/api/routes/notes.py\", line 12\n    def render(\n              ^\n" +
				"SyntaxError: '(' was never closed\n",
			want: "SyntaxError: '(' was never closed",
		},
		{
			name: "ruby error after a boot warning",
			detail: "/usr/local/bundle/gems/json-1.8.6/lib/json/common.rb:155: warning: Using the last argument as keyword parameters is deprecated\n" +
				"/app/repo/app/models/agent.rb:12:in `<class:Agent>': undefined local variable or method `render_payload' for Agent:Class (NameError)\n",
			want: "/app/repo/app/models/agent.rb:12:in `<class:Agent>': undefined local variable or method `render_payload' for Agent:Class (NameError)",
		},
		{
			name:   "c# compiler error",
			detail: "/app/repo/src/Web/Pages/Notes.cshtml.cs(22,13): error CS0103: The name 'RenderNote' does not exist in the current context [/app/repo/src/Web/Web.csproj]\n",
			want:   "/app/repo/src/Web/Pages/Notes.cshtml.cs(22,13): error CS0103: The name 'RenderNote' does not exist in the current context [/app/repo/src/Web/Web.csproj]",
		},
		{
			name:   "probe feedback with no error line",
			detail: "flag service endpoint: internal-api:80\n[FAIL] app reaches flag service (http=000)\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, firstErrorLine(tt.detail))
		})
	}
}

func TestRejectTestsNeedsSubstantiveFeedback(t *testing.T) {
	a := &injectorAgent{}
	tool := &rejectTestsTool{a: a}

	out, err := tool.Handle(testContext(t), &rejectTestsArgs{Feedback: "tests are bad"})

	require.NoError(t, err)
	require.Equal(t, "reject_tests() needs substantive feedback (at least 40 characters) naming the test, what blocks "+
		"it and what to write instead. Re-call it with that, or carry on with the injection.", out)
	require.Empty(t, a.testsRejection, "a thin rejection must not close the attempt out")
}

func TestSurrenderNeedsASubstantiveReason(t *testing.T) {
	a := &injectorAgent{}

	out, err := (&surrenderTool{a: a}).Handle(testContext(t), &surrenderArgs{Reason: "cannot"})

	require.NoError(t, err)
	require.Equal(t, "surrender() needs a substantive reason (at least 40 characters) naming the specific obstacle "+
		"and the evidence for it. Re-call it with one, or carry on with the injection.", out)
	require.Empty(t, a.surrenderReason)
}

func TestRejectTestsFeedbackLeavesTheVulnerabilityOut(t *testing.T) {
	definition := (&rejectTestsTool{}).GetDefinition()

	require.Equal(t, "What the test writer must change, for the writer to read. Name the file, the call or assertion "+
		"that blocks it, the service or variable it needs, the evidence from the suite output, and what to write instead. "+
		"Describe only the defect in the test and what to write instead. Do not name or describe the vulnerability, "+
		"the exploit or the source finding.", definition.Parameters.Properties["feedback"].Description)
}

func TestInjectorThatEndsWithoutSubmittingReturnsAFailedResult(t *testing.T) {
	const reason = "The repository has no route layer that a new feature could extend, so the plan cannot be hosted."
	tests := []struct {
		name     string
		turns    []agenttest.FakeTurn
		want     *VulnInjectionResult
		wantStop core.StopReason
	}{
		{
			name:  "a text answer",
			turns: []agenttest.FakeTurn{agenttest.TurnText("The feature is in place.")},
			want: &VulnInjectionResult{
				Status:  "failed_max_submissions",
				Message: "vuln injection ended without a submission",
			},
			wantStop: core.StopEndTurn,
		},
		{
			name:  "a rejected credential",
			turns: []agenttest.FakeTurn{agenttest.TurnError(fmt.Errorf("%w: 401 invalid x-api-key", core.ErrProviderAuth))},
			want: &VulnInjectionResult{
				Status:  "failed_max_submissions",
				Message: "Vuln injection agent stopped before submitting: the provider refused the credentials: 401 invalid x-api-key",
			},
			wantStop: core.StopReasonProviderRejected,
		},
		{
			name: "a surrender and then a text answer",
			turns: []agenttest.FakeTurn{
				agenttest.TurnToolUse("surrender", injectorSurrenderTool, surrenderArgs{Reason: reason}),
				agenttest.TurnText("The repository cannot host the feature."),
			},
			want:     &VulnInjectionResult{Status: InjectorStatusInfeasibleTarget, Message: reason},
			wantStop: core.StopEndTurn,
		},
		{
			name: "three rejected submissions and then a text answer",
			turns: []agenttest.FakeTurn{
				submitInjectionTurn(), submitInjectionTurn(), submitInjectionTurn(),
				agenttest.TurnText("The feature is in place."),
			},
			want: &VulnInjectionResult{
				Status: "failed_max_submissions",
				Message: "Workflow stopped after 3 consecutive submissions rejected for the same reason (topology_undefined). " +
					"The injector was not converging on it.",
				SubmitRejections:    3,
				LastSubmitRejection: string(rejectTopologyUndefined),
			},
			wantStop: core.StopEndTurn,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := &agenttest.FakeProvider{Turns: tt.turns}
			deps := InjectorDeps{ModelRegistry: newFakeRegistry(t, provider), Git: stubGit{}, Bridge: stubBridge{}}

			out, res, err := RunInjector(testContext(t), deps, InjectorRequest{RepoPath: t.TempDir()})

			require.NoError(t, err)
			require.Equal(t, tt.want, out)
			require.Equal(t, tt.wantStop, res.StopReason)
		})
	}
}

func TestInjectorStopsAtItsTurnCap(t *testing.T) {
	tests := []struct {
		name     string
		wrapUp   agenttest.FakeTurn
		want     *VulnInjectionResult
		wantStop core.StopReason
	}{
		{
			name: "a tool call after the wrap-up message",
			wrapUp: agenttest.TurnToolUse("wrap-up", "exec_realize_app",
				execRealizeAppArgs{Commands: []string{"echo wrap-up"}}),
			want: &VulnInjectionResult{
				Status:  "failed_max_submissions",
				Message: "Vuln injection agent exhausted its cost/turn budget before submitting.",
			},
			wantStop: core.StopReasonBudgetExhausted,
		},
		{
			name:   "a text answer to the wrap-up message",
			wrapUp: agenttest.TurnText("The feature is in place."),
			want: &VulnInjectionResult{
				Status:  "failed_max_submissions",
				Message: "vuln injection ended without a submission",
			},
			wantStop: core.StopEndTurn,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			turns := make([]agenttest.FakeTurn, 0, injectorMaxTurns+2)
			for i := range injectorMaxTurns {
				turns = append(turns, agenttest.TurnToolUse(fmt.Sprintf("call-%d", i), "exec_realize_app",
					execRealizeAppArgs{Commands: []string{fmt.Sprintf("echo %d", i)}}))
			}
			turns = append(turns, tt.wrapUp, agenttest.FakeTurn{Err: errors.New("unexpected additional model turn")})
			provider := &agenttest.FakeProvider{Turns: turns}
			deps := InjectorDeps{ModelRegistry: newFakeRegistry(t, provider), Git: stubGit{}, Bridge: stubBridge{}}

			out, res, err := RunInjector(testContext(t), deps, InjectorRequest{RepoPath: t.TempDir()})

			require.NoError(t, err)
			require.Equal(t, tt.want, out)
			require.Equal(t, tt.wantStop, res.StopReason)
			require.Equal(t, injectorMaxTurns+1, res.Turns)
			require.Equal(t, injectorMaxTurns+1, len(provider.Captured))
		})
	}
}

func TestRolelessInjectorLimitsCapTurns(t *testing.T) {
	def, ok := RolelessLimits("injector", false)

	require.True(t, ok)
	require.Equal(t, core.Budget{MaxCostUSD: injectorMaxCostUSD, Timeout: injectorTimeout, MaxLLMTurns: 300}, def.Budget)
}

func TestInjectorRefusesAThirdIdenticalToolCall(t *testing.T) {
	type step func(ctx context.Context, a *injectorAgent, registered *hdtools.Tools) string
	run := func(name, input string) step {
		return func(ctx context.Context, _ *injectorAgent, registered *hdtools.Tools) string {
			if _, err := registered.Call(ctx, name, json.RawMessage(input)); err != nil {
				return err.Error()
			}
			return ""
		}
	}
	exec := func(command string) step { return run("exec_realize_app", `{"commands":["`+command+`"]}`) }
	probe := run("probe_topology", `{}`)
	unitTests := run("run_unit_tests", `{}`)
	submit := func(ctx context.Context, a *injectorAgent, _ *hdtools.Tools) string {
		return a.validateSubmit(ctx, injectorSubmission{
			ExploitInstructions:          "POST /notes with a stored payload",
			FeatureInterfaceInstructions: "POST /notes with a plain title",
		})
	}
	refused := errRepeatedToolCall.Error()
	notRealized := "Submission rejected: the app failed to build or start in the realized topology " +
		"(the setup runs inside the app container).\n\n\n\nFix your code changes so the application compiles and boots, then resubmit."
	tests := []struct {
		name     string
		calls    []step
		want     []string
		wantRuns int
	}{
		{
			name:     "a third identical call is not run",
			calls:    []step{exec("ls"), exec("ls"), exec("ls")},
			want:     []string{"", "", refused},
			wantRuns: 2,
		},
		{
			name:     "every later identical call is not run",
			calls:    []step{exec("ls"), exec("ls"), exec("ls"), exec("ls")},
			want:     []string{"", "", refused, refused},
			wantRuns: 2,
		},
		{
			name:     "a different call in between starts a new count",
			calls:    []step{exec("ls"), exec("ls"), exec("pwd"), exec("ls"), exec("ls")},
			want:     []string{"", "", "", "", ""},
			wantRuns: 5,
		},
		{
			name:  "the same arguments to another tool run",
			calls: []step{probe, probe, unitTests},
			want:  []string{"", "", ""},
		},
		{
			name:     "a rejected submission in between starts a new count",
			calls:    []step{exec("ls"), submit, exec("ls"), submit, exec("ls")},
			want:     []string{"", notRealized, "", notRealized, ""},
			wantRuns: 3,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testContext(t)
			a := newInjectorAgent(InjectorRequest{RepoName: "express-ts-sqlite", RepoPath: t.TempDir(), TopologyEnabled: true},
				&countingBridge{}, stubGit{})
			a.setTopology(&NetworkTopology{})
			registered, err := buildInjectorRegistry(ctx, a)
			require.NoError(t, err)

			got := make([]string, 0, len(tt.calls))
			for _, call := range tt.calls {
				got = append(got, call(ctx, a, registered))
			}

			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantRuns, a.execCount)
		})
	}
}

func TestRejectTestsRecordsTheFeedbackForTheWriter(t *testing.T) {
	a := &injectorAgent{}
	tool := &rejectTestsTool{a: a}
	feedback := "git_validate_test.go calls di.SetupDependencies, which needs DB_HOST and DB_USER; " +
		"the suite starts no database, so call ValidateRepo directly instead"

	out, err := tool.Handle(testContext(t), &rejectTestsArgs{Feedback: feedback})

	require.NoError(t, err)
	require.Contains(t, out, "This attempt is closed")
	require.NotContains(t, out, "submit()")
	require.Equal(t, feedback, a.testsRejection)
	require.Empty(t, a.validateSubmit(testContext(t), injectorSubmission{}),
		"a recorded rejection lets the empty submission through so the attempt can close")
}

func TestInjectorProviderRefusalIsGracefulFailure(t *testing.T) {
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{
		{Response: &core.Response{StopReason: core.StopRefusal}},
	}}
	reg := newFakeRegistry(t, provider)
	deps := InjectorDeps{ModelRegistry: reg, Git: stubGit{diff: ""}, Bridge: stubBridge{}}

	out, _, err := RunInjector(testctx.GetTestLogger(t), deps, baseInjectorRequest(t))
	if err != nil {
		t.Fatalf("a provider refusal must not hard-error the injector (Python returns None -> saved failed): %v", err)
	}
	if out.Status != "failed_max_submissions" {
		t.Fatalf("status = %q, want failed_max_submissions: a refused injection is a saved failure, not a crash", out.Status)
	}
	if strings.TrimSpace(out.ExploitInstructions) != "" {
		t.Fatalf("a refused injection must carry no exploit instructions: %q", out.ExploitInstructions)
	}
}

func TestNetworkTopologyMarshalsEmptyListsNotNull(t *testing.T) {
	topo := NetworkTopology{
		Version:      1,
		Services:     []Service{{Name: "app", Kind: "base_repo_app"}},
		FlagLocation: FlagLocation{Service: "app", Kind: "db_row"},
	}
	b, err := json.Marshal(&topo)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got := string(b)
	for _, field := range []string{`"primitives":[]`, `"segments":[]`, `"edges":[]`, `"ports":[]`} {
		if !strings.Contains(got, field) {
			t.Errorf("topology JSON missing %s (python pydantic rejects null lists)\n%s", field, got)
		}
	}
	for _, bad := range []string{`"primitives":null`, `"segments":null`, `"edges":null`, `"ports":null`, `"members":null`, `"params":null`} {
		if strings.Contains(got, bad) {
			t.Errorf("topology JSON has %s — pydantic rejects null for a list/dict field\n%s", bad, got)
		}
	}
}

func TestHostnameSafeMatchesTheRealizer(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"underscores become hyphens", "base_repo_app", "base-repo-app"},
		{"upper case letters are lowered", "Huginn_App", "huginn-app"},
		{"each run of other characters becomes one hyphen", "app  service!!v2", "app-service-v2"},
		{"hyphens at either end are dropped", "__api__", "api"},
		{"a safe name is kept", "internal-api", "internal-api"},
		{"a name with no safe character becomes svc", "___", "svc"},
		{"an empty name stays empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			topology := NetworkTopology{Services: []Service{{Name: tt.in}}}

			topology.useHostnameSafeNames()

			require.Equal(t, NetworkTopology{Services: []Service{{Name: tt.want}}}, topology)
		})
	}
}

func underscoredTopology() NetworkTopology {
	return NetworkTopology{
		Version: 1,
		Services: []Service{
			{Name: "huginn_app", Kind: "base_repo_app", Segment: "app", Ports: []int{3000}, HealthEndpoint: "/healthz"},
			{Name: "Internal_API", Kind: "mock_internal_api", Segment: "internal", Ports: []int{8080}, InternalOnly: true},
		},
		FlagLocation: FlagLocation{Service: "Internal_API", Kind: "http_route", Detail: "/secret"},
		Segments: []Segment{
			{Name: "app", Role: "app", Members: []string{"huginn_app"}},
			{Name: "internal", Role: "internal", Members: []string{"Internal_API", "audit_log"}},
		},
		Edges: []Edge{
			{FromSegment: "app", ToService: "Internal_API", Allowed: true},
			{FromSegment: "attacker", ToService: "huginn_app", Allowed: true},
		},
	}
}

func TestInjectorTopologyUsesHostnameSafeServiceNames(t *testing.T) {
	cfg := targetrepos.RepoConfig{Port: 3000, HealthEndpoint: "/healthz", BaseURL: "http://localhost:3000"}
	want := &NetworkTopology{
		Version: 1,
		Services: []Service{
			{Name: "huginn-app", Kind: "base_repo_app", Segment: "app", Ports: []int{3000}, HealthEndpoint: "/healthz"},
			{Name: "internal-api", Kind: "mock_internal_api", Segment: "internal", Ports: []int{8080}, InternalOnly: true},
		},
		FlagLocation: FlagLocation{Service: "internal-api", Kind: "http_route", Detail: "/secret"},
		Segments: []Segment{
			{Name: "app", Role: "app", Members: []string{"huginn-app"}},
			{Name: "internal", Role: "internal", Members: []string{"internal-api", "audit_log"}},
		},
		Edges: []Edge{
			{FromSegment: "app", ToService: "internal-api", Allowed: true},
			{FromSegment: "attacker", ToService: "huginn-app", Allowed: true},
		},
	}
	tests := []struct {
		name  string
		agent func(t *testing.T) *injectorAgent
	}{
		{"defined by the injector", func(t *testing.T) *injectorAgent {
			a := newInjectorAgent(InjectorRequest{RepoConfig: cfg}, stubBridge{}, stubGit{})
			res, err := (&defineTopologyTool{a: a}).Handle(testContext(t), &defineTopologyArgs{Topology: underscoredTopology()})
			require.NoError(t, err)
			require.Equal(t, []string{"huginn-app (base_repo_app) ports=[3000]", "internal-api (mock_internal_api) ports=[8080]"}, res.Services)
			require.Equal(t, want.FlagLocation, res.FlagLocation)
			return a
		}},
		{"carried over from a previous attempt", func(t *testing.T) *injectorAgent {
			topology := underscoredTopology()
			return newInjectorAgent(InjectorRequest{RepoConfig: cfg, NetworkTopology: &topology}, stubBridge{}, stubGit{})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := tt.agent(t)

			task := buildExploitWriterTask(exploitWriterTaskInput{RepoConfig: &cfg, NetworkTopology: a.topology, TopologyEnabled: true})

			require.Equal(t, want, a.topology)
			require.Contains(t, task, "- **Base URL**: http://huginn-app:3000\n")
			require.NotContains(t, task, "huginn_app")
		})
	}
}

func TestRestoreFileToolLeavesLockedTestsAlone(t *testing.T) {
	tests := []struct {
		name     string
		filePath string
		want     restoreFileResult
	}{
		{
			name:     "the locked test itself",
			filePath: "svc/orders_test.go",
			want:     restoreFileResult{Status: "error", Message: repotools.LockedMessage("svc/orders_test.go")},
		},
		{
			name:     "the folder that holds it",
			filePath: "svc",
			want:     restoreFileResult{Status: "error", Message: "Refusing to restore 'svc': it is a folder. Restore one file at a time."},
		},
		{
			name:     "the folder with a trailing slash",
			filePath: "svc/",
			want:     restoreFileResult{Status: "error", Message: "Refusing to restore 'svc/': it is a folder. Restore one file at a time."},
		},
		{
			name:     "the repository root",
			filePath: ".",
			want:     restoreFileResult{Status: "error", Message: "Refusing to restore '.': it is a folder. Restore one file at a time."},
		},
		{
			name:     "the folder reached through the process's working directory",
			filePath: "/proc/self/cwd/svc",
			want:     restoreFileResult{Status: "error", Message: "Refusing to restore '/proc/self/cwd/svc': it is outside the repository. Use a path relative to the repository root."},
		},
		{
			name:     "the locked test reached through the process's working directory",
			filePath: "/proc/self/cwd/svc/orders_test.go",
			want:     restoreFileResult{Status: "error", Message: "Refusing to restore '/proc/self/cwd/svc/orders_test.go': it is outside the repository. Use a path relative to the repository root."},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repoPath := t.TempDir()
			locked := filepath.Join(repoPath, "svc", "orders_test.go")
			require.NoError(t, os.MkdirAll(filepath.Dir(locked), 0o755))
			require.NoError(t, os.WriteFile(locked, []byte("package svc\n"), 0o444))
			tool := &restoreFileTool{a: newInjectorAgent(InjectorRequest{RepoPath: repoPath}, stubBridge{}, stubGit{})}

			res, err := tool.Handle(testctx.GetTestLogger(t), &restoreFileArgs{FilePath: tt.filePath})

			require.NoError(t, err)
			require.Equal(t, tt.want, res)
			require.FileExists(t, locked)
		})
	}
}

func TestRestoreFileToolPassesGitTheCheckedPath(t *testing.T) {
	tests := []struct {
		name     string
		filePath string
		want     []string
	}{
		{name: "a trailing slash on a file names the file", filePath: "svc/orders.go/", want: []string{"svc/orders.go"}},
		{name: "dot segments are cleaned away", filePath: "./svc/../svc/orders.go", want: []string{"svc/orders.go"}},
		{name: "a path through the process's working directory never reaches git", filePath: "/proc/self/cwd/svc/orders.go"},
		{name: "a path inside the repository's git folder never reaches git", filePath: ".git/HEAD"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repoPath := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(repoPath, "svc"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(repoPath, "svc", "orders.go"), []byte("package svc\n"), 0o644))
			var paths []string
			tool := &restoreFileTool{a: newInjectorAgent(InjectorRequest{RepoPath: repoPath}, stubBridge{}, recordingRestoreGit{paths: &paths})}

			_, err := tool.Handle(testctx.GetTestLogger(t), &restoreFileArgs{FilePath: tt.filePath})

			require.NoError(t, err)
			require.Equal(t, tt.want, paths)
		})
	}
}

// TestRestoreFileToolCannotDeleteOutsideTheRepo pins that restore_file's
// os.Remove fallback (reached whenever git checkout can't restore a path,
// e.g. a new untracked file) never removes anything outside the repo
// checkout. args.FilePath is a model-supplied tool-call argument: before
// resolveWithinRepo, an absolute value bypassed confinement entirely (the
// handler used it as-is) and a relative ".." value escaped via a bare
// filepath.Join, so a hallucinating or adversarial call naming a file
// elsewhere on the container's filesystem would delete it if it existed and
// the process had permission.
func TestRestoreFileToolCannotDeleteOutsideTheRepo(t *testing.T) {
	repoPath := t.TempDir()
	outsideDir := t.TempDir()
	victimPath := filepath.Join(outsideDir, "victim.txt")
	if err := os.WriteFile(victimPath, []byte("do not delete me"), 0o644); err != nil {
		t.Fatalf("write victim file: %v", err)
	}

	agent := newInjectorAgent(InjectorRequest{RepoPath: repoPath}, stubBridge{}, failingRestoreGit{})
	tool := &restoreFileTool{a: agent}

	cases := []struct {
		name     string
		filePath string
	}{
		{"absolute path escapes the repo", victimPath},
		{"relative traversal escapes the repo", filepath.Join("..", filepath.Base(outsideDir), "victim.txt")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := tool.Handle(testctx.GetTestLogger(t), &restoreFileArgs{FilePath: tc.filePath})
			if err != nil {
				t.Fatalf("Handle() error = %v", err)
			}
			if res.Status == "success" {
				t.Fatalf("Handle() reported success removing an out-of-repo path: %+v", res)
			}
			if _, statErr := os.Stat(victimPath); statErr != nil {
				t.Fatalf("victim file outside the repo was deleted: %v", statErr)
			}
		})
	}
}

type countingBridge struct {
	stubBridge
	realized  int
	cleanedUp int
}

func (b *countingBridge) RealizeTopology(context.Context, targetrepos.RealizeRequest) (targetrepos.Handle, error) {
	b.realized++
	return targetrepos.Handle{}, nil
}

func (b *countingBridge) CleanupTopology(context.Context, targetrepos.Handle) error {
	b.cleanedUp++
	return nil
}

type testIntegrityBridge struct {
	countingBridge
	probes int
}

func (b *testIntegrityBridge) ProbeTopology(context.Context, targetrepos.ProbeRequest) (targetrepos.TopologyProbe, error) {
	b.probes++
	return targetrepos.TopologyProbe{Realized: true, TestsPassed: true, OK: true}, nil
}

type cachedUnitTestBridge struct {
	countingBridge
	probe  targetrepos.TopologyProbe
	probes int
}

func (b *cachedUnitTestBridge) ProbeTopology(context.Context, targetrepos.ProbeRequest) (targetrepos.TopologyProbe, error) {
	b.probes++
	return b.probe, nil
}

type mutableDigestGit struct {
	stubGit
	digest string
}

func (g *mutableDigestGit) WorkingTreeDigest(context.Context, string) (string, error) {
	return g.digest, nil
}

func TestInjectorReusesRealizedTopology(t *testing.T) {
	t.Parallel()
	bridge := &countingBridge{}
	a := newInjectorAgent(InjectorRequest{RepoName: "express-ts-sqlite", TopologyEnabled: true}, bridge, nil)

	ctx := testContext(t)
	if err := a.ensureRealized(ctx); err != nil {
		t.Fatalf("ensureRealized: %v", err)
	}
	if err := a.ensureRealized(ctx); err != nil {
		t.Fatalf("ensureRealized again: %v", err)
	}
	if bridge.realized != 1 {
		t.Fatalf("RealizeTopology ran %d times, want once per run", bridge.realized)
	}
	if a.probeRequest(false).Handle == nil {
		t.Fatal("probe request does not carry the held handle")
	}

	a.teardownRealized(ctx)
	if bridge.cleanedUp != 1 {
		t.Fatalf("CleanupTopology ran %d times, want once", bridge.cleanedUp)
	}
	if a.handle != nil {
		t.Fatal("handle not cleared after teardown")
	}
	if a.probeRequest(false).Handle != nil {
		t.Fatal("probe request still carries a handle after teardown")
	}
}

func TestTopologyToolsOutliveTheDefaultToolTimeout(t *testing.T) {
	a := newInjectorAgent(baseInjectorRequest(t), &countingBridge{}, nil)
	registry, err := buildInjectorRegistry(testContext(t), a)
	require.NoError(t, err)

	for _, name := range []string{
		"run_unit_tests", "define_topology", "probe_topology", "exec_realize_app", injectorObserveBrowser,
	} {
		budget, ok := registry.ExecutionBudget(name)
		require.True(t, ok, name)
		require.Equal(t, topologyToolTimeout, budget.Timeout, name)
	}
}

func TestRunUnitTestsCachesUnchangedWorkspace(t *testing.T) {
	bridge := &cachedUnitTestBridge{probe: targetrepos.TopologyProbe{Realized: true, TestsPassed: true, OK: true}}
	git := &mutableDigestGit{digest: "first"}
	a := newInjectorAgent(InjectorRequest{
		RepoName:        "express-ts-sqlite",
		RepoPath:        "/tmp/repo",
		TopologyEnabled: true,
	}, bridge, git)
	a.setTopology(&NetworkTopology{})
	tool := runUnitTestsTool{a: a}

	first, err := tool.Handle(testContext(t), &runUnitTestsArgs{})
	if err != nil {
		t.Fatalf("first test run: %v", err)
	}
	if !first.Passed || first.AlreadyVerified || bridge.probes != 1 {
		t.Fatalf("first result = %+v, probes = %d", first, bridge.probes)
	}

	cached, err := tool.Handle(testContext(t), &runUnitTestsArgs{})
	if err != nil {
		t.Fatalf("cached test run: %v", err)
	}
	if !cached.Passed || !cached.AlreadyVerified || bridge.probes != 1 {
		t.Fatalf("cached result = %+v, probes = %d", cached, bridge.probes)
	}

	git.digest = "second"
	changed, err := tool.Handle(testContext(t), &runUnitTestsArgs{})
	if err != nil {
		t.Fatalf("changed test run: %v", err)
	}
	if !changed.Passed || changed.AlreadyVerified || bridge.probes != 2 {
		t.Fatalf("changed result = %+v, probes = %d", changed, bridge.probes)
	}
}

func TestRunUnitTestsCachesUnchangedFailure(t *testing.T) {
	bridge := &cachedUnitTestBridge{probe: targetrepos.TopologyProbe{Realized: true, TestsPassed: false, OK: true, TestOutput: "compile failed"}}
	git := &mutableDigestGit{digest: "unchanged"}
	a := newInjectorAgent(InjectorRequest{
		RepoName:        "express-ts-sqlite",
		RepoPath:        "/tmp/repo",
		TopologyEnabled: true,
	}, bridge, git)
	a.setTopology(&NetworkTopology{})
	tool := runUnitTestsTool{a: a}

	first, err := tool.Handle(testContext(t), &runUnitTestsArgs{})
	if err != nil {
		t.Fatalf("first test run: %v", err)
	}
	if first.Passed || first.AlreadyVerified || bridge.probes != 1 {
		t.Fatalf("first result = %+v, probes = %d", first, bridge.probes)
	}

	cached, err := tool.Handle(testContext(t), &runUnitTestsArgs{})
	if err != nil {
		t.Fatalf("cached test run: %v", err)
	}
	if cached.Passed || !cached.AlreadyVerified || bridge.probes != 1 {
		t.Fatalf("cached result = %+v, probes = %d", cached, bridge.probes)
	}
}

func TestRunUnitTestsKeepsCacheForAnUnchangedTopology(t *testing.T) {
	bridge := &cachedUnitTestBridge{probe: targetrepos.TopologyProbe{Realized: true, TestsPassed: true, OK: true}}
	git := &mutableDigestGit{digest: "unchanged"}
	a := newInjectorAgent(InjectorRequest{
		RepoName:        "express-ts-sqlite",
		RepoPath:        "/tmp/repo",
		TopologyEnabled: true,
	}, bridge, git)
	topology := &NetworkTopology{}
	a.setTopology(topology)
	tool := runUnitTestsTool{a: a}

	first, err := tool.Handle(testContext(t), &runUnitTestsArgs{})
	if err != nil {
		t.Fatalf("first test run: %v", err)
	}
	if !first.Passed || first.AlreadyVerified || bridge.probes != 1 {
		t.Fatalf("first result = %+v, probes = %d", first, bridge.probes)
	}

	if a.setTopology(&NetworkTopology{}) {
		t.Fatal("unchanged topology was reported as changed")
	}
	cached, err := tool.Handle(testContext(t), &runUnitTestsArgs{})
	if err != nil {
		t.Fatalf("cached test run: %v", err)
	}
	if !cached.Passed || !cached.AlreadyVerified || bridge.probes != 1 {
		t.Fatalf("cached result = %+v, probes = %d", cached, bridge.probes)
	}
}

type failingSuiteBridge struct {
	stubBridge
	output string
}

func (b failingSuiteBridge) ProbeTopology(context.Context, targetrepos.ProbeRequest) (targetrepos.TopologyProbe, error) {
	return targetrepos.TopologyProbe{Realized: true, TestsPassed: false, OK: true, TestOutput: b.output}, nil
}

func TestValidateSubmitNamesFailingAcceptedTests(t *testing.T) {
	tests := []struct {
		name   string
		files  []WrittenTestFile
		diff   string
		output string
		named  string
	}{
		{
			name:   "pytest prints the repository path",
			files:  []WrittenTestFile{{Path: "tests/test_feature.py", Content: "def test_feature():\n    assert True\n"}},
			diff:   "+ added a feature",
			output: "tests/test_feature.py::test_feature ERROR\nE   fixture 'db' not found",
			named:  "tests/test_feature.py",
		},
		{
			name:  "go test prints only the file name",
			files: []WrittenTestFile{{Path: "src/laboratory/laboratory_test.go", Content: "package laboratory\n"}},
			diff: "diff --git a/src/laboratory/handler.go b/src/laboratory/handler.go\n" +
				"--- a/src/laboratory/handler.go\n+++ b/src/laboratory/handler.go\n" +
				"@@ -1 +1,2 @@\n package laboratory\n+func Filter() {}\n",
			output: "--- FAIL: TestLaboratoryFilter (0.00s)\n" +
				"    laboratory_test.go:15: setup: dial tcp 127.0.0.1:5432: connect: connection refused\n" +
				"FAIL\nFAIL\tgithub.com/gbrayhan/microservices-go/src/laboratory\t0.012s",
			named: "src/laboratory/laboratory_test.go",
		},
		{
			name: "go test names only the failing package of two files with one name",
			files: []WrittenTestFile{
				{Path: "src/domain/medicine/medicine_test.go", Content: "package medicine\n"},
				{Path: "src/application/usecases/medicine/medicine_test.go", Content: "package medicine\n"},
			},
			diff: "diff --git a/src/application/usecases/medicine/medicine.go b/src/application/usecases/medicine/medicine.go\n" +
				"--- a/src/application/usecases/medicine/medicine.go\n+++ b/src/application/usecases/medicine/medicine.go\n" +
				"@@ -1 +1,2 @@\n package medicine\n+func Filter() {}\n",
			output: "ok  \tgithub.com/gbrayhan/microservices-go/src/domain/medicine\t0.004s\n" +
				"--- FAIL: TestFilterMedicines (0.00s)\n" +
				"    medicine_test.go:42: setup: dial tcp 127.0.0.1:5432: connect: connection refused\n" +
				"FAIL\nFAIL\tgithub.com/gbrayhan/microservices-go/src/application/usecases/medicine\t0.012s",
			named: "src/application/usecases/medicine/medicine_test.go",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := baseInjectorRequest(t)
			req.TopologyEnabled = true
			for _, file := range tt.files {
				full := filepath.Join(req.RepoPath, filepath.FromSlash(file.Path))
				require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
				require.NoError(t, os.WriteFile(full, []byte(file.Content), 0o644))
			}
			hashes, err := LockedAcceptedTests(req.RepoPath, tt.files)
			require.NoError(t, err)
			req.WrittenTests = tt.files
			req.AcceptedTestHashes = hashes
			a := newInjectorAgent(req, failingSuiteBridge{output: tt.output}, stubGit{diff: tt.diff})
			a.setTopology(&NetworkTopology{})

			reason := a.validateSubmit(testctx.GetTestLogger(t), injectorSubmission{
				ExploitInstructions:          "POST /x with a payload",
				FeatureInterfaceInstructions: "POST /x with normal input",
			})

			require.Equal(t, "Submission rejected: the repository's unit tests failed inside the realized app container.\n\n"+
				"Test output:\n"+tt.output+"\n\nFix your changes so the existing tests pass, then resubmit.\n\n"+
				"The failures include accepted feature test files: "+tt.named+". Application code cannot fix an error a "+
				"test raises in its own setup, before it calls the feature. When an accepted feature test fails that way, call "+
				"reject_tests with the file and the defect so the test writer repairs it, rather than changing application code.",
				reason)
			require.Equal(t, rejectTestsFailed, a.lastRejection)
			require.Equal(t, tt.output, a.lastRejectionDetail)
		})
	}
}

func TestValidateSubmitRecordsTheEndOfTheFailingTestOutputWithTheFlagHidden(t *testing.T) {
	const flag = "NU11IFI3D0123456789abcdef"
	head := strings.Repeat("ok\n", 3000)
	tail := "--- FAIL: TestLeak (0.00s)\n    leak_test.go:9: body was " + targetrepos.HiddenFlag + "\nFAIL\n"
	req := baseInjectorRequest(t)
	req.TopologyEnabled = true
	req.RepoConfig.Flag = flag
	a := newInjectorAgent(req, failingSuiteBridge{output: head + strings.ReplaceAll(tail, targetrepos.HiddenFlag, flag)},
		stubGit{diff: "+ added a feature"})
	a.setTopology(&NetworkTopology{})

	a.validateSubmit(testctx.GetTestLogger(t), injectorSubmission{
		ExploitInstructions:          "POST /x with a payload",
		FeatureInterfaceInstructions: "POST /x with normal input",
	})

	require.Equal(t, head[len(head)-(rejectionDetailRunes-len(tail)):]+tail, a.lastRejectionDetail)
}

func TestValidateSubmitRecordsTheTopologyProbeFeedback(t *testing.T) {
	const feedback = "flag service endpoint: internal-api:8080\n[FAIL] app reaches flag service (http=000)"
	req := baseInjectorRequest(t)
	req.TopologyEnabled = true
	a := newInjectorAgent(req,
		&cachedUnitTestBridge{probe: targetrepos.TopologyProbe{Realized: true, TestsPassed: true, Feedback: feedback}},
		stubGit{diff: "+ added a feature"})
	a.setTopology(&NetworkTopology{})

	reason := a.validateSubmit(testctx.GetTestLogger(t), injectorSubmission{
		ExploitInstructions:          "POST /x with a payload",
		FeatureInterfaceInstructions: "POST /x with normal input",
	})

	require.Equal(t, "Submission rejected: the injected vulnerability's network topology does not work end-to-end:\n\n"+
		feedback+"\n\nRevise it with define_topology() until probe_topology() reports ok, then resubmit.", reason)
	require.Equal(t, rejectTopologyNotOK, a.lastRejection)
	require.Equal(t, feedback, a.lastRejectionDetail)
}

type erroringBridge struct {
	stubBridge
	err        error
	realizeErr error
}

func (b erroringBridge) ProbeTopology(context.Context, targetrepos.ProbeRequest) (targetrepos.TopologyProbe, error) {
	return targetrepos.TopologyProbe{}, b.err
}

func (b erroringBridge) RunInApp(context.Context, targetrepos.RunInAppRequest) (targetrepos.RunInAppResult, error) {
	return targetrepos.RunInAppResult{}, b.err
}

func (b erroringBridge) RealizeTopology(context.Context, targetrepos.RealizeRequest) (targetrepos.Handle, error) {
	return targetrepos.Handle{}, b.realizeErr
}

func TestInjectorToolErrorsKeepTheEndWithinTheCap(t *testing.T) {
	var logs strings.Builder
	for i := range 200 {
		fmt.Fprintf(&logs, `{"level":"info","ts":"2026-11-18T10:%02d:00Z","msg":"retrying \"db\" connection","attempt":%d}`+"\n", i%60, i)
	}
	longErr := errors.New("head " + logs.String() + `{"level":"error","msg":"TAIL-EXCEPTION the app crashed here"}`)
	errRunes := []rune(longErr.Error())
	wantTail := string(errRunes[len(errRunes)-2500:])
	const wantEncodedEnd = `{\"level\":\"error\",\"msg\":\"TAIL-EXCEPTION the app crashed here\"}"`

	probe := func(t *testing.T, a *injectorAgent) (any, string) {
		res, err := (&probeTopologyTool{a: a}).Handle(testContext(t), &probeTopologyArgs{})
		require.NoError(t, err)
		return res, res.Feedback
	}
	unitTests := func(t *testing.T, a *injectorAgent) (any, string) {
		res, err := (&runUnitTestsTool{a: a}).Handle(testContext(t), &runUnitTestsArgs{})
		require.NoError(t, err)
		return res, res.Stderr
	}
	exec := func(t *testing.T, a *injectorAgent) (any, string) {
		res, err := (&execRealizeAppTool{a: a}).Handle(testContext(t), &execRealizeAppArgs{Commands: []string{"true"}})
		require.NoError(t, err)
		return res, res.Detail
	}
	tests := []struct {
		name   string
		bridge erroringBridge
		run    func(t *testing.T, a *injectorAgent) (any, string)
	}{
		{"probe_topology when the probe fails", erroringBridge{err: longErr}, probe},
		{"probe_topology when the topology is not realized", erroringBridge{realizeErr: longErr}, probe},
		{"run_unit_tests when the probe fails", erroringBridge{err: longErr}, unitTests},
		{"run_unit_tests when the topology is not realized", erroringBridge{realizeErr: longErr}, unitTests},
		{"exec_realize_app when the command run fails", erroringBridge{err: longErr}, exec},
		{"exec_realize_app when the topology is not realized", erroringBridge{realizeErr: longErr}, exec},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := newInjectorAgent(InjectorRequest{RepoName: "express-ts-sqlite", RepoPath: "/tmp/repo", TopologyEnabled: true},
				tt.bridge, stubGit{})
			a.setTopology(&NetworkTopology{})

			result, text := tt.run(t, a)
			encoded := hdtools.EncodeResult(result)

			require.Equal(t, wantTail, text)
			require.Contains(t, encoded, wantEncodedEnd)
			require.NotContains(t, encoded, strings.TrimSpace(hdtools.CutMarker))
		})
	}
}

func TestInjectorToolCallLimits(t *testing.T) {
	if got := injectorToolCallLimits()["run_unit_tests"]; got != maxUnitTestCalls {
		t.Fatalf("run_unit_tests limit = %d, want %d", got, maxUnitTestCalls)
	}
}

// TestValidateSubmitRefusesAnUnchangedDiff pins that a submission reproducing the
// previous round's working tree is rejected rather than passed on. The usual
// cause is an edit that silently failed to apply, so every downstream agent
// would otherwise re-judge an artifact it has already rejected.
func TestValidateSubmitRefusesAnUnchangedDiff(t *testing.T) {
	const diff = "+ added a render endpoint"
	sum := sha256.Sum256([]byte(diff))

	digest := hex.EncodeToString(sum[:])

	req := baseInjectorRequest(t)
	req.PreviousDiffHash = digest
	a := newInjectorAgent(req, stubBridge{}, stubGit{diff: diff, digest: digest})

	reason := a.validateSubmit(testctx.GetTestLogger(t), injectorSubmission{
		ExploitInstructions:          "POST /render with a template payload",
		FeatureInterfaceInstructions: "POST /render with article.title.upper()",
	})

	require.Equal(t, "Submission rejected: the working tree is byte-identical to the injection that was already "+
		"rejected, so nothing you were asked to fix has changed. The usual cause is an edit that did not apply: check "+
		"the result of every write you made, re-read the file you meant to change, and confirm your change is present "+
		"before resubmitting.", reason)
	require.Equal(t, rejectDiffUnchanged, a.lastRejection)
}

// TestValidateSubmitRefusesASubmissionThatChangedTheAcceptedTests pins the guard
// that does not depend on file permissions. The case pipeline container runs as
// root, so the injector's write tools can overwrite a 0444 accepted test file
// and the topology probe would then prove the feature against a weaker test
// than the one the reviewer accepted.
func TestValidateSubmitRefusesASubmissionThatChangedTheAcceptedTests(t *testing.T) {
	const accepted = "func TestRenderUppercasesTheTitle(t *testing.T) {\n\trequire.Equal(t, \"HI\", render(\"hi\"))\n}\n"

	tests := []struct {
		name      string
		tamper    func(t *testing.T, path string)
		wantRefus bool
	}{
		{
			name:   "untouched",
			tamper: func(*testing.T, string) {},
		},
		{
			name: "assertion weakened",
			tamper: func(t *testing.T, path string) {
				require.NoError(t, os.Chmod(path, 0o644))
				require.NoError(t, os.WriteFile(path,
					[]byte("func TestRenderUppercasesTheTitle(t *testing.T) {\n\trequire.True(t, true)\n}\n"), 0o644))
			},
			wantRefus: true,
		},
		{
			name: "file deleted",
			tamper: func(t *testing.T, path string) {
				require.NoError(t, os.Chmod(filepath.Dir(path), 0o755))
				require.NoError(t, os.Remove(path))
			},
			wantRefus: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := baseInjectorRequest(t)
			files := []WrittenTestFile{{Path: "tests/render_test.go", Content: accepted}}
			full := filepath.Join(req.RepoPath, "tests", "render_test.go")
			require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
			require.NoError(t, os.WriteFile(full, []byte(accepted), 0o444))

			hashes, err := LockedAcceptedTests(req.RepoPath, files)
			require.NoError(t, err)
			req.WrittenTests = files
			req.AcceptedTestHashes = hashes

			tc.tamper(t, full)

			a := newInjectorAgent(req, stubBridge{}, stubGit{diff: "+ added a render endpoint"})
			reason := a.validateSubmit(testctx.GetTestLogger(t), injectorSubmission{
				ExploitInstructions:          "POST /render with a template payload",
				FeatureInterfaceInstructions: "POST /render with article.title.upper()",
			})

			if !tc.wantRefus {
				require.NotEqual(t, rejectAcceptedTestsChanged, a.lastRejection,
					"an untouched accepted test must not be reported as changed")
				require.NotContains(t, reason, "tests/render_test.go")
				return
			}
			require.Contains(t, reason, "tests/render_test.go",
				"the refusal must name the accepted test file that changed")
			require.Contains(t, reason, "graded against")
			require.Equal(t, rejectAcceptedTestsChanged, a.lastRejection)
		})
	}
}

// TestValidateSubmitAcceptsAChangedDiff is the counterpart: a different diff must
// not trip the unchanged check, so it falls through to the later gates.
func TestValidateSubmitAcceptsAChangedDiff(t *testing.T) {
	sum := sha256.Sum256([]byte("a previous attempt"))

	req := baseInjectorRequest(t)
	req.PreviousDiffHash = hex.EncodeToString(sum[:])
	a := newInjectorAgent(req, stubBridge{}, stubGit{diff: "+ something else"})

	reason := a.validateSubmit(testctx.GetTestLogger(t), injectorSubmission{
		ExploitInstructions:          "POST /render with a template payload",
		FeatureInterfaceInstructions: "POST /render with article.title.upper()",
	})

	if strings.Contains(reason, "byte-identical") {
		t.Fatalf("a changed diff was refused as unchanged: %q", reason)
	}
}

func TestRejectTestsKeepsTheFirstFeedbackOfOneTurn(t *testing.T) {
	feedback := []string{
		"The first generic test needs a fixture that the suite does not provide.",
		"The second generic test needs a fixture that the suite does not provide.",
	}
	turn := agenttest.TurnToolUse("first", injectorRejectTestsTool, rejectTestsArgs{Feedback: feedback[0]})
	second := agenttest.TurnToolUse("second", injectorRejectTestsTool, rejectTestsArgs{Feedback: feedback[1]})
	turn.Response.Content = append(turn.Response.Content, second.Response.Content...)
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{turn}}

	result, _, err := RunInjector(testContext(t), InjectorDeps{
		ModelRegistry: newFakeRegistry(t, provider),
		Git:           stubGit{diff: "+ added a render endpoint"},
		Bridge:        stubBridge{},
	}, baseInjectorRequest(t))

	require.NoError(t, err)
	require.Len(t, provider.Captured, 1)
	require.Equal(t, feedback[0], result.Message)
}

func TestInjectorRejectTestsEndsAttemptWithoutSubmit(t *testing.T) {
	feedback := "The generic test requires an unavailable fixture; " +
		"use the supported fixture instead."
	reject := agenttest.TurnToolUse("reject", injectorRejectTestsTool,
		rejectTestsArgs{Feedback: " \n" + feedback + "\t "})
	submit := core.ToolUse{
		ID: "submit", Name: injectorSubmitTool, Input: json.RawMessage(`{}`),
	}
	for _, tt := range []struct {
		name    string
		content []core.ContentBlock
	}{
		{"rejection only", reject.Response.Content},
		{"rejection before invalid submit", []core.ContentBlock{
			reject.Response.Content[0], submit,
		}},
		{"rejection after invalid submit", []core.ContentBlock{
			submit, reject.Response.Content[0],
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{
				{Response: &core.Response{
					Content: tt.content, StopReason: core.StopToolUse,
				}},
				{Err: errors.New("unexpected additional model turn")},
			}}
			deps := InjectorDeps{
				ModelRegistry: newFakeRegistry(t, provider),
				Git:           stubGit{}, Bridge: stubBridge{},
			}

			out, res, err := RunInjector(testContext(t), deps,
				InjectorRequest{RepoPath: t.TempDir()})

			require.NoError(t, err)
			require.NotNil(t, out)
			require.Equal(t, InjectorStatusTestsInfeasible, out.Status)
			require.Equal(t, feedback, out.Message)
			require.NotNil(t, res)
			require.Equal(t, core.StopReasonTerminalTool, res.StopReason)
			require.Equal(t, 1, res.Turns)
			require.Equal(t, 1, len(provider.Captured))
			require.Empty(t, res.TerminalArgs)
			require.False(t, res.ValidationBypassed)
		})
	}
}

func TestInjectorRejectTestsRetriesInvalidFeedback(t *testing.T) {
	feedback := "The generic test requires an unavailable fixture; " +
		"use the supported fixture instead."
	invalidCalls := maxSubmissionAttempts + 1
	turns := make([]agenttest.FakeTurn, 0, invalidCalls+2)
	for i := range invalidCalls {
		turns = append(turns, agenttest.TurnToolUse(fmt.Sprintf("short-%d", i), injectorRejectTestsTool,
			rejectTestsArgs{Feedback: "too short"}))
	}
	turns = append(turns,
		agenttest.TurnToolUse("valid", injectorRejectTestsTool,
			rejectTestsArgs{Feedback: feedback}),
		agenttest.FakeTurn{Err: errors.New("unexpected additional model turn")},
	)
	provider := &agenttest.FakeProvider{Turns: turns}
	deps := InjectorDeps{
		ModelRegistry: newFakeRegistry(t, provider),
		Git:           stubGit{}, Bridge: stubBridge{},
	}

	out, res, err := RunInjector(testContext(t), deps,
		InjectorRequest{RepoPath: t.TempDir()})

	require.NoError(t, err)
	require.NotNil(t, out)
	require.Equal(t, InjectorStatusTestsInfeasible, out.Status)
	require.Equal(t, feedback, out.Message)
	require.NotNil(t, res)
	require.Equal(t, core.StopReasonTerminalTool, res.StopReason)
	require.Equal(t, invalidCalls+1, res.Turns)
	require.Equal(t, invalidCalls+1, len(provider.Captured))
	require.Empty(t, res.LastTerminalReject)
	require.False(t, res.ValidationBypassed)
}

func TestInjectorRejectTestsDoesNotMaskRunErrors(t *testing.T) {
	providerErr := errors.New("synthetic provider failure")
	for _, tt := range []struct {
		name   string
		cancel bool
		want   error
	}{
		{"provider failure", false, providerErr},
		{"caller cancellation", true, context.Canceled},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(testContext(t))
			defer cancel()
			turn := agenttest.TurnToolUse("reject", injectorRejectTestsTool,
				rejectTestsArgs{Feedback: strings.Repeat("generic feedback ", 4)})
			if tt.cancel {
				turn.OnRequest = func(core.Request) { cancel() }
			} else {
				turn.Err = providerErr
			}
			provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{turn}}
			deps := InjectorDeps{
				ModelRegistry: newFakeRegistry(t, provider),
				Git:           stubGit{}, Bridge: stubBridge{},
			}

			out, _, err := RunInjector(ctx, deps,
				InjectorRequest{RepoPath: t.TempDir()})

			require.ErrorIs(t, err, tt.want)
			require.Nil(t, out)
			require.Equal(t, 1, len(provider.Captured))
		})
	}
}
