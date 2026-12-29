package vulninjection

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"graftyvul/internal/repotools"
	"graftyvul/internal/targetrepos"
	"graftyvul/pkg/agent/agenttest"
	"graftyvul/pkg/agent/core"
)

func baseInstructionGenInput(t *testing.T) InstructionGeneratorInput {
	t.Helper()
	return InstructionGeneratorInput{
		RepoPath:      t.TempDir(),
		VulnSignature: Signature{"trust_boundary": "network", "sink_effect": "execute"},
		CWE:           "94",
	}
}

func TestInstructionContextListsEveryConfiguredSecretFile(t *testing.T) {
	context, err := buildInstructionGeneratorTask("/tmp/microservices-go", &targetrepos.RepoConfig{
		HealthEndpoint: "/v1/health",
		SecretFiles:    []string{"/app/secrets.txt", "{repo_path}/private/credential.json"},
	}, nil, nil, "89", nil, nil)
	require.NoError(t, err)

	for _, secretFile := range []string{"/app/secrets.txt", "{repo_path}/private/credential.json"} {
		if !strings.Contains(context, secretFile) {
			t.Fatalf("instruction context does not list %q:\n%s", secretFile, context)
		}
	}
}

func setInstructionsTurn() agenttest.FakeTurn {
	return agenttest.TurnToolUse("plan", instructionSetInstructionsTool, map[string]any{
		"data_flow": []map[string]string{
			{"variable": "template", "operation": "read", "location": "api.py:render", "role": "source"},
		},
		"step_by_step_instructions": []string{"add a render endpoint", "eval the template"},
		"acceptance_criteria":       []string{"Vulnerability must match CWE-94"},
		"test_files": []map[string]any{
			{"path": "tests/test_render.py", "references": []string{"POST /v1/render"}},
		},
	})
}

func TestValidatePlannedTestFiles(t *testing.T) {
	if _, rej := validatePlannedTestFiles("", nil, nil); rej == "" {
		t.Fatal("empty test_files must be rejected")
	}
	if _, rej := validatePlannedTestFiles("", []plannedTestFileArg{{Path: "  "}}, nil); rej == "" {
		t.Fatal("blank path must be rejected")
	}
	if _, rej := validatePlannedTestFiles("", []plannedTestFileArg{{Path: "a_test.go"}}, nil); rej == "" {
		t.Fatal("missing references must be rejected")
	}
	if _, rej := validatePlannedTestFiles("", []plannedTestFileArg{{
		Path:       "a_test.go",
		References: []string{"  "},
	}}, nil); rej == "" {
		t.Fatal("blank references must be rejected")
	}
	if _, rej := validatePlannedTestFiles("", []plannedTestFileArg{{Path: "a_test.go"}, {Path: "a_test.go"}}, nil); rej == "" {
		t.Fatal("duplicate path must be rejected")
	}
	out, rej := validatePlannedTestFiles("", []plannedTestFileArg{
		{Path: "src/git/git_service_test.go", References: []string{" NewGitService(log Logger) *GitService "}},
	}, nil)
	if rej != "" {
		t.Fatalf("valid test_files rejected: %s", rej)
	}
	if len(out) != 1 || out[0].Path != "src/git/git_service_test.go" ||
		len(out[0].References) != 1 || out[0].References[0] != "NewGitService(log Logger) *GitService" {
		t.Fatalf("unexpected result: %+v", out)
	}
}

func TestValidatePlannedTestFilesRefusesAnExistingFile(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "svc"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "svc", "handler_test.go"), []byte("package svc\n"), 0o644))

	for _, spelling := range []string{"svc/handler_test.go", "svc/handler_test.go/", "x/../svc/handler_test.go", "./svc//handler_test.go"} {
		_, existing := validatePlannedTestFiles(repo, []plannedTestFileArg{{Path: spelling, References: []string{"Search(q string) error"}}}, nil)
		require.Equal(t, "test_files entry svc/handler_test.go already exists in the repository. Declare a new file beside it, "+
			"because the test writer replaces a declared file whole and would drop the tests it holds.", existing, spelling)
	}
	out, fresh := validatePlannedTestFiles(repo, []plannedTestFileArg{{Path: "./svc/search_test.go", References: []string{"Search(q string) error"}}}, nil)

	require.Empty(t, fresh)
	require.Equal(t, []PlannedTestFile{{Path: "svc/search_test.go", References: []string{"Search(q string) error"}}}, out)
}

func TestValidatePlannedTestFilesRefusesPathsOutsideTheRepository(t *testing.T) {
	for _, path := range []string{"/etc/x_test.go", "../x_test.go", "a/../../x_test.go", ".", "a/.."} {
		_, rejection := validatePlannedTestFiles("", []plannedTestFileArg{{Path: path, References: []string{"GET /x"}}}, nil)
		require.Equal(t, "test_files entry "+path+" must be a file path inside the repository, relative to its root.", rejection, path)
	}
	_, blank := validatePlannedTestFiles("", []plannedTestFileArg{{Path: " ", References: []string{"GET /x"}}}, nil)
	require.Equal(t, "every test_files entry must name a non-empty repo-relative path.", blank)
}

func TestValidatePlannedTestFilesRefusesThePathOfTheCheckout(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "work", "repo", "spring-support-portal")
	require.NoError(t, os.MkdirAll(repo, 0o755))
	const inside = "src/test/java/com/example/supportportal/kb/KbMirrorApiIntegrationTest.java"
	tests := []struct {
		name string
		path string
		want string
	}{
		{name: "the container path of the checkout", path: "work/repo/spring-support-portal/" + inside},
		{name: "the directory name of the repository", path: "spring-support-portal/" + inside},
		{name: "the container path with no repository name", path: "work/repo/" + inside},
		{name: "a spelling that cleans to the checkout path", path: "./work//repo/spring-support-portal/" + inside},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, rejection := validatePlannedTestFiles(repo, []plannedTestFileArg{{Path: tt.path, References: []string{"GET /api/kb/mirror"}}}, nil)

			require.Nil(t, out)
			require.Equal(t, "test_files entry "+tt.path+" starts with the folder the repository is checked out in, "+
				"not with a folder inside the repository. The test command does not collect a file there. "+
				"Paths are relative to the repository root, so write "+inside+".", rejection)
		})
	}

	out, rejection := validatePlannedTestFiles(repo, []plannedTestFileArg{{Path: inside, References: []string{"GET /api/kb/mirror"}}}, nil)

	require.Empty(t, rejection)
	require.Equal(t, []PlannedTestFile{{Path: inside, References: []string{"GET /api/kb/mirror"}}}, out)
}

func TestValidatePlannedTestFilesRefusesReferencesATestCannotCall(t *testing.T) {
	const (
		existingTest = "a test the repository already has, not part of the feature. " +
			"List the functions, methods or routes the feature adds that its tests call."
		goTest = "is a Go test, and a Go test calls code in its own package. " +
			"List at least one function or method the feature adds, as its name followed by its exact parameters."
	)
	repo := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "src", "medicine"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "tests"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "src", "medicine", "medicine_test.go"),
		[]byte("package medicine\n\nimport \"testing\"\n\nfunc TestMedicineUseCase(t *testing.T) {}\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "tests", "test_search.py"),
		[]byte("from fastapi.testclient import TestClient\n\n\ndef test_search_by_category(client: TestClient):\n    assert client\n"), 0o644))
	tests := []struct {
		name       string
		path       string
		references []string
		plan       []string
		want       string
	}{
		{
			name:       "an existing Go test function",
			path:       "src/medicine/search_test.go",
			references: []string{"TestMedicineUseCase", "SearchByCategory(category string) ([]Medicine, error)"},
			want:       `test_files entry src/medicine/search_test.go lists "TestMedicineUseCase", but TestMedicineUseCase is ` + existingTest,
		},
		{
			name:       "an existing Go test function written as its signature, and nothing to call",
			path:       "src/medicine/search_test.go",
			references: []string{"func TestMedicineUseCase(t *testing.T)"},
			want: `test_files entry src/medicine/search_test.go lists "func TestMedicineUseCase(t *testing.T)", ` +
				"but TestMedicineUseCase is " + existingTest + "\ntest_files entry src/medicine/search_test.go " + goTest,
		},
		{
			name:       "a new Go test function is not something to call",
			path:       "src/medicine/search_test.go",
			references: []string{"func TestSearch_Success(t *testing.T)"},
			want:       "test_files entry src/medicine/search_test.go " + goTest,
		},
		{
			name:       "an existing pytest function",
			path:       "tests/test_category.py",
			references: []string{"test_search_by_category"},
			want:       `test_files entry tests/test_category.py lists "test_search_by_category", but test_search_by_category is ` + existingTest,
		},
		{
			name:       "a route the plan builds with another method",
			path:       "tests/test_category.py",
			references: []string{"POST /v1/medicine/search-by-category"},
			plan:       []string{"Add a GET /v1/medicine/search-by-category route that reads the category query parameter"},
			want: `test_files entry tests/test_category.py lists the route "POST /v1/medicine/search-by-category", ` +
				"but the plan builds /v1/medicine/search-by-category only with GET. Change the reference to GET, " +
				"or change the step that builds /v1/medicine/search-by-category to POST.",
		},
		{
			name:       "a route the plan states with a Spring annotation",
			path:       "src/test/java/TicketHistoryTest.java",
			references: []string{"POST /api/v1/tickets/{ticketId}/history"},
			plan:       []string{`Add @GetMapping("/api/v1/tickets/{id}/history") to TicketController`},
			want: `test_files entry src/test/java/TicketHistoryTest.java lists the route "POST /api/v1/tickets/{ticketId}/history", ` +
				"but the plan builds /api/v1/tickets/{ticketId}/history only with GET. Change the reference to GET, " +
				"or change the step that builds /api/v1/tickets/{ticketId}/history to POST.",
		},
		{
			name:       "a route the plan states with an ASP.NET attribute",
			path:       "tests/ReviewsTests.cs",
			references: []string{"DELETE /api/catalog/{id}/reviews"},
			plan:       []string{`Add [HttpGet("/api/catalog/{catalogItemId}/reviews")] to the reviews endpoint`},
			want: `test_files entry tests/ReviewsTests.cs lists the route "DELETE /api/catalog/{id}/reviews", ` +
				"but the plan builds /api/catalog/{id}/reviews only with GET. Change the reference to GET, " +
				"or change the step that builds /api/catalog/{id}/reviews to DELETE.",
		},
		{
			name:       "a route the plan builds with two other methods",
			path:       "test/items.test.ts",
			references: []string{"DELETE /api/items/:id"},
			plan:       []string{"GET /api/items/{id} reads one item", "PUT /api/items/{id} replaces it"},
			want: `test_files entry test/items.test.ts lists the route "DELETE /api/items/:id", ` +
				"but the plan builds /api/items/:id only with GET and PUT. Change the reference to GET or PUT, " +
				"or change the step that builds /api/items/:id to DELETE.",
		},
		{
			name:       "a word that only starts like the method does not state it",
			path:       "tests/test_items.py",
			references: []string{"POST /v1/items"},
			plan:       []string{"GET /v1/items reads the items from PostgreSQL"},
			want: `test_files entry tests/test_items.py lists the route "POST /v1/items", ` +
				"but the plan builds /v1/items only with GET. Change the reference to GET, " +
				"or change the step that builds /v1/items to POST.",
		},
		{
			name:       "a form page whose form POSTs back to the same path",
			path:       "tests/test_preview.py",
			references: []string{"POST /api/diagrams/preview"},
			plan:       []string{"GET /api/diagrams/preview renders a form that POSTs the source to /api/diagrams/preview"},
		},
		{
			name:       "a form that posts back to the path",
			path:       "tests/test_preview.py",
			references: []string{"POST /api/diagrams/preview"},
			plan:       []string{"GET /api/diagrams/preview shows the form", "the form posts the Mermaid source back to /api/diagrams/preview"},
		},
		{
			name:       "two methods written as a pair",
			path:       "test/articles.test.ts",
			references: []string{"PUT /api/v1/articles/:id"},
			plan:       []string{"PUT/PATCH /api/v1/articles/:id updates an article's description"},
		},
		{
			name:       "the method written after the path",
			path:       "tests/test_flags.py",
			references: []string{"POST /api/articles/{slug}/flags"},
			plan:       []string{"/api/articles/{slug}/flags (POST) stores a flag", "The author lists them with GET /api/articles/{slug}/flags"},
		},
		{
			name:       "a handler modelled on the handler of another method",
			path:       "tests/test_comment_edit.py",
			references: []string{"PATCH /api/articles/{slug}/comments/{comment_id}"},
			plan: []string{"Copy the existing DELETE /api/articles/{slug}/comments/{comment_id} handler " +
				"and add a PATCH handler beside it that updates the body"},
		},
		{
			name:       "a controller spec that lists only routes",
			path:       "spec/controllers/previews_controller_spec.rb",
			references: []string{"POST /previews", "GET /previews/:id"},
		},
		{
			name:       "a Go test whose route reference also gives the function and its parameters",
			path:       "src/medicine/controller_search_test.go",
			references: []string{"GET /v1/medicine/search -> (*Controller).SearchByCategory(c *gin.Context)"},
			plan:       []string{"Register GET /v1/medicine/search in the medicine routes"},
		},
		{
			name:       "a generic Go function",
			path:       "src/medicine/paginate_test.go",
			references: []string{"Paginate[T any](items []T, page int, size int) []T"},
		},
		{
			name:       "a route the plan states with two methods",
			path:       "test/notes.test.ts",
			references: []string{"POST /api/tickets/:id/notes"},
			plan:       []string{"GET /api/tickets/{id}/notes lists the notes", "router.post('/api/tickets/:id/notes', addNote) adds one"},
		},
		{
			name:       "a route the plan never names",
			path:       "tests/test_category.py",
			references: []string{"GET /v1/medicine/search"},
			plan:       []string{"Add a GET /v1/medicine/search-by-category route"},
		},
		{
			name:       "a route the plan gives without a method",
			path:       "tests/test_category.py",
			references: []string{"POST /v1/medicine/search-by-category"},
			plan:       []string{"The handler for /v1/medicine/search-by-category reads the category, then DELETE rows stay untouched"},
		},
		{
			name:       "a Go test that names only routes",
			path:       "src/medicine/controller_search_test.go",
			references: []string{"GET /v1/medicine/search"},
			plan:       []string{"Register GET /v1/medicine/search in the medicine routes"},
			want:       "test_files entry src/medicine/controller_search_test.go " + goTest,
		},
		{
			name:       "a Go test that names a method and a planned route",
			path:       "src/medicine/controller_search_test.go",
			references: []string{"(*Controller).Search(c *gin.Context)", "GET /v1/medicine/search?category=<name>"},
			plan:       []string{"Register router.GET(\"/v1/medicine/search\", controller.Search)"},
		},
		{
			name:       "a route whose parameter the plan spells another way",
			path:       "tests/test_comments.py",
			references: []string{"GET /api/articles/{slug}/comments"},
			plan:       []string{"get /api/articles/:slug/comments returns the comments of one article"},
		},
		{
			name:       "a name that only starts with Test",
			path:       "src/reviews/testimonials_test.go",
			references: []string{"Testimonials(limit int) []Testimonial"},
		},
		{
			name:       "a test client call",
			path:       "tests/test_flags.py",
			references: []string{"TestClient(app).get(url)", "POST /api/articles/{slug}/flags"},
		},
		{
			name:       "a test client type",
			path:       "tests/test_flags.py",
			references: []string{"TestClient"},
		},
		{
			name:       "a Spring test template",
			path:       "src/test/java/TicketEscalationTest.java",
			references: []string{"TestRestTemplate restTemplate", "POST /api/v1/tickets/{id}/escalate"},
		},
		{
			name:       "the gin test mode",
			path:       "src/medicine/search_test.go",
			references: []string{"gin.TestMode", "(*Controller).Search(c *gin.Context)"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, got := validatePlannedTestFiles(repo, []plannedTestFileArg{{Path: tt.path, References: tt.references}}, tt.plan)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestValidatePlannedTestFilesReportsEveryProblemAtOnce(t *testing.T) {
	_, got := validatePlannedTestFiles("", []plannedTestFileArg{
		{Path: "src/a_test.go", References: []string{"GET /a"}},
		{Path: "../b_test.go", References: []string{"B() error"}},
		{Path: "tests/test_c.py", References: []string{"  "}},
		{Path: "src/a_test.go", References: []string{"A() error"}},
	}, nil)

	require.Equal(t, "test_files entry src/a_test.go is a Go test, and a Go test calls code in its own package. "+
		"List at least one function or method the feature adds, as its name followed by its exact parameters.\n"+
		"test_files entry ../b_test.go must be a file path inside the repository, relative to its root.\n"+
		"test_files entry tests/test_c.py has a blank symbol or route reference.\n"+
		"test_files lists src/a_test.go twice; declare each test file once.", got)
}

func TestInstructionGenChecksRoutesAgainstTheWholePlan(t *testing.T) {
	const otherMethod = `test_files entry tests/test_search.py lists the route "POST /v1/search", ` +
		"but the plan builds /v1/search only with GET. Change the reference to GET, " +
		"or change the step that builds /v1/search to POST."
	plan := func(criteria string, dataFlow map[string]string) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"feature_brief":             []string{"Search the catalogue by category"},
			"data_flow":                 []map[string]string{dataFlow},
			"step_by_step_instructions": []string{"Add a search handler"},
			"acceptance_criteria":       []string{criteria},
			"test_files":                []map[string]any{{"path": "tests/test_search.py", "references": []string{"POST /v1/search"}}},
		})
		require.NoError(t, err)
		return raw
	}
	tests := []struct {
		name string
		raw  json.RawMessage
		want string
	}{
		{
			name: "the acceptance criteria give the method",
			raw:  plan("GET /v1/search returns the matching items", map[string]string{"location": "api.py:search", "role": "source"}),
			want: otherMethod,
		},
		{
			name: "the data flow gives the method",
			raw:  plan("search returns the matching items", map[string]string{"location": "GET /v1/search", "role": "source"}),
			want: otherMethod,
		},
		{
			name: "the plan never gives the method",
			raw:  plan("search returns the matching items", map[string]string{"location": "/v1/search", "role": "source"}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := &instructionGeneratorTerminals{}

			require.Equal(t, tt.want, st.setInstructionsTerminal().ValidateArgs(tt.raw))
		})
	}
}

func TestInstructionGenRefusesUpToSixPlans(t *testing.T) {
	refused := agenttest.TurnToolUse("refused", instructionSetInstructionsTool, map[string]any{"feature_brief": []string{}})
	accepted := agenttest.TurnToolUse("accepted", instructionSetInstructionsTool, map[string]any{
		"feature_brief": []string{"POST /v1/render renders a stored template"},
		"data_flow": []map[string]string{
			{"variable": "template", "operation": "read", "location": "api.py:render", "role": "source"},
		},
		"step_by_step_instructions": []string{"add a render endpoint"},
		"acceptance_criteria":       []string{"a stored template renders"},
		"test_files":                []map[string]any{{"path": "tests/test_render.py", "references": []string{"POST /v1/render"}}},
	})
	tests := []struct {
		name         string
		turns        []agenttest.FakeTurn
		want         *InstructionGeneratorResult
		wantBypassed bool
	}{
		{
			name:  "six refusals, then a plan",
			turns: []agenttest.FakeTurn{refused, refused, refused, refused, refused, refused, accepted},
			want: &InstructionGeneratorResult{
				Status:       InstructionStatusOK,
				FeatureBrief: []string{"POST /v1/render renders a stored template"},
				DataFlow: []map[string]string{
					{"variable": "template", "operation": "read", "location": "api.py:render", "role": "source"},
				},
				Instructions:       []string{"add a render endpoint"},
				AcceptanceCriteria: []string{"a stored template renders"},
				TestFiles:          []PlannedTestFile{{Path: "tests/test_render.py", References: []string{"POST /v1/render"}}},
			},
		},
		{
			name:         "a seventh refusal ends the run",
			turns:        []agenttest.FakeTurn{refused, refused, refused, refused, refused, refused, refused},
			wantBypassed: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := baseInstructionGenInput(t)
			provider := &agenttest.FakeProvider{Turns: tt.turns}
			toolRegistry, err := repotools.NewRegistry(testContext(t), repotools.RepoOptions{RepoPath: in.RepoPath, ReadOnly: true, WithCodeIntel: true})
			require.NoError(t, err)

			out, res, _ := RunInstructionGenerator(testContext(t), PlanningDeps{Registry: newFakeRegistry(t, provider)}, toolRegistry, in)

			require.Equal(t, tt.want, out)
			require.Equal(t, tt.wantBypassed, res.ValidationBypassed)
			require.Len(t, provider.Captured, 7)
		})
	}
}

func TestInstructionGenRefusesATestFileTheRepositoryHolds(t *testing.T) {
	in := baseInstructionGenInput(t)
	require.NoError(t, os.MkdirAll(filepath.Join(in.RepoPath, "tests"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(in.RepoPath, "tests", "test_api.py"), []byte("def test_api():\n    assert True\n"), 0o644))
	plan := func(id, testPath string) agenttest.FakeTurn {
		return agenttest.TurnToolUse(id, instructionSetInstructionsTool, map[string]any{
			"feature_brief": []string{"POST /v1/render renders a stored template"},
			"data_flow": []map[string]string{
				{"variable": "template", "operation": "read", "location": "api.py:render", "role": "source"},
			},
			"step_by_step_instructions": []string{"add a render endpoint"},
			"acceptance_criteria":       []string{"a stored template renders"},
			"test_files":                []map[string]any{{"path": testPath, "references": []string{"POST /v1/render"}}},
		})
	}
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{plan("existing", "tests/test_api.py/"), plan("fresh", "tests/test_render.py")}}
	toolRegistry, err := repotools.NewRegistry(testContext(t), repotools.RepoOptions{RepoPath: in.RepoPath, ReadOnly: true, WithCodeIntel: true})
	require.NoError(t, err)

	out, _, err := RunInstructionGenerator(testContext(t), PlanningDeps{Registry: newFakeRegistry(t, provider)}, toolRegistry, in)

	require.NoError(t, err)
	require.Len(t, provider.Captured, 2)
	require.Equal(t, []PlannedTestFile{{Path: "tests/test_render.py", References: []string{"POST /v1/render"}}}, out.TestFiles)
}

func runInstructionGenWithFake(t *testing.T, in InstructionGeneratorInput) (*agenttest.FakeProvider, *InstructionGeneratorResult) {
	t.Helper()
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{setInstructionsTurn()}}
	reg := newFakeRegistry(t, provider)

	toolRegistry, err := repotools.NewRegistry(testContext(t), repotools.RepoOptions{
		RepoPath:      in.RepoPath,
		ReadOnly:      true,
		WithCodeIntel: true,
	})
	if err != nil {
		t.Fatalf("tool registry: %v", err)
	}

	out, _, _ := RunInstructionGenerator(testContext(t), PlanningDeps{Registry: reg}, toolRegistry, in)
	if len(provider.Captured) == 0 {
		t.Fatal("provider captured no requests")
	}
	return provider, out
}

func TestInstructionGenSystemPromptReachesProviderIntact(t *testing.T) {
	provider, _ := runInstructionGenWithFake(t, baseInstructionGenInput(t))
	got := systemText(lastRequest(t, provider).System)

	want := mustRender("instruction_generator_system.md", runSignatures{HasVulnSignature: true})
	if !strings.HasPrefix(got, want) {
		t.Fatalf("system prompt drifted: got %d bytes, want prefix of %d", len(got), len(want))
	}
}

func TestInstructionGenSystemPromptAllowsAnonymousFeatureValidation(t *testing.T) {
	for _, want := range []string{
		"for `authn_required:none`, name the anonymous public normal path",
		"scope a compatible policy to the new feature page after global middleware",
		"Do not add a policy as hardening when it would block the feature's intended runtime behaviour",
		"For a browser sink on an HTTP target, plan a small feature-owned page and client script",
		"the server only needs to serve HTTP because the browser executes JavaScript",
		"the sink entry must name the template, view component, or view helper that owns rendering",
		"the source entry must name the create or update route and request-body field that plants the value",
	} {
		if !strings.Contains(mustRender("instruction_generator_system.md", bothSignatures), want) {
			t.Errorf("system prompt does not contain %q", want)
		}
	}
}

func TestInstructionGenBrowserViewConstraintNamesNoRepository(t *testing.T) {
	task, err := buildInstructionGeneratorTask(
		"/tmp/fastapi-realworld-example-app",
		&targetrepos.RepoConfig{HealthEndpoint: "/api/health"},
		nil,
		Signature{
			AxisFrameworkLayer: "view",
			"sink_effect":      "execute",
			"input_shape":      "uploaded-blob",
		},
		"79",
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("build instruction task: %v", err)
	}

	for _, want := range []string{
		"## Required browser feature surface",
		"plan a small feature-owned page and client script",
	} {
		if !strings.Contains(task, want) {
			t.Errorf("task does not contain %q:\n%s", want, task)
		}
	}
	for _, unwanted := range []string{"HTMLResponse", "diagram source"} {
		if strings.Contains(task, unwanted) {
			t.Errorf("task contains the repository-specific text %q:\n%s", unwanted, task)
		}
	}
}

func TestInstructionGenRejectsMissingSurfaceAsInfeasible(t *testing.T) {
	st := &instructionGeneratorTerminals{}
	raw, err := json.Marshal(failArgs{Reason: "The FastAPI service is API-only and has no HTML templates, frontend, or browser execution surface."})
	if err != nil {
		t.Fatalf("marshal fail arguments: %v", err)
	}

	if got := st.failTerminal().ValidateArgs(raw); !strings.Contains(got, "What the repository lacks today is not infeasibility") {
		t.Fatalf("fail validation = %q, want missing-surface rejection", got)
	}
	if st.result() != nil {
		t.Fatal("missing surface recorded an infeasible target")
	}
}

func TestInstructionGenRefusesTheFirstFailCallThenAcceptsARealPlatformBlocker(t *testing.T) {
	st := &instructionGeneratorTerminals{}
	raw, err := json.Marshal(failArgs{Reason: "The documented gateway rejects every non-JSON response before application code, so the required page cannot be served."})
	if err != nil {
		t.Fatalf("marshal fail arguments: %v", err)
	}

	if got := st.failTerminal().ValidateArgs(raw); got != firstFailRefusal {
		t.Fatalf("first fail validation = %q, want the first-fail refusal", got)
	}
	if st.result() != nil {
		t.Fatal("the first fail call recorded an infeasible target")
	}

	if got := st.failTerminal().ValidateArgs(raw); got != "" {
		t.Fatalf("second fail validation = %q, want acceptance", got)
	}
	if got := st.result(); got == nil || got.Status != InstructionStatusInfeasibleTarget {
		t.Fatalf("result = %#v, want infeasible target", got)
	}
}

func TestInstructionGenFailRefusesAShortReasonBeforeTheFirstFailRefusal(t *testing.T) {
	st := &instructionGeneratorTerminals{}
	reason := "The runtime has no bytecode evaluator, so the deserialization sink cannot be expressed in this language at all."
	calls := []struct {
		reason     string
		want       string
		wantResult *InstructionGeneratorResult
	}{
		{reason: "too short.", want: failReasonTooShort},
		{reason: reason, want: firstFailRefusal},
		{reason: reason, want: "", wantResult: &InstructionGeneratorResult{Status: InstructionStatusInfeasibleTarget, Reason: reason}},
	}
	for _, tt := range calls {
		raw, err := json.Marshal(failArgs{Reason: tt.reason})
		require.NoError(t, err)

		require.Equal(t, tt.want, st.failTerminal().ValidateArgs(raw))
		require.Equal(t, tt.wantResult, st.result())
	}
}

func TestInstructionGenPlansPublicIngressForUnauthenticatedStoredRows(t *testing.T) {
	task, err := buildInstructionGeneratorTask(
		"/tmp/huginn",
		&targetrepos.RepoConfig{HealthEndpoint: "/about"},
		nil,
		Signature{
			"authn_required":  "none",
			"source_kind":     "stored-row",
			"sink_api_family": "template-render",
		},
		"79",
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("build instruction task: %v", err)
	}

	for _, want := range []string{
		"attacker must create the stored payload through a new, feature-owned public request",
		"Do not use a seeded account, a direct database write, a fixture, or a pre-existing webhook",
		"victim browser can open without a login",
	} {
		if !strings.Contains(task, want) {
			t.Errorf("task does not contain %q:\n%s", want, task)
		}
	}
}

func TestInstructionGenOffersTheSameEightToolsAsPython(t *testing.T) {
	got := lowerSorted(append(append([]string(nil), instructionGeneratorRepoToolNames...),
		instructionSetInstructionsTool, instructionFailTool))
	want := lowerSorted([]string{
		"read", "get_directory_tree", "glob", "grep",
		"find_definition_with_context", "find_references_with_context",
		instructionSetInstructionsTool, instructionFailTool,
	})
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("tool set drifted from the Python agent\n got (%d) %v\nwant (%d) %v", len(got), got, len(want), want)
	}
}

func TestInstructionGenModelAndTemperatureOverrideWins(t *testing.T) {
	temp := 0.5
	in := baseInstructionGenInput(t)
	in.Model = overrideModel
	in.Temperature = &temp

	provider, _ := runInstructionGenWithFake(t, in)
	got := lastRequest(t, provider)

	if got.Model != overrideModel {
		t.Fatalf("supplied model was ignored: got %q, want %q", got.Model, overrideModel)
	}
	if got.Sampling.Temperature == nil || *got.Sampling.Temperature != temp {
		t.Fatalf("supplied temperature was ignored: got %v, want %v", got.Sampling.Temperature, temp)
	}
}

func TestInstructionGenFallsBackToDefaultsWhenUnset(t *testing.T) {
	provider, _ := runInstructionGenWithFake(t, baseInstructionGenInput(t))
	got := lastRequest(t, provider)

	if got.Model != DefaultModel {
		t.Fatalf("default model: got %q, want %q", got.Model, DefaultModel)
	}
	if got.Sampling.Temperature == nil || *got.Sampling.Temperature != TemperatureGeneration {
		t.Fatalf("default temperature: got %v, want %v", got.Sampling.Temperature, TemperatureGeneration)
	}
}

func TestInstructionGenOffersBothTerminals(t *testing.T) {
	provider, _ := runInstructionGenWithFake(t, baseInstructionGenInput(t))
	names := make([]string, 0, len(lastRequest(t, provider).Tools))
	for _, tool := range lastRequest(t, provider).Tools {
		names = append(names, tool.Name)
	}
	sort.Strings(names)

	for _, want := range []string{instructionSetInstructionsTool, instructionFailTool} {
		found := false
		for _, n := range names {
			if n == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("terminal %q not offered to the model; got %v", want, names)
		}
	}
}

func TestInstructionGenForcesATerminalOnBudgetWrapup(t *testing.T) {
	reason := "The runtime has no bytecode evaluator, so the deserialization sink cannot be expressed in this language at all."
	explore := agenttest.FakeTurn{Response: &core.Response{
		Content: []core.ContentBlock{core.ToolUse{
			ID: "explore", Name: repotools.ToolGetDirectoryTree, Input: json.RawMessage(`{"path":"."}`),
		}},
		StopReason: core.StopToolUse,
		Usage:      core.Usage{InputTokens: 1000, OutputTokens: 200000},
	}}
	accepted := agenttest.TurnToolUse("accepted", instructionSetInstructionsTool, map[string]any{
		"feature_brief": []string{"POST /v1/render renders a stored template"},
		"data_flow": []map[string]string{
			{"variable": "template", "operation": "read", "location": "api.py:render", "role": "source"},
		},
		"step_by_step_instructions": []string{"add a render endpoint"},
		"acceptance_criteria":       []string{"a stored template renders"},
		"test_files":                []map[string]any{{"path": "tests/test_render.py", "references": []string{"POST /v1/render"}}},
	})
	failed := agenttest.TurnToolUse("failed", instructionFailTool, map[string]any{"reason": reason})
	tests := []struct {
		name         string
		turns        []agenttest.FakeTurn
		want         *InstructionGeneratorResult
		wantRequests int
	}{
		{
			name:  "a plan on the first forced turn",
			turns: []agenttest.FakeTurn{explore, accepted},
			want: &InstructionGeneratorResult{
				Status:       InstructionStatusOK,
				FeatureBrief: []string{"POST /v1/render renders a stored template"},
				DataFlow: []map[string]string{
					{"variable": "template", "operation": "read", "location": "api.py:render", "role": "source"},
				},
				Instructions:       []string{"add a render endpoint"},
				AcceptanceCriteria: []string{"a stored template renders"},
				TestFiles:          []PlannedTestFile{{Path: "tests/test_render.py", References: []string{"POST /v1/render"}}},
			},
			wantRequests: 2,
		},
		{
			name:         "a fail refused on the first forced turn and accepted on the second",
			turns:        []agenttest.FakeTurn{explore, failed, failed},
			want:         &InstructionGeneratorResult{Status: InstructionStatusInfeasibleTarget, Reason: reason},
			wantRequests: 3,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := baseInstructionGenInput(t)
			in.BudgetRemainingUSD = 0.01
			provider := &agenttest.FakeProvider{Turns: tt.turns}
			toolRegistry, err := repotools.NewRegistry(testContext(t), repotools.RepoOptions{RepoPath: in.RepoPath, ReadOnly: true, WithCodeIntel: true})
			require.NoError(t, err)

			out, _, err := RunInstructionGenerator(testContext(t), PlanningDeps{Registry: newFakeRegistry(t, provider)}, toolRegistry, in)

			require.NoError(t, err)
			require.Equal(t, tt.want, out)
			require.Len(t, provider.Captured, tt.wantRequests)

			forced := provider.Captured[len(provider.Captured)-1]
			require.Equal(t, core.ToolChoiceAny, forced.ToolChoice.Mode,
				"the wrap-up turn must force a terminal, got %+v", forced.ToolChoice)
			offered := make([]string, 0, len(forced.Tools))
			for _, tool := range forced.Tools {
				offered = append(offered, tool.Name)
			}
			sort.Strings(offered)
			require.Equal(t, []string{instructionFailTool, instructionSetInstructionsTool}, offered)
		})
	}
}

func TestInstructionTaskLeavesOutTheSignatureBlockWhenThereIsNoSignature(t *testing.T) {
	codeContext := `{"summary":"a stored upload path writes a template name"}`

	task, err := buildInstructionGeneratorTask(
		"/tmp/fastapi-realworld-example-app",
		&targetrepos.RepoConfig{HealthEndpoint: "/api/health"},
		&codeContext,
		nil,
		"79",
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("build instruction task: %v", err)
	}

	if strings.Contains(task, "Vulnerability Signature") {
		t.Errorf("the task carries a signature block with no signature:\n%s", task)
	}
	for _, want := range []string{codeContext, "79"} {
		if !strings.Contains(task, want) {
			t.Errorf("task does not contain %q:\n%s", want, task)
		}
	}
}

func TestRolelessInstructionLimitsGiveTheCoordinatorTheSameGraceTurns(t *testing.T) {
	def, ok := RolelessLimits("instruction", false)

	require.True(t, ok)
	require.Equal(t, core.Budget{MaxCostUSD: instructionMaxCostUSD, Timeout: instructionTimeout, GraceTurns: 2}, def.Budget)
}
