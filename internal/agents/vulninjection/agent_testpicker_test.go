package vulninjection

import (
	"strings"
	"testing"

	"graftyvul/pkg/agent/agenttest"
)

func testPickerCandidates() []string {
	return []string{
		"src/test/java/a/DefaultFileItemTest.java",
		"src/test/java/a/DiskFileItemSerializeTest.java",
		"src/test/java/a/ServletFileUploadTest.java",
	}
}

func testPickerInput() TestPickerInput {
	return TestPickerInput{
		FilePath:   "src/main/java/a/DiskFileItem.java",
		Summary:    "the repository path is taken from a serialised field and never validated",
		DataFlow:   "serialised repository -> DiskFileItem.getTempFile -> File",
		Candidates: testPickerCandidates(),
	}
}

func pickTurn(paths ...string) agenttest.FakeTurn {
	relevant := make([]map[string]string, 0, len(paths))
	for _, path := range paths {
		relevant = append(relevant, map[string]string{"path": path, "why": "exercises the upload feature"})
	}
	return agenttest.TurnToolUse("pick", testPickerSubmitTool, map[string]any{"relevant": relevant})
}

func TestTestPickerReturnsTheNamedPaths(t *testing.T) {
	want := []string{testPickerCandidates()[0], testPickerCandidates()[2]}
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{pickTurn(want...)}}
	reg := newFakeRegistry(t, provider)

	got, _, err := RunTestPicker(testContext(t), PlanningDeps{Registry: reg}, testPickerInput())
	if err != nil {
		t.Fatalf("RunTestPicker: %v", err)
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("paths = %v, want %v", got, want)
	}

	req := lastRequest(t, provider)
	if req.Model != DefaultModel {
		t.Errorf("model = %q, want the graftyvul default %q", req.Model, DefaultModel)
	}
	if req.Sampling.Temperature == nil || *req.Sampling.Temperature != TemperatureDetection {
		t.Errorf("temperature = %v, want %v", req.Sampling.Temperature, TemperatureDetection)
	}
}

func TestTestPickerAcceptsAnEmptySelection(t *testing.T) {
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{pickTurn()}}
	reg := newFakeRegistry(t, provider)

	got, _, err := RunTestPicker(testContext(t), PlanningDeps{Registry: reg}, testPickerInput())
	if err != nil {
		t.Fatalf("RunTestPicker: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("paths = %v, want none", got)
	}
}

func TestTestPickerAsksNothingWithoutCandidates(t *testing.T) {
	provider := &agenttest.FakeProvider{Turns: []agenttest.FakeTurn{pickTurn()}}
	reg := newFakeRegistry(t, provider)

	in := testPickerInput()
	in.Candidates = nil

	got, res, err := RunTestPicker(testContext(t), PlanningDeps{Registry: reg}, in)
	if err != nil || got != nil || res != nil {
		t.Fatalf("RunTestPicker = %v, %v, %v, want no call and no answer", got, res, err)
	}
	if len(provider.Captured) != 0 {
		t.Errorf("the provider saw %d requests, want none", len(provider.Captured))
	}
}

func TestTestPickerValidatorNamesWhatIsWrong(t *testing.T) {
	offered := map[string]bool{"a_test.go": true, "b_test.go": true}

	cases := []struct {
		name string
		out  TestPickerOutput
		want string
	}{
		{
			name: "a path that was not offered",
			out:  TestPickerOutput{Relevant: []PickedTest{{Path: "invented_test.go", Why: "x"}}},
			want: "was not in the candidates list",
		},
		{
			name: "the same path twice",
			out: TestPickerOutput{Relevant: []PickedTest{
				{Path: "a_test.go", Why: "x"},
				{Path: "a_test.go", Why: "y"},
			}},
			want: "appears more than once",
		},
		{
			name: "a blank path",
			out:  TestPickerOutput{Relevant: []PickedTest{{Path: "   ", Why: "x"}}},
			want: "every entry needs a path",
		},
		{
			name: "no reason",
			out:  TestPickerOutput{Relevant: []PickedTest{{Path: "a_test.go", Why: " "}}},
			want: "needs one sentence",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reason := c.out.validate(offered)
			if !strings.Contains(reason, c.want) {
				t.Errorf("reason = %q, want it to mention %q", reason, c.want)
			}
		})
	}

	valid := TestPickerOutput{Relevant: []PickedTest{{Path: "a_test.go", Why: "covers upload"}}}
	if reason := valid.validate(offered); reason != "" {
		t.Errorf("a valid selection was rejected: %s", reason)
	}

	many := TestPickerOutput{}
	wide := map[string]bool{}
	for i := range 9 {
		path := "case" + string(rune('a'+i)) + "_test.go"
		wide[path] = true
		many.Relevant = append(many.Relevant, PickedTest{Path: path, Why: "covers upload"})
	}
	if reason := many.validate(wide); reason != "" {
		t.Errorf("a selection of %d files was rejected: %s", len(many.Relevant), reason)
	}
	if reason := (TestPickerOutput{}).validate(offered); reason != "" {
		t.Errorf("an empty selection was rejected: %s", reason)
	}
}

func TestTestPickerTaskCapsTheCandidateList(t *testing.T) {
	in := testPickerInput()
	in.Candidates = make([]string, 0, maxTestCandidates+10)
	for i := range maxTestCandidates + 10 {
		in.Candidates = append(in.Candidates, "src/test/java/a/Case"+string(rune('A'+i%26))+"_"+itoa(i)+"Test.java")
	}

	task := buildTestPickerTask(in)

	if !strings.Contains(task, in.Candidates[maxTestCandidates-1]) {
		t.Error("the task dropped a candidate inside the cap")
	}
	if strings.Contains(task, in.Candidates[maxTestCandidates]) {
		t.Error("the task carried a candidate past the cap")
	}
}

func TestTestPickerPromptGoldens(t *testing.T) {
	agenttest.AssertPromptGolden(t, *updateGolden, "test_picker_system.golden", testPickerSystemPrompt)
	agenttest.AssertPromptGolden(t, *updateGolden, "test_picker_task.golden", buildTestPickerTask(testPickerInput()))
}

func TestTestPickerIsRegisteredAsAPrompt(t *testing.T) {
	if got := SystemPrompts()["test_picker"]; got != testPickerSystemPrompt {
		t.Error("the test picker's system prompt is not in SystemPrompts, so provenance would not record it")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
