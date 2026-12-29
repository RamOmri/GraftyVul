package vulninjection

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	agent "graftyvul/internal/agents/vulninjection"
	"graftyvul/internal/targetrepos"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/lib/testctx"
	"graftyvul/pkg/tools/fstools"
)

func TestWriteTestFilesRefusesTheGitFolder(t *testing.T) {
	repo := t.TempDir()
	head := filepath.Join(repo, ".git", "HEAD")
	require.NoError(t, os.MkdirAll(filepath.Dir(head), 0o755))
	require.NoError(t, os.WriteFile(head, []byte("ref: refs/heads/main\n"), 0o644))

	err := writeTestFiles(repo, []agent.WrittenTestFile{{Path: ".git/HEAD", Content: "assert True\n"}})

	require.ErrorIs(t, err, fstools.ErrGitDirectory)
	got, readErr := os.ReadFile(head)
	require.NoError(t, readErr)
	require.Equal(t, "ref: refs/heads/main\n", string(got))
}

type stagedFeatureAgents struct {
	scriptedAgents
	write    func(agent.FeatureTestWriterInput) *agent.FeatureTestWriterOutput
	review   func(agent.FeatureTestReviewerInput) *agent.FeatureTestReviewerOutput
	writeErr error
}

func (s *stagedFeatureAgents) FeatureTestWriter(
	_ context.Context,
	in agent.FeatureTestWriterInput,
) (*agent.FeatureTestWriterOutput, *core.RunResult, error) {
	s.testWriterRuns++
	out := s.write(in)
	return out, &core.RunResult{}, s.writeErr
}

func (s *stagedFeatureAgents) FeatureTestReviewer(
	_ context.Context,
	in agent.FeatureTestReviewerInput,
) (*agent.FeatureTestReviewerOutput, *core.RunResult, error) {
	s.testReviewerRuns++
	return s.review(in), &core.RunResult{}, nil
}

type historyFeatureAgents struct {
	scriptedAgents
	histories [][]agent.ChatMessage
	verdicts  []agent.FeatureTestReviewerOutput
}

func (h *historyFeatureAgents) FeatureTestWriter(
	_ context.Context,
	in agent.FeatureTestWriterInput,
) (*agent.FeatureTestWriterOutput, *core.RunResult, error) {
	h.histories = append(h.histories, in.ChatHistory)
	attempt := len(h.histories)
	return &agent.FeatureTestWriterOutput{
			Status: agent.FeatureTestWriterStatusOK,
			Files:  []agent.WrittenTestFile{{Path: "tests/filter_test.go", Content: "package tests\n"}},
		}, &core.RunResult{Messages: []core.Message{
			{Role: core.RoleSystem, Content: []core.ContentBlock{core.Text{Text: "writer system prompt"}}},
			{Role: core.RoleUser, Content: []core.ContentBlock{core.Text{Text: fmt.Sprintf("task for attempt %d", attempt)}}},
			{Role: core.RoleAssistant, Content: []core.ContentBlock{core.ToolUse{ID: "1", Name: "write_test_file"}}},
			{Role: core.RoleUser, Content: []core.ContentBlock{core.ToolResult{
				ToolUseID: "1",
				Name:      "write_test_file",
				Content:   []core.ContentBlock{core.Text{Text: fmt.Sprintf("staged attempt %d", attempt)}},
			}}},
		}}, nil
}

func (h *historyFeatureAgents) FeatureTestReviewer(
	context.Context,
	agent.FeatureTestReviewerInput,
) (*agent.FeatureTestReviewerOutput, *core.RunResult, error) {
	verdict := h.verdicts[0]
	h.verdicts = h.verdicts[1:]
	return &verdict, &core.RunResult{}, nil
}

func TestFeatureTestWriterRetriesSeeEachEarlierAttemptOnce(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	repoPath := testRepoBase(t)
	require.NoError(t, os.Mkdir(filepath.Join(repoPath, "tests"), 0o755))
	agents := &historyFeatureAgents{verdicts: []agent.FeatureTestReviewerOutput{
		{Passed: false, Feedback: "assert the filtered count"},
		{Passed: false, Feedback: "use the planned route"},
		{Passed: true},
	}}
	wf := New(Deps{Agents: agents, Topology: fakeTopology{}})
	turns := func(attempt int) []agent.ChatMessage {
		return []agent.ChatMessage{
			{Role: "assistant", Content: "You called the write_test_file tool."},
			{Role: "user", Content: fmt.Sprintf("The write_test_file tool returned: staged attempt %d", attempt)},
		}
	}

	_, err := wf.writeFeatureTests(ctx, baseRequest(), repoPath,
		targetrepos.RepoConfig{}, nil, injectionPlan{}, &Result{}, featureTests{}, "")

	require.NoError(t, err)
	require.Equal(t, [][]agent.ChatMessage{
		nil,
		turns(1),
		append(append(turns(1), agent.ChatMessage{Role: "user", Content: "[FEEDBACK ON THE PREVIOUS ATTEMPT]\nassert the filtered count"}), turns(2)...),
	}, agents.histories)
}

func TestFeatureTestsMaterializeOnlyTheApprovedCandidate(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	repoPath := testRepoBase(t)
	testDir := filepath.Join(repoPath, "tests")
	require.NoError(t, os.Mkdir(testDir, 0o755))

	originalPath := filepath.Join(testDir, "existing_test.go")
	const original = "package tests\n// original fixture\n"
	require.NoError(t, os.WriteFile(originalPath, []byte(original), 0o640))

	rejected := []agent.WrittenTestFile{
		{Path: "tests/invalid_test.go", Content: "invalid candidate"},
		{Path: "tests/existing_test.go", Content: "rejected replacement"},
	}
	approved := []agent.WrittenTestFile{{
		Path: "tests/Git_test.go",
		Content: "package tests\nimport \"testing\"\n" +
			"func TestGit(t *testing.T) { t.Fatal(\"feature missing\") }\n",
	}}
	plannedTestFiles := []agent.PlannedTestFile{{
		Path:       "tests/Git_test.go",
		References: []string{"NewGit() *Git"},
	}}
	agents := &stagedFeatureAgents{}
	agents.write = func(
		in agent.FeatureTestWriterInput,
	) *agent.FeatureTestWriterOutput {
		require.Equal(t, plannedTestFiles, in.PlannedTestFiles)
		require.LessOrEqual(t, agents.testWriterRuns, 2)
		files := rejected
		if agents.testWriterRuns == 2 {
			files = approved
		}
		return &agent.FeatureTestWriterOutput{
			Status: agent.FeatureTestWriterStatusOK,
			Files:  files,
		}
	}
	agents.review = func(
		in agent.FeatureTestReviewerInput,
	) *agent.FeatureTestReviewerOutput {
		require.Equal(t, repoPath, in.RepoPath)
		require.Equal(t, plannedTestFiles, in.PlannedTestFiles)
		require.NoFileExists(t, filepath.Join(testDir, "invalid_test.go"))
		require.NoFileExists(t, filepath.Join(testDir, "Git_test.go"))
		body, err := os.ReadFile(originalPath)
		require.NoError(t, err)
		require.Equal(t, original, string(body))

		if agents.testReviewerRuns == 1 {
			require.Equal(t, rejected, in.WrittenTests)
			return &agent.FeatureTestReviewerOutput{
				Passed:   false,
				Feedback: "correct the existing logger constructor call",
			}
		}
		require.Equal(t, approved, in.WrittenTests)
		return &agent.FeatureTestReviewerOutput{Passed: true}
	}
	wf := New(Deps{Agents: agents, Topology: fakeTopology{}})

	written, err := wf.writeFeatureTests(ctx, baseRequest(), repoPath,
		targetrepos.RepoConfig{}, nil, injectionPlan{testFiles: plannedTestFiles}, &Result{}, featureTests{}, "")

	require.NoError(t, err)
	require.Equal(t, approved, written.files)
	require.Equal(t, 2, agents.testWriterRuns)
	require.Equal(t, 2, agents.testReviewerRuns)
	require.NoFileExists(t, filepath.Join(testDir, "invalid_test.go"))
	body, err := os.ReadFile(originalPath)
	require.NoError(t, err)
	require.Equal(t, original, string(body))
	info, err := os.Stat(originalPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o640), info.Mode().Perm())

	approvedPath := filepath.Join(repoPath, approved[0].Path)
	body, err = os.ReadFile(approvedPath)
	require.NoError(t, err)
	require.Equal(t, approved[0].Content, string(body))
	info, err = os.Stat(approvedPath)
	require.NoError(t, err)
	require.Zero(t, info.Mode().Perm()&0o222)
	info, err = os.Stat(testDir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o755), info.Mode().Perm(),
		"the injector adds the feature's Go source to the folder of its tests")
}

type scriptedSuite struct {
	fakeTopology
	outputs []string
}

func (s *scriptedSuite) RunSuite(context.Context, string, string, string) (targetrepos.TopologyProbe, error) {
	output := s.outputs[0]
	s.outputs = s.outputs[1:]
	return targetrepos.TopologyProbe{Realized: true, TestOutput: output}, nil
}

func TestFeatureTestsThatCannotCompileGoBackToTheWriter(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	repoPath := testRepoBase(t)
	planned := []agent.PlannedTestFile{{Path: "svc/search_test.go", References: []string{"Search(query string) ([]Item, error)"}}}
	attempts := []agent.WrittenTestFile{
		{Path: "svc/search_test.go", Content: "package svc\n\nvar first = 1\n"},
		{Path: "svc/search_test.go", Content: "package svc\n\nvar second = 2\n"},
	}
	const (
		unfixable = "svc/search_test.go:7:2: declared and not used: unused"
		missing   = "svc/search_test.go:9:15: undefined: Search\nFAIL\texample.com/svc [build failed]\n"
	)
	var feedback []string
	agents := &stagedFeatureAgents{}
	agents.write = func(in agent.FeatureTestWriterInput) *agent.FeatureTestWriterOutput {
		require.NoFileExists(t, filepath.Join(repoPath, "svc", "search_test.go"))
		feedback = append(feedback, in.Feedback)
		return &agent.FeatureTestWriterOutput{
			Status: agent.FeatureTestWriterStatusOK,
			Files:  attempts[agents.testWriterRuns-1 : agents.testWriterRuns],
		}
	}
	agents.review = func(agent.FeatureTestReviewerInput) *agent.FeatureTestReviewerOutput {
		return &agent.FeatureTestReviewerOutput{Passed: true}
	}
	suite := &scriptedSuite{outputs: []string{
		"# example.com/svc [example.com/svc.test]\n" + unfixable + "\nFAIL\texample.com/svc [build failed]\n",
		missing,
	}}
	wf := New(Deps{Agents: agents, Topology: suite})

	written, err := wf.writeFeatureTests(ctx, baseRequest(), repoPath,
		targetrepos.RepoConfig{}, nil, injectionPlan{testFiles: planned}, &Result{}, featureTests{}, "")

	require.NoError(t, err)
	require.Equal(t, attempts[1:], written.files)
	require.Equal(t, missing, written.redRunOutput)
	require.Equal(t, []string{"", unfixableCompileFeedback([]string{unfixable})}, feedback)
	require.Equal(t, 1, wf.testWriterRetries)
}

func TestFeatureTestWriterFeedbackStaysOutOfReview(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	repoPath := testRepoBase(t)
	const (
		injectorFeedback = "the injector claims the test must omit its response assertion"
		writerFeedback   = "the writer could not finish the first revision"
	)
	files := []agent.WrittenTestFile{{Path: "feature.test.ts", Content: "expect(feature()).toBeTruthy()"}}
	outputs := []agent.FeatureTestWriterOutput{
		{Status: agent.FeatureTestWriterStatusNoSubmit, Files: files, Error: writerFeedback},
		{Status: agent.FeatureTestWriterStatusOK, Files: files},
	}
	var writerInputs []agent.FeatureTestWriterInput
	agents := &stagedFeatureAgents{
		write: func(in agent.FeatureTestWriterInput) *agent.FeatureTestWriterOutput {
			writerInputs = append(writerInputs, in)
			return &outputs[len(writerInputs)-1]
		},
		review: func(in agent.FeatureTestReviewerInput) *agent.FeatureTestReviewerOutput {
			require.Equal(t, files, in.WrittenTests)
			return &agent.FeatureTestReviewerOutput{Passed: true}
		},
	}
	wf := New(Deps{Agents: agents, Topology: fakeTopology{}})

	written, err := wf.writeFeatureTests(ctx, baseRequest(), repoPath,
		targetrepos.RepoConfig{}, nil, injectionPlan{}, &Result{}, featureTests{}, injectorFeedback)

	require.NoError(t, err)
	require.Equal(t, files, written.files)
	require.Equal(t, []string{injectorFeedback, writerFeedback}, written.feedback)
	require.Len(t, writerInputs, 2)
	require.Equal(t, injectorFeedback, writerInputs[0].Feedback)
	require.Equal(t, injectorFeedback+"\n\nLatest test-writing attempt:\n"+writerFeedback, writerInputs[1].Feedback)
	require.Equal(t, files, writerInputs[1].PreviousFiles)
	require.Equal(t, 1, agents.testReviewerRuns)
}

func TestUnacceptedFeatureTestsLeaveTheCheckoutUntouched(t *testing.T) {
	tests := []struct {
		name    string
		status  string
		reviews int
		writes  int
	}{
		{
			name:   "writer failed",
			status: agent.FeatureTestWriterStatusFailed,
			writes: 1,
		},
		{
			name:   "writer did not submit",
			status: agent.FeatureTestWriterStatusNoSubmit,
			writes: maxFeatureTestAttempts,
		},
		{
			name:    "reviewer rejected",
			status:  agent.FeatureTestWriterStatusOK,
			reviews: 1 + maxTestWriterRetries,
			writes:  1 + maxTestWriterRetries,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testctx.GetTestLogger(t)
			repoPath := testRepoBase(t)
			originalPath := filepath.Join(repoPath, "existing_test.go")
			const original = "package tests\n// original fixture\n"
			require.NoError(t, os.WriteFile(originalPath,
				[]byte(original), 0o640))

			agents := &stagedFeatureAgents{
				write: func(agent.FeatureTestWriterInput) *agent.FeatureTestWriterOutput {
					return &agent.FeatureTestWriterOutput{
						Status: tt.status,
						Error:  "tests cannot be submitted",
						Files: []agent.WrittenTestFile{
							{Path: "git_test.go", Content: "rejected new test"},
							{Path: "existing_test.go", Content: "rejected replacement"},
						},
					}
				},
				review: func(
					agent.FeatureTestReviewerInput,
				) *agent.FeatureTestReviewerOutput {
					return &agent.FeatureTestReviewerOutput{
						Passed:   false,
						Feedback: "constructor returns two values",
					}
				},
			}
			wf := New(Deps{Agents: agents, Topology: fakeTopology{}})

			written, err := wf.writeFeatureTests(ctx, baseRequest(), repoPath,
				targetrepos.RepoConfig{}, nil, injectionPlan{}, &Result{}, featureTests{}, "")

			require.Error(t, err)
			component, ok := ComponentOf(err)
			require.True(t, ok)
			require.Equal(t, ComponentFeatureTests, component)
			require.Empty(t, written.files)
			require.Equal(t, tt.writes, agents.testWriterRuns)
			require.Equal(t, tt.reviews, agents.testReviewerRuns)
			require.NoFileExists(t, filepath.Join(repoPath, "git_test.go"))
			body, err := os.ReadFile(originalPath)
			require.NoError(t, err)
			require.Equal(t, original, string(body))
			info, err := os.Stat(originalPath)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o640), info.Mode().Perm())
		})
	}
}

func TestFeatureTestRevisionsRetainFilesAndFeedback(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	repoPath := testRepoBase(t)
	require.NoError(t, os.Mkdir(filepath.Join(repoPath, "tests"), 0o755))
	files := [][]agent.WrittenTestFile{
		{{Path: "tests/feature_test.go", Content: "first candidate"}},
		{{Path: "tests/feature_test.go", Content: "second candidate"}},
		{{Path: "tests/feature_test.go", Content: "partial correction"}},
	}
	issues := []string{
		"logger.NewLogger returns two values",
		"use the existing offline authentication fixture",
	}
	plan := injectionPlan{testFiles: []agent.PlannedTestFile{{
		Path: "tests/feature_test.go", References: []string{"NewFeature()"},
	}}}
	agents := &stagedFeatureAgents{}
	agents.write = func(
		in agent.FeatureTestWriterInput,
	) *agent.FeatureTestWriterOutput {
		agents.writeErr = nil
		index := agents.testWriterRuns - 1
		switch index {
		case 0:
			require.Empty(t, in.PreviousFiles)
			require.Empty(t, in.Feedback)
		case 1:
			require.Equal(t, files[0], in.PreviousFiles)
			require.Equal(t, issues[0], in.Feedback)
		case 2, 3:
			require.Equal(t, files[index-1], in.PreviousFiles)
			for _, issue := range issues {
				require.Equal(t, 1, strings.Count(in.Feedback, issue))
			}
		default:
			t.Fatal("unexpected additional writer attempt")
		}
		if index == 2 {
			agents.writeErr = core.ErrProviderRefusal
		}
		return &agent.FeatureTestWriterOutput{
			Status: agent.FeatureTestWriterStatusOK,
			Files:  files[min(index, 2)],
		}
	}
	agents.review = func(
		in agent.FeatureTestReviewerInput,
	) *agent.FeatureTestReviewerOutput {
		require.Equal(t, plan.testFiles, in.PlannedTestFiles)
		index := agents.testReviewerRuns - 1
		require.Equal(t, files[index], in.WrittenTests)
		if index < len(issues) {
			return &agent.FeatureTestReviewerOutput{
				Feedback: issues[index],
			}
		}
		return &agent.FeatureTestReviewerOutput{Passed: true}
	}
	wf := New(Deps{Agents: agents, Topology: fakeTopology{}})

	written, err := wf.writeFeatureTests(ctx, baseRequest(), repoPath,
		targetrepos.RepoConfig{}, nil, plan, &Result{}, featureTests{}, "")

	require.NoError(t, err)
	require.Equal(t, files[2], written.files)
	require.Equal(t, issues, written.feedback)
	require.Equal(t, 4, agents.testWriterRuns)
	require.Equal(t, 3, agents.testReviewerRuns)
}

func TestUnavailableFeatureReviewRetainsCandidate(t *testing.T) {
	tests := []struct {
		name        string
		unavailable int
		nilVerdict  bool
		wantReviews int
		wantError   bool
	}{
		{name: "retry once", unavailable: 1, wantReviews: 2},
		{
			name: "bounded retries", unavailable: maxFeatureTestReviewAttempts,
			wantReviews: maxFeatureTestReviewAttempts, wantError: true,
		},
		{
			name: "missing response", unavailable: maxFeatureTestReviewAttempts,
			nilVerdict: true, wantReviews: maxFeatureTestReviewAttempts,
			wantError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testctx.GetTestLogger(t)
			repoPath := testRepoBase(t)
			files := []agent.WrittenTestFile{{
				Path: "feature_test.go", Content: "unchanged candidate",
			}}
			agents := &stagedFeatureAgents{
				write: func(agent.FeatureTestWriterInput) *agent.FeatureTestWriterOutput {
					return &agent.FeatureTestWriterOutput{
						Status: agent.FeatureTestWriterStatusOK, Files: files,
					}
				},
			}
			agents.review = func(
				in agent.FeatureTestReviewerInput,
			) *agent.FeatureTestReviewerOutput {
				require.Equal(t, files, in.WrittenTests)
				require.NoFileExists(t, filepath.Join(repoPath, files[0].Path))
				if agents.testReviewerRuns <= tt.unavailable {
					if tt.nilVerdict {
						return nil
					}
					return &agent.FeatureTestReviewerOutput{
						Status: agent.FeatureTestReviewerStatusUnavailable,
					}
				}
				return &agent.FeatureTestReviewerOutput{Passed: true}
			}
			wf := New(Deps{Agents: agents, Topology: fakeTopology{}})

			written, err := wf.writeFeatureTests(ctx, baseRequest(), repoPath,
				targetrepos.RepoConfig{}, nil, injectionPlan{}, &Result{},
				featureTests{}, "")

			if tt.wantError {
				require.Error(t, err)
				component, ok := ComponentOf(err)
				require.True(t, ok)
				require.Equal(t, ComponentFeatureTestReviewer, component)
				require.Empty(t, written.files)
				require.NoFileExists(t, filepath.Join(repoPath, files[0].Path))
			} else {
				require.NoError(t, err)
				require.Equal(t, files, written.files)
			}
			require.Equal(t, 1, agents.testWriterRuns)
			require.Equal(t, tt.wantReviews, agents.testReviewerRuns)
			require.Zero(t, wf.testWriterRetries)
		})
	}
}

func TestFeatureTestStateSurvivesCheckoutReset(t *testing.T) {
	ctx := testctx.GetTestLogger(t)
	const diagnosis = "existing constructor returns two values"
	agents := &scriptedAgents{
		testReviewerRejectAttempts: 1,
		injectorTestsFailed:        1,
		injectorMessage:            diagnosis,
	}
	wf := newWorkflow(t, agents, &fakeBlobs{})

	res, err := wf.Run(ctx, baseRequest())

	require.NoError(t, err)
	require.Equal(t, StatusSuccess, res.Status)
	require.Len(t, agents.writerInputs, 3)
	require.Equal(t, agents.injectorTests[0], agents.writerInputs[2].PreviousFiles)
	feedback := agents.writerInputs[2].Feedback
	require.Contains(t, feedback, "the test pins an exact status code")
	require.Contains(t, feedback, diagnosis)
}
