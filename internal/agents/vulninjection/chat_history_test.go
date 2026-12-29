package vulninjection

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"graftyvul/pkg/agent/core"
)

var (
	historySystem = core.Message{Role: core.RoleSystem, Content: []core.ContentBlock{core.Text{Text: "You write feature tests."}}}
	historyTask   = core.Message{Role: core.RoleUser, Content: []core.ContentBlock{core.Text{Text: "Write the tests."}}}
	historyCall   = core.Message{Role: core.RoleAssistant, Content: []core.ContentBlock{
		core.Text{Text: "Staging the test."},
		core.ToolUse{ID: "1", Name: "write_test_file"},
	}}
	historyResult = core.Message{Role: core.RoleUser, Content: []core.ContentBlock{
		core.ToolResult{ToolUseID: "1", Name: "write_test_file", Content: []core.ContentBlock{core.Text{Text: "staged"}}},
	}}
	historySummary = core.Message{Role: core.RoleSystem, Content: []core.ContentBlock{core.Text{Text: "The writer read the handlers."}}}

	flatCall    = ChatMessage{Role: chatRoleAssistant, Content: "You called the write_test_file tool.\nMessage: Staging the test."}
	flatResult  = ChatMessage{Role: chatRoleUser, Content: "The write_test_file tool returned: staged"}
	flatSummary = ChatMessage{Role: chatRoleUser, Content: "[EARLIER CONTEXT SUMMARY]\nThe writer read the handlers."}
)

func TestFlattenTranscript(t *testing.T) {
	tests := []struct {
		name     string
		messages []core.Message
		want     []ChatMessage
	}{
		{
			name:     "the system prompt and the request are left out, because the next run sends both again",
			messages: []core.Message{historySystem, historyTask, historyCall, historyResult},
			want:     []ChatMessage{flatCall, flatResult},
		},
		{
			name: "a long tool result is cut, because the next run can read the file again",
			messages: []core.Message{historySystem, historyTask, historyCall, {Role: core.RoleUser, Content: []core.ContentBlock{
				core.ToolResult{ToolUseID: "1", Name: "Read", Content: []core.ContentBlock{core.Text{Text: strings.Repeat("é", 1500)}}},
			}}},
			want: []ChatMessage{flatCall, {Role: chatRoleUser, Content: "The Read tool returned: " + strings.Repeat("é", 1000) + " [cut]"}},
		},
		{
			name: "several calls in one turn and an unnamed result are sentences, not call markers",
			messages: []core.Message{historySystem, historyTask,
				{Role: core.RoleAssistant, Content: []core.ContentBlock{
					core.ToolUse{ID: "1", Name: "Read"}, core.ToolUse{ID: "2", Name: "Grep"}, core.ToolUse{ID: "3", Name: "submit"},
				}},
				{Role: core.RoleUser, Content: []core.ContentBlock{
					core.ToolResult{ToolUseID: "1", Content: []core.ContentBlock{core.Text{Text: "package main"}}},
				}},
			},
			want: []ChatMessage{
				{Role: chatRoleAssistant, Content: "You called the Read, Grep and submit tools."},
				{Role: chatRoleUser, Content: "A tool returned: package main"},
			},
		},
		{
			name:     "a compaction summary is kept and the request after it is left out",
			messages: []core.Message{historySystem, historySummary, historyTask, historyCall, historyResult},
			want:     []ChatMessage{flatSummary, flatCall, flatResult},
		},
		{
			name:     "a tool result that compaction left before the first reply is kept",
			messages: []core.Message{historySystem, historySummary, historyResult, historyCall},
			want:     []ChatMessage{flatSummary, flatResult, flatCall},
		},
		{
			name:     "a transcript with no system prompt still leaves out the request",
			messages: []core.Message{historyTask, historyCall, historyResult},
			want:     []ChatMessage{flatCall, flatResult},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, FlattenTranscript(tt.messages))
		})
	}
}

func TestNextHistory(t *testing.T) {
	earlier := []ChatMessage{{Role: chatRoleUser, Content: "The Read tool returned: earlier attempt"}}
	note := ChatMessage{Role: chatRoleUser, Content: "[FEEDBACK ON THE PREVIOUS ATTEMPT]\nAssert the filtered count."}
	tests := []struct {
		name     string
		messages []core.Message
		want     []ChatMessage
	}{
		{
			name:     "a run that was not compacted adds its turns after the earlier attempts",
			messages: []core.Message{historySystem, historyTask, historyCall, historyResult},
			want:     []ChatMessage{earlier[0], note, flatCall, flatResult},
		},
		{
			name:     "a compacted run starts the history again, because its summary covers the earlier attempts",
			messages: []core.Message{historySystem, historySummary, historyCall, historyResult},
			want:     []ChatMessage{note, flatSummary, flatCall, flatResult},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, NextHistory(earlier, "Assert the filtered count.", tt.messages))
		})
	}
}

func TestNextHistoryKeepsNotesPastTheLimit(t *testing.T) {
	note := ChatMessage{Role: chatRoleUser, Content: "[FEEDBACK ON THE PREVIOUS ATTEMPT]\nLog in before the request."}
	summary := ChatMessage{Role: chatRoleUser, Content: "[EARLIER CONTEXT SUMMARY]\nThe writer read the handlers."}
	turn := ChatMessage{Role: chatRoleAssistant, Content: strings.Repeat("a", 30000)}
	newer := ChatMessage{Role: chatRoleAssistant, Content: strings.Repeat("b", 30000)}
	oversized := ChatMessage{Role: chatRoleAssistant, Content: strings.Repeat("c", 70000)}

	tests := []struct {
		name    string
		history []ChatMessage
		want    []ChatMessage
	}{
		{
			name:    "notes, summaries and the code changed note stay while the oldest turns go",
			history: []ChatMessage{note, summary, turn, CodeChangedNote(), newer, flatCall},
			want:    []ChatMessage{note, summary, CodeChangedNote(), newer, flatCall},
		},
		{
			name:    "a newest turn larger than the limit is cut, not dropped",
			history: []ChatMessage{note, oversized},
			want: []ChatMessage{note, {Role: chatRoleAssistant,
				Content: strings.Repeat("c", maxHistoryChars-len(note.Content)) + " [cut]"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, newestWithin(tt.history, maxHistoryChars))
		})
	}
}

func TestFlattenTranscriptKeepsTheExploitVerdict(t *testing.T) {
	result := "outcome: failed\nretryable: true\nreturn_code: 1\nstderr: \"\"\nstdout: \"" + strings.Repeat("x", 1500) +
		"\"\nsuccess: false\nvalidation_message: the internal mock received no request"
	messages := []core.Message{historySystem, historyTask, historyCall, {Role: core.RoleUser, Content: []core.ContentBlock{
		core.ToolResult{ToolUseID: "1", Name: exploitScriptToolName, Content: []core.ContentBlock{core.Text{Text: result}}},
	}}}

	got := FlattenTranscript(messages)

	require.Equal(t, []ChatMessage{flatCall, {Role: chatRoleUser, Content: "The exploit_script tool returned: " +
		truncateRunes(result, maxHistoryToolResult) + " [cut]\nsuccess: false\nvalidation_message: the internal mock received no request"}}, got)
}

func TestNextHistoryDropsTheOldestTurnsPastTheLimit(t *testing.T) {
	oldest := ChatMessage{Role: chatRoleAssistant, Content: strings.Repeat("a", 30000)}
	older := ChatMessage{Role: chatRoleAssistant, Content: strings.Repeat("b", 29950)}
	messages := []core.Message{historySystem, historyTask, historyCall, historyResult}

	got := NextHistory([]ChatMessage{oldest, older}, "", messages)

	require.Equal(t, []ChatMessage{older, flatCall, flatResult}, got)
}

func TestAttemptTranscript(t *testing.T) {
	messages := []core.Message{historySystem, historyTask, historyCall, historyResult}
	tests := []struct {
		name     string
		feedback string
		want     []ChatMessage
	}{
		{
			name: "a first attempt has no feedback note",
			want: []ChatMessage{flatCall, flatResult},
		},
		{
			name:     "blank feedback adds no note",
			feedback: " \n",
			want:     []ChatMessage{flatCall, flatResult},
		},
		{
			name:     "the feedback the attempt answered comes before its turns",
			feedback: "Assert the filtered count.",
			want: []ChatMessage{
				{Role: chatRoleUser, Content: "[FEEDBACK ON THE PREVIOUS ATTEMPT]\nAssert the filtered count."},
				flatCall,
				flatResult,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, attemptTranscript(tt.feedback, messages))
		})
	}
}
