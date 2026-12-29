package vulninjection

import (
	"slices"
	"strings"

	"graftyvul/pkg/agent/core"
)

type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

const (
	chatRoleUser      = "user"
	chatRoleAssistant = "assistant"

	maxHistoryToolResult = 1000
	maxHistoryChars      = 60000

	codeChangedNote    = "[THE INJECTOR CHANGED THE CODE AFTER THIS ATTEMPT. THE DIFF IN THE REQUEST BELOW IS CURRENT.]"
	feedbackNoteHeader = "[FEEDBACK ON THE PREVIOUS ATTEMPT]\n"
	summaryNoteHeader  = "[EARLIER CONTEXT SUMMARY]\n"
)

func CodeChangedNote() ChatMessage {
	return ChatMessage{Role: chatRoleUser, Content: codeChangedNote}
}

func NextHistory(history []ChatMessage, feedback string, messages []core.Message) []ChatMessage {
	attempt := attemptTranscript(feedback, messages)
	if !compacted(messages) {
		attempt = append(history, attempt...)
	}
	return newestWithin(attempt, maxHistoryChars)
}

func newestWithin(history []ChatMessage, limit int) []ChatMessage {
	room := limit
	for _, msg := range history {
		if pinnedHistory(msg) {
			room -= len(msg.Content)
		}
	}

	var kept []ChatMessage
	keptTurn, full := false, false
	for i := len(history) - 1; i >= 0; i-- {
		msg := history[i]
		if !pinnedHistory(msg) {
			if full {
				continue
			}
			if len(msg.Content) > room {
				full = true
				if keptTurn || room <= 0 {
					continue
				}
				msg.Content = truncateRunes(msg.Content, room) + " [cut]"
			}
			room -= len(msg.Content)
			keptTurn = true
		}
		kept = append(kept, msg)
	}
	slices.Reverse(kept)
	return kept
}

func pinnedHistory(msg ChatMessage) bool {
	return msg.Role == chatRoleUser && (msg.Content == codeChangedNote ||
		strings.HasPrefix(msg.Content, feedbackNoteHeader) || strings.HasPrefix(msg.Content, summaryNoteHeader))
}

func attemptTranscript(feedback string, messages []core.Message) []ChatMessage {
	var out []ChatMessage
	if strings.TrimSpace(feedback) != "" {
		out = append(out, ChatMessage{Role: chatRoleUser, Content: feedbackNoteHeader + feedback})
	}
	return append(out, FlattenTranscript(messages)...)
}

func compacted(messages []core.Message) bool {
	for i, msg := range messages {
		if i > 0 && msg.Role == core.RoleSystem {
			return true
		}
	}
	return false
}

func FlattenTranscript(messages []core.Message) []ChatMessage {
	if len(messages) > 0 && messages[0].Role == core.RoleSystem {
		messages = messages[1:]
	}
	out := make([]ChatMessage, 0, len(messages))
	answered := false
	for _, msg := range messages {
		switch msg.Role {
		case core.RoleAssistant:
			answered = true
			text, toolNames := splitAssistant(msg.Content)
			if len(toolNames) > 0 {
				rendered := "You called " + calledTools(toolNames) + "."
				if text != "" {
					rendered += "\nMessage: " + text
				}
				out = append(out, ChatMessage{Role: chatRoleAssistant, Content: rendered})
			} else if text != "" {
				out = append(out, ChatMessage{Role: chatRoleAssistant, Content: text})
			}
		case core.RoleUser:
			if !answered && !holdsToolResult(msg.Content) {
				continue
			}
			out = append(out, flattenUser(msg.Content)...)
		case core.RoleSystem:
			if text := blockText(msg.Content); text != "" {
				out = append(out, ChatMessage{Role: chatRoleUser, Content: summaryNoteHeader + text})
			}
		}
	}
	return out
}

func holdsToolResult(blocks []core.ContentBlock) bool {
	for _, b := range blocks {
		if _, ok := b.(core.ToolResult); ok {
			return true
		}
	}
	return false
}

func splitAssistant(blocks []core.ContentBlock) (string, []string) {
	var text []string
	var toolNames []string
	for _, b := range blocks {
		switch v := b.(type) {
		case core.Text:
			if v.Text != "" {
				text = append(text, v.Text)
			}
		case core.ToolUse:
			name := v.Name
			if name == "" {
				name = "unknown"
			}
			toolNames = append(toolNames, name)
		}
	}
	return strings.Join(text, "\n"), toolNames
}

func calledTools(names []string) string {
	if len(names) == 1 {
		return "the " + names[0] + " tool"
	}
	return "the " + strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1] + " tools"
}

func flattenUser(blocks []core.ContentBlock) []ChatMessage {
	var out []ChatMessage
	var text []string
	for _, b := range blocks {
		switch v := b.(type) {
		case core.Text:
			if v.Text != "" {
				text = append(text, v.Text)
			}
		case core.ToolResult:
			returned := "A tool returned: "
			if v.Name != "" {
				returned = "The " + v.Name + " tool returned: "
			}
			out = append(out, ChatMessage{
				Role:    chatRoleUser,
				Content: returned + historyToolResult(v.Name, blockText(v.Content)),
			})
		}
	}
	if joined := strings.Join(text, "\n"); joined != "" {
		out = append(out, ChatMessage{Role: chatRoleUser, Content: joined})
	}
	return out
}

func historyToolResult(name, text string) string {
	verdict := ""
	if i := strings.LastIndex(text, "\nsuccess: "); name == exploitScriptToolName && i >= 0 {
		text, verdict = text[:i], text[i:]
	}
	if clipped := truncateRunes(text, maxHistoryToolResult); clipped != text {
		return clipped + " [cut]" + verdict
	}
	return text + verdict
}

func blockText(blocks []core.ContentBlock) string {
	var parts []string
	for _, b := range blocks {
		if t, ok := b.(core.Text); ok && t.Text != "" {
			parts = append(parts, t.Text)
		}
	}
	return strings.Join(parts, "\n")
}
