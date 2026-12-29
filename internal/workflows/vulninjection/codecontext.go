package vulninjection

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	codeContextLimit  = 80_000
	smallFieldLimit   = 2_000
	summaryLimit      = 12_000
	dataFlowLimit     = 8_000
	citedLineWindow   = 20
	uncitedBlockLines = 30
)

var dataFlowCitation = regexp.MustCompile(`([\w./-]+)(?::(\d+))?`)

type contextBlock struct {
	ID        json.RawMessage `json:"id,omitempty"`
	FilePath  string          `json:"file_path"`
	LineStart int             `json:"line_start"`
	LineEnd   int             `json:"line_end"`
	CodeText  string          `json:"code_text"`
}

type contextField struct {
	name  string
	value json.RawMessage
}

func cappedCodeContext(raw json.RawMessage) string {
	if len(raw) <= codeContextLimit {
		return string(raw)
	}
	capped, err := capCodeContext(raw)
	if err != nil {
		return strings.ToValidUTF8(string(raw[:codeContextLimit]), "")
	}
	return capped
}

func capCodeContext(raw json.RawMessage) (string, error) {
	var parts struct {
		Summary    string         `json:"summary"`
		DataFlow   string         `json:"data_flow"`
		CodeBlocks []contextBlock `json:"code_blocks"`
	}
	if err := json.Unmarshal(raw, &parts); err != nil {
		return "", err
	}
	fields, err := contextFields(raw)
	if err != nil {
		return "", err
	}

	kept := fields[:0]
	for _, field := range fields {
		switch field.name {
		case "summary":
			field.value, err = plainJSON(capText(parts.Summary, summaryLimit))
		case "data_flow":
			field.value, err = plainJSON(capText(parts.DataFlow, dataFlowLimit))
		case "code_blocks":
			field.value = json.RawMessage("[]")
		default:
			if len(field.value) > smallFieldLimit {
				continue
			}
		}
		if err != nil {
			return "", err
		}
		kept = append(kept, field)
	}

	room := codeContextLimit - len(joinFields(kept)) + len("[]")
	blocks, err := fittedBlocks(parts.CodeBlocks, citedLines(parts.DataFlow), room)
	if err != nil {
		return "", err
	}
	for i := range kept {
		if kept[i].name == "code_blocks" {
			kept[i].value = blocks
		}
	}
	return joinFields(kept), nil
}

func contextFields(raw json.RawMessage) ([]contextField, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return nil, errors.New("code context is not a JSON object")
	}
	var fields []contextField
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		name, _ := token.(string)
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		fields = append(fields, contextField{name: name, value: value})
	}
	return fields, nil
}

func joinFields(fields []contextField) string {
	var out strings.Builder
	out.WriteByte('{')
	for i, field := range fields {
		if i > 0 {
			out.WriteByte(',')
		}
		name, _ := json.Marshal(field.name)
		out.Write(name)
		out.WriteByte(':')
		out.Write(field.value)
	}
	out.WriteByte('}')
	return out.String()
}

func capText(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	head := strings.ToValidUTF8(text[:limit*2/3], "")
	tail := len(text) - (limit - len(head))
	for tail < len(text) && !utf8.RuneStart(text[tail]) {
		tail++
	}
	omitted := utf8.RuneCountInString(text[len(head):tail])
	return fmt.Sprintf("%s\n... %d characters left out ...\n%s", head, omitted, text[tail:])
}

func citedLines(dataFlow string) map[string][]int {
	cited := map[string][]int{}
	for _, match := range dataFlowCitation.FindAllStringSubmatch(dataFlow, -1) {
		name := strings.TrimRight(match[1], ".")
		if name == "" {
			continue
		}
		lines := cited[name]
		if line, err := strconv.Atoi(match[2]); err == nil {
			lines = append(lines, line)
		}
		cited[name] = lines
	}
	return cited
}

func citesFile(name, file string) bool {
	name, file = "/"+path.Clean(name), "/"+path.Clean(file)
	return strings.HasSuffix(file, name) || strings.HasSuffix(name, file)
}

func fittedBlocks(blocks []contextBlock, cited map[string][]int, room int) (json.RawMessage, error) {
	var first, rest []contextBlock
	for _, block := range blocks {
		capped, citedFile := capBlock(block, cited)
		if citedFile {
			first = append(first, capped)
		} else {
			rest = append(rest, capped)
		}
	}

	size := len("[]")
	var bodies [][]byte
	for _, block := range append(first, rest...) {
		body, err := plainJSON(block)
		if err != nil {
			return nil, err
		}
		if size+len(body)+1 > room {
			continue
		}
		size += len(body) + 1
		bodies = append(bodies, body)
	}
	return slices.Concat([]byte("["), bytes.Join(bodies, []byte(",")), []byte("]")), nil
}

func capBlock(block contextBlock, cited map[string][]int) (contextBlock, bool) {
	lines := strings.Split(strings.TrimSuffix(block.CodeText, "\n"), "\n")
	keep := make([]bool, len(lines))
	citedFile, citedLine := false, false
	for name, numbers := range cited {
		if !citesFile(name, block.FilePath) {
			continue
		}
		citedFile = true
		for _, number := range numbers {
			at := number - max(block.LineStart, 1)
			if at < 0 || at >= len(lines) {
				continue
			}
			citedLine = true
			for i := max(at-citedLineWindow, 0); i <= min(at+citedLineWindow, len(lines)-1); i++ {
				keep[i] = true
			}
		}
	}
	if !citedLine {
		for i := range min(uncitedBlockLines, len(lines)) {
			keep[i] = true
		}
	}

	block.CodeText = keptLines(lines, keep)
	return block, citedFile
}

func keptLines(lines []string, keep []bool) string {
	out := make([]string, 0, len(lines))
	for start := 0; start < len(lines); {
		end := start + 1
		for end < len(lines) && keep[end] == keep[start] {
			end++
		}
		if keep[start] || end-start == 1 {
			out = append(out, lines[start:end]...)
		} else {
			out = append(out, fmt.Sprintf("... %d lines left out ...", end-start))
		}
		start = end
	}
	return strings.Join(out, "\n")
}

func plainJSON(value any) (json.RawMessage, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}
