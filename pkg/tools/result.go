package tools

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/toon-format/toon-go"
)

const (
	// maxResultBytes is the size of an encoded structured result.
	maxResultBytes = 4000

	// CutMarker stands where a result was shortened.
	CutMarker = "\n... [cut] ...\n"
)

// EncodeResult returns the text of a tool result. A string stays as it is. Any
// other value becomes one "key: value" line for each field, in the order of the
// keys. When that text is too long, the middle of the long strings is cut, so
// every field stays visible.
func EncodeResult(result any) string {
	if text, ok := result.(string); ok {
		return text
	}
	body, err := json.Marshal(result)
	if err != nil {
		return fmt.Sprintf("the result has no text form: %v", err)
	}
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		return string(body)
	}

	encoded := encode(value)
	for limit := maxResultBytes; len(encoded) > maxResultBytes && limit > len(CutMarker); limit = limit * 3 / 4 {
		encoded = encode(cutStrings(value, limit))
	}
	return encoded
}

func encode(value any) string {
	text, err := toon.MarshalString(value)
	if err != nil {
		return fmt.Sprintf("the result has no text form: %v", err)
	}
	return text
}

// cutStrings returns value with the middle of each string over limit bytes
// replaced by CutMarker.
func cutStrings(value any, limit int) any {
	switch value := value.(type) {
	case string:
		if len(value) <= limit {
			return value
		}
		half := limit / 2
		return strings.ToValidUTF8(value[:half], "") + CutMarker + strings.ToValidUTF8(value[len(value)-half:], "")
	case []any:
		cut := make([]any, len(value))
		for i, item := range value {
			cut[i] = cutStrings(item, limit)
		}
		return cut
	case map[string]any:
		cut := make(map[string]any, len(value))
		for key, item := range value {
			cut[key] = cutStrings(item, limit)
		}
		return cut
	}
	return value
}
