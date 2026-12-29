package tools

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/sashabaranov/go-openai/jsonschema"

	"graftyvul/pkg/agent/core"
)

// CheckArguments returns the arguments of a tool call in the types that the
// tool's schema declares. Models send "5" for 5, one string for a list, or JSON
// inside a string, and those values are converted. The error names each
// required field that is missing.
func CheckArguments(spec core.ToolSpec, input json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(input)) == 0 {
		input = json.RawMessage("{}")
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("the arguments of %s are not valid JSON: %w", spec.Name, err)
	}
	if spec.Parameters == nil {
		return input, nil
	}

	schemas := definitions(spec.Parameters.Defs)
	arguments, ok := schemas.convert(*spec.Parameters, value).(map[string]any)
	if !ok {
		return nil, fmt.Errorf("the arguments of %s must be a JSON object", spec.Name)
	}
	if missing := schemas.missing(*spec.Parameters, arguments, ""); len(missing) > 0 {
		return nil, fmt.Errorf("%s needs these arguments, which the call leaves out: %s", spec.Name, strings.Join(missing, ", "))
	}
	return json.Marshal(arguments)
}

// definitions holds the schemas that a "$ref" of the same tool can name.
type definitions map[string]jsonschema.Definition

// resolve returns the schema that a "$ref" names, or schema itself.
func (d definitions) resolve(schema jsonschema.Definition) jsonschema.Definition {
	if schema.Ref == "" {
		return schema
	}
	return d[strings.TrimPrefix(schema.Ref, "#/$defs/")]
}

// missing returns the path of each required field that value leaves out, for
// example files[0].content.
func (d definitions) missing(schema jsonschema.Definition, value any, path string) []string {
	schema = d.resolve(schema)
	var absent []string
	switch value := value.(type) {
	case map[string]any:
		if path != "" {
			path += "."
		}
		for _, name := range schema.Required {
			if _, present := value[name]; !present {
				absent = append(absent, path+name)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(value)) {
			absent = append(absent, d.missing(schema.Properties[name], value[name], path+name)...)
		}
	case []any:
		if schema.Items == nil {
			return nil
		}
		for i, item := range value {
			absent = append(absent, d.missing(*schema.Items, item, fmt.Sprintf("%s[%d]", path, i))...)
		}
	}
	return absent
}

// convert changes value to the type of schema when that loses nothing, and
// returns it unchanged otherwise.
func (d definitions) convert(schema jsonschema.Definition, value any) any {
	schema = d.resolve(schema)
	if text, ok := value.(string); ok && schema.Type != jsonschema.String {
		value = parseText(schema.Type, text)
	}
	switch schema.Type {
	case jsonschema.Object:
		return d.convertObject(schema, value)
	case jsonschema.Array:
		return d.convertList(schema, value)
	case jsonschema.String:
		return convertText(value)
	}
	return value
}

func (d definitions) convertObject(schema jsonschema.Definition, value any) any {
	fields, ok := value.(map[string]any)
	if !ok {
		return value
	}
	converted := make(map[string]any, len(fields))
	for name, field := range fields {
		property, declared := schema.Properties[name]
		if field == nil && declared {
			continue
		}
		converted[name] = d.convert(property, field)
	}
	return converted
}

func (d definitions) convertList(schema jsonschema.Definition, value any) any {
	if schema.Items == nil || value == nil {
		return value
	}
	items, ok := value.([]any)
	if !ok {
		items = []any{value}
	}
	converted := make([]any, len(items))
	for i, item := range items {
		converted[i] = d.convert(*schema.Items, item)
	}
	return converted
}

func convertText(value any) any {
	switch value := value.(type) {
	case json.Number:
		return value.String()
	case bool:
		return strconv.FormatBool(value)
	}
	return value
}

// parseText reads a value of type kind from text. It returns text when text
// holds no such value.
func parseText(kind jsonschema.DataType, text string) any {
	trimmed := strings.TrimSpace(text)
	decoder := json.NewDecoder(strings.NewReader(trimmed))
	decoder.UseNumber()
	var parsed any
	if err := decoder.Decode(&parsed); err != nil || decoder.More() {
		return text
	}
	matches := false
	switch parsed.(type) {
	case json.Number:
		matches = kind == jsonschema.Integer || kind == jsonschema.Number
	case bool:
		matches = kind == jsonschema.Boolean
	case []any:
		matches = kind == jsonschema.Array
	case map[string]any:
		matches = kind == jsonschema.Object
	}
	if !matches {
		return text
	}
	return parsed
}
