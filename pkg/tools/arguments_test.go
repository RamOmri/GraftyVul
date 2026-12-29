package tools

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"graftyvul/pkg/agent/core"
)

func TestCheckArgumentsConvertsWithoutLoss(t *testing.T) {
	type item struct {
		Name string `json:"name"`
	}
	type arguments struct {
		Text   string   `json:"text,omitempty"`
		Count  int      `json:"count,omitempty"`
		Share  float64  `json:"share,omitempty"`
		Done   bool     `json:"done,omitempty"`
		Labels []string `json:"labels,omitempty"`
		Items  []item   `json:"items,omitempty"`
		Item   *item    `json:"item,omitempty"`
	}
	tests := []struct{ name, input, want string }{
		{name: "matching types", input: `{"text":"a","count":1,"done":true,"labels":["x"]}`, want: `{"text":"a","count":1,"done":true,"labels":["x"]}`},
		{name: "values in strings", input: `{"count":" 5 ","share":"0.5","done":"true"}`, want: `{"count":5,"share":0.5,"done":true}`},
		{name: "a number and a flag for text", input: `{"text":5}`, want: `{"text":"5"}`},
		{name: "a flag for text", input: `{"text":false}`, want: `{"text":"false"}`},
		{name: "text that looks like JSON", input: `{"text":"[1]"}`, want: `{"text":"[1]"}`},
		{name: "one string for a list", input: `{"labels":"x"}`, want: `{"labels":["x"]}`},
		{name: "a list inside a string", input: `{"labels":"[\"x\",\"y\"]"}`, want: `{"labels":["x","y"]}`},
		{name: "numbers in a list of text", input: `{"labels":[1,2]}`, want: `{"labels":["1","2"]}`},
		{name: "objects inside a string", input: `{"items":"[{\"name\":7}]"}`, want: `{"items":[{"name":"7"}]}`},
		{name: "one object for a list", input: `{"items":{"name":"a"}}`, want: `{"items":[{"name":"a"}]}`},
		{name: "an object inside a string", input: `{"item":"{\"name\":\"a\"}"}`, want: `{"item":{"name":"a"}}`},
		{name: "all arguments inside a string", input: `"{\"count\":3}"`, want: `{"count":3}`},
		{name: "null for a field", input: `{"text":null}`, want: `{}`},
		{name: "a word for a number", input: `{"count":"many"}`, want: `{"count":"many"}`},
		{name: "a large number", input: `{"count":9007199254740993}`, want: `{"count":9007199254740993}`},
		{name: "an unknown field", input: `{"other":"5"}`, want: `{"other":"5"}`},
		{name: "no input", input: ``, want: `{}`},
	}
	spec := SpecFor[arguments]("tool", "")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CheckArguments(spec, json.RawMessage(tt.input))

			require.NoError(t, err)
			require.JSONEq(t, tt.want, string(got))
		})
	}
}

func TestCheckArgumentsNamesTheProblem(t *testing.T) {
	type part struct {
		Text string `json:"text"`
	}
	type arguments struct {
		Path    string `json:"path"`
		Content string `json:"content"`
		Mode    string `json:"mode,omitempty"`
		Parts   []part `json:"parts,omitempty"`
		Head    *part  `json:"head,omitempty"`
	}
	spec := SpecFor[arguments]("write", "")
	for input, want := range map[string]string{
		`{"mode":"x"}`:                "write needs these arguments, which the call leaves out: path, content",
		`{"path":null,"content":"a"}`: "write needs these arguments, which the call leaves out: path",
		`{"path":"a","head":{},"parts":[{"text":"b"},{"text":null}]}`: "write needs these arguments, which the call leaves out: content, head.text, parts[1].text",
		`[1]`:      "the arguments of write must be a JSON object",
		`{"path":`: "the arguments of write are not valid JSON: unexpected EOF",
	} {
		_, err := CheckArguments(spec, json.RawMessage(input))
		require.EqualError(t, err, want)
	}
}

func TestCheckArgumentsWithoutASchemaKeepsTheInput(t *testing.T) {
	got, err := CheckArguments(core.ToolSpec{Name: "stop"}, json.RawMessage(`{"a":"5"}`))

	require.NoError(t, err)
	require.Equal(t, `{"a":"5"}`, string(got))
}
