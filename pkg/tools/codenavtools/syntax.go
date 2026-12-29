package codenavtools

import (
	"context"
	"fmt"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/csharp"
	"github.com/smacker/go-tree-sitter/golang"
	"github.com/smacker/go-tree-sitter/java"
	"github.com/smacker/go-tree-sitter/javascript"
	"github.com/smacker/go-tree-sitter/python"
	"github.com/smacker/go-tree-sitter/ruby"
	"github.com/smacker/go-tree-sitter/typescript/tsx"
	"github.com/smacker/go-tree-sitter/typescript/typescript"
)

// kind tells what a syntax node defines.
type kind int

const (
	// callable is a function or a method. Names defined inside one are local.
	callable kind = iota + 1
	container
	value

	// property is a name that counts as a definition only when it holds a
	// function, such as create in "exports.create = function () {}".
	property
)

// grammar is the syntax of one language, with the node types that define names.
type grammar struct {
	language *sitter.Language
	defines  map[string]kind
}

var (
	ecmaScript = map[string]kind{
		"function_declaration": callable, "generator_function_declaration": callable, "method_definition": callable,
		"function_signature": callable, "method_signature": callable, "abstract_method_signature": callable,
		"class_declaration": container, "abstract_class_declaration": container, "interface_declaration": container,
		"type_alias_declaration": container, "enum_declaration": container,
		"variable_declarator": value, "public_field_definition": value, "field_definition": value, "property_signature": value,
		"assignment_expression": property, "pair": property,
	}
	pythonGrammar = grammar{python.GetLanguage(), map[string]kind{
		"function_definition": callable, "class_definition": container, "assignment": value,
	}}
	javaScriptGrammar = grammar{javascript.GetLanguage(), ecmaScript}
	typeScriptGrammar = grammar{typescript.GetLanguage(), ecmaScript}
	rubyGrammar       = grammar{ruby.GetLanguage(), map[string]kind{
		"method": callable, "singleton_method": callable, "class": container, "module": container, "assignment": value,
	}}

	// grammars holds the grammar of each file extension.
	grammars = map[string]grammar{
		".go": {golang.GetLanguage(), map[string]kind{
			"function_declaration": callable, "method_declaration": callable, "method_spec": callable, "method_elem": callable,
			"type_spec": container, "type_alias": container,
			"const_spec": value, "var_spec": value, "field_declaration": value,
		}},
		".java": {java.GetLanguage(), map[string]kind{
			"method_declaration": callable, "constructor_declaration": callable,
			"class_declaration": container, "interface_declaration": container, "enum_declaration": container,
			"record_declaration": container, "annotation_type_declaration": container,
			"variable_declarator": value, "enum_constant": value,
		}},
		".cs": {csharp.GetLanguage(), map[string]kind{
			"method_declaration": callable, "constructor_declaration": callable, "local_function_statement": callable,
			"class_declaration": container, "interface_declaration": container, "struct_declaration": container,
			"enum_declaration": container, "record_declaration": container, "delegate_declaration": container,
			"property_declaration": value, "variable_declarator": value, "enum_member_declaration": value,
		}},
		".py": pythonGrammar, ".pyi": pythonGrammar,
		".js": javaScriptGrammar, ".jsx": javaScriptGrammar, ".mjs": javaScriptGrammar, ".cjs": javaScriptGrammar,
		".ts": typeScriptGrammar, ".mts": typeScriptGrammar, ".cts": typeScriptGrammar,
		".tsx": {tsx.GetLanguage(), ecmaScript},
		".rb":  rubyGrammar, ".rake": rubyGrammar,
	}
)

// occurrence is one definition or one use of a symbol.
type occurrence struct {
	file       string
	line       int
	definition bool

	// scope names the definition around the occurrence.
	scope string

	// text is the whole code of a definition, or the line of a use.
	text string
}

func (o occurrence) place() string {
	if o.scope == "" {
		return fmt.Sprintf("%s:%d", o.file, o.line)
	}
	return fmt.Sprintf("%s:%d in %s", o.file, o.line, o.scope)
}

// occurrences returns the definitions and the uses of symbol in source. It
// leaves out local variables unless locals is set.
func (g grammar) occurrences(ctx context.Context, source []byte, symbol string, locals bool) ([]occurrence, error) {
	parser := sitter.NewParser()
	defer parser.Close()
	parser.SetLanguage(g.language)
	tree, err := parser.ParseCtx(ctx, nil, source)
	if err != nil {
		return nil, err
	}
	defer tree.Close()

	lines := strings.Split(strings.ReplaceAll(string(source), "\r\n", "\n"), "\n")
	file := visitor{grammar: g, source: source, lines: lines, symbol: symbol, locals: locals}
	file.visit(tree.RootNode(), nil, "", false)
	return file.found, nil
}

type visitor struct {
	grammar
	source []byte
	lines  []string
	symbol string
	locals bool
	found  []occurrence
}

// visit adds the occurrences in node. The node called name is the name of the
// nearest definition around node, so it is not a use.
func (v *visitor) visit(node, name *sitter.Node, scope string, inCallable bool) {
	if name != nil && node.Equal(name) {
		return
	}
	if v.isUse(node) {
		line := int(node.StartPoint().Row)
		v.found = append(v.found, occurrence{line: line + 1, scope: scope, text: v.lines[line]})
		return
	}

	var defined *sitter.Node
	defines := v.kindOf(node)
	if defines != 0 {
		defined = definedName(node)
	}
	if defined != nil {
		name = defined
		text := defined.Content(v.source)
		if text == v.symbol && (defines != value || !inCallable || v.locals) {
			first, last := int(node.StartPoint().Row), int(node.EndPoint().Row)
			v.found = append(v.found, occurrence{
				line: first + 1, definition: true, scope: scope, text: strings.Join(v.lines[first:last+1], "\n"),
			})
		}
		if defines != value {
			scope = strings.TrimPrefix(scope+"."+text, ".")
		}
	}
	for i := range int(node.NamedChildCount()) {
		v.visit(node.NamedChild(i), name, scope, inCallable || defines == callable)
	}
}

// kindOf returns what node defines, or zero. A variable or a property that holds
// a function is callable.
func (v *visitor) kindOf(node *sitter.Node) kind {
	defines := v.defines[node.Type()]
	if defines != value && defines != property {
		return defines
	}
	if held := firstField(node, "value", "right"); held != nil {
		switch held.Type() {
		case "arrow_function", "function_expression", "function":
			return callable
		}
	}
	if defines == property {
		return 0
	}
	return value
}

// definedName returns the node with the name that node defines. A pattern such
// as {a, b} has no single name, so its names count as uses.
func definedName(node *sitter.Node) *sitter.Node {
	name := firstField(node, "name", "left", "key")
	if name == nil {
		name = node.NamedChild(0)
	} else if last := firstField(name, "attribute", "property", "name"); last != nil {
		name = last
	}
	if name == nil || name.NamedChildCount() > 0 {
		return nil
	}
	return name
}

func firstField(node *sitter.Node, names ...string) *sitter.Node {
	for _, name := range names {
		if child := node.ChildByFieldName(name); child != nil {
			return child
		}
	}
	return nil
}

func (v *visitor) isUse(node *sitter.Node) bool {
	if node.NamedChildCount() > 0 {
		return false
	}
	switch syntax := node.Type(); {
	case strings.Contains(syntax, "identifier"), syntax == "constant":
		return node.Content(v.source) == v.symbol
	case syntax == "simple_symbol", syntax == "hash_key_symbol":
		return strings.Trim(node.Content(v.source), ":") == v.symbol
	}
	return false
}
