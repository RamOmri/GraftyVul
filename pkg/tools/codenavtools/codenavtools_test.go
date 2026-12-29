package codenavtools

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// repository writes files to a new folder and returns the folder.
func repository(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		full := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o644))
	}
	return root
}

// places returns the first line of each result of both tools.
func places(t *testing.T, root string, args SymbolArgs) (definitions, uses []string) {
	t.Helper()
	found, err := occurrences(t.Context(), root, args)
	require.NoError(t, err)
	for _, o := range found {
		if o.definition {
			definitions = append(definitions, o.place())
			continue
		}
		uses = append(uses, o.place()+": "+strings.TrimSpace(o.text))
	}
	return definitions, uses
}

func TestOccurrencesInEachLanguage(t *testing.T) {
	tests := []struct {
		name, file, source, symbol string
		definitions, uses          []string
	}{
		{
			name: "a Go method", file: "a.go", symbol: "s.Pay",
			source:      "package a\n\ntype Payer interface{ Pay() }\n\nfunc (s Shop) Pay() {}\n\nfunc run(s Shop) { s.Pay() }\n",
			definitions: []string{"a.go:3 in Payer", "a.go:5"},
			uses:        []string{"a.go:7 in run: func run(s Shop) { s.Pay() }"},
		},
		{
			name: "a Go type, field and constant", file: "a.go", symbol: "Limit",
			source:      "package a\n\nconst Limit = 3\n\ntype Page struct{ Limit int }\n\nvar page = Page{Limit: Limit}\n",
			definitions: []string{"a.go:3", "a.go:5 in Page"},
			uses:        []string{"a.go:7: var page = Page{Limit: Limit}", "a.go:7: var page = Page{Limit: Limit}"},
		},
		{
			name: "a Java method", file: "A.java", symbol: "pay",
			source:      "class A {\n  void pay() {}\n  void run() { this.pay(); }\n}\n",
			definitions: []string{"A.java:2 in A"},
			uses:        []string{"A.java:3 in A.run: void run() { this.pay(); }"},
		},
		{
			name: "a Java class", file: "A.java", symbol: "Order",
			source:      "class Order {\n  Order() {}\n}\nclass B {\n  Order order = new Order();\n}\n",
			definitions: []string{"A.java:1", "A.java:2 in Order"},
			uses:        []string{"A.java:5 in B: Order order = new Order();", "A.java:5 in B: Order order = new Order();"},
		},
		{
			name: "a C# method", file: "A.cs", symbol: "Pay",
			source:      "namespace N {\n  class A {\n    public void Pay() {}\n    void Run() { Pay(); }\n  }\n}\n",
			definitions: []string{"A.cs:3 in A"},
			uses:        []string{"A.cs:4 in A.Run: void Run() { Pay(); }"},
		},
		{
			name: "a C# property and field", file: "A.cs", symbol: "Total",
			source:      "class A {\n  public int Total { get; set; }\n  int Twice() { return Total * 2; }\n}\nclass B {\n  int Total = 1;\n}\n",
			definitions: []string{"A.cs:2 in A", "A.cs:6 in B"},
			uses:        []string{"A.cs:3 in A.Twice: int Twice() { return Total * 2; }"},
		},
		{
			name: "a Python function", file: "a.py", symbol: "pay",
			source:      "from shop import pay\n\nclass A:\n    @log\n    def pay(self):\n        return pay(self)\n",
			definitions: []string{"a.py:5 in A"},
			uses:        []string{"a.py:1: from shop import pay", "a.py:6 in A.pay: return pay(self)"},
		},
		{
			name: "a Python object whose field is set", file: "a.py", symbol: "config",
			source:      "config = load()\nconfig.debug = True\n",
			definitions: []string{"a.py:1"},
			uses:        []string{"a.py:2: config.debug = True"},
		},
		{
			name: "Python names in a pattern", file: "a.py", symbol: "left",
			source: "left, right = split()\n",
			uses:   []string{"a.py:1: left, right = split()"},
		},
		{
			name: "a JavaScript function and its import", file: "a.js", symbol: "create",
			source:      "const { create } = require('./b')\nasync function run() { await create() }\nexports.create = async () => {}\nmodule.exports = { create: () => 1, run }\n",
			definitions: []string{"a.js:3", "a.js:4"},
			uses:        []string{"a.js:1: const { create } = require('./b')", "a.js:2 in run: async function run() { await create() }"},
		},
		{
			name: "a JavaScript variable with a function", file: "a.mjs", symbol: "create",
			source:      "export const create = (order) => save(order)\nexport default class Shop { create() { return create() } }\n",
			definitions: []string{"a.mjs:1", "a.mjs:2 in Shop"},
			uses:        []string{"a.mjs:2 in Shop.create: export default class Shop { create() { return create() } }"},
		},
		{
			name: "a TypeScript interface", file: "a.ts", symbol: "Order",
			source:      "export interface Order { id: number }\nexport function load(id: number): Order { return null as any }\n",
			definitions: []string{"a.ts:1"},
			uses:        []string{"a.ts:2 in load: export function load(id: number): Order { return null as any }"},
		},
		{
			name: "a component in TSX", file: "a.tsx", symbol: "Cart",
			source:      "export const Cart = () => <div />\nexport const Page = () => <Cart />\n",
			definitions: []string{"a.tsx:1"},
			uses:        []string{"a.tsx:2 in Page: export const Page = () => <Cart />"},
		},
		{
			name: "a Ruby method", file: "a.rb", symbol: "Shop#pay",
			source:      "class Shop\n  before_action :pay\n  def pay\n  end\n  def self.run\n    new.pay\n  end\nend\n",
			definitions: []string{"a.rb:3 in Shop"},
			uses:        []string{"a.rb:2 in Shop: before_action :pay", "a.rb:6 in Shop.run: new.pay"},
		},
		{
			name: "a Ruby class", file: "a.rb", symbol: "Admin::Shop",
			source:      "class Admin::Shop\nend\nAdmin::Shop.new\n",
			definitions: []string{"a.rb:1"},
			uses:        []string{"a.rb:3: Admin::Shop.new"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := repository(t, map[string]string{tt.file: tt.source})

			definitions, uses := places(t, root, SymbolArgs{Symbol: tt.symbol})

			require.Equal(t, tt.definitions, definitions)
			require.Equal(t, tt.uses, uses)
		})
	}
}

func TestTheNamedFileComesFirstWithItsLocalVariables(t *testing.T) {
	source := "package a\n\nfunc run() {\n\tvar total = 1\n\tprint(total)\n}\n"
	root := repository(t, map[string]string{"a.go": source, "b/b.go": source, "node_modules/c.go": source, "notes.txt": "total"})

	definitions, uses := places(t, root, SymbolArgs{Symbol: "total", FilePath: "./b/b.go"})

	require.Equal(t, []string{"b/b.go:4 in run"}, definitions)
	require.Equal(t, []string{"b/b.go:5 in run: print(total)", "a.go:5 in run: print(total)"}, uses)
}

func TestDefinitionTool(t *testing.T) {
	var long strings.Builder
	long.WriteString("def long():\r\n")
	for i := range 200 {
		fmt.Fprintf(&long, "    print(%d)\r\n", i)
	}
	files := map[string]string{"long.py": long.String()}
	for i := range 7 {
		files[fmt.Sprintf("many%d.py", i)] = "def many():\n    pass\n"
	}
	tool := CreateContextualDefinitionTool(repository(t, files))

	got, err := tool.Call(t.Context(), SymbolArgs{Symbol: "long"})
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(got, "long.py:1\n     1\tdef long():\n     2\t    print(0)\n"), got)
	require.True(t, strings.HasSuffix(got, "   150\t    print(148)\n[The definition goes on to line 201.]"), got)

	got, err = tool.Call(t.Context(), SymbolArgs{Symbol: "many"})
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(got, "many0.py:1\n     1\tdef many():\n     2\t    pass\n\nmany1.py:1\n"), got)
	require.True(t, strings.HasSuffix(got, "More definitions:\n- many5.py:1\n- many6.py:1"), got)

	got, err = tool.Call(t.Context(), SymbolArgs{Symbol: "absent"})
	require.NoError(t, err)
	require.Equal(t, "The repository holds no definition of absent. It can come from a dependency.", got)

	_, err = tool.Call(t.Context(), SymbolArgs{Symbol: "()"})
	require.EqualError(t, err, `"()" is not the name of a symbol`)
}

func TestReferenceTool(t *testing.T) {
	tool := CreateContextualReferencesTool(repository(t, map[string]string{
		"a.py":    "def once():\n    pass\n\nonce()\n",
		"many.py": strings.Repeat("many()\n", 70),
		"wide.py": "wide(\"" + strings.Repeat("é", 300) + "\")\n",
	}))

	got, err := tool.Call(t.Context(), SymbolArgs{Symbol: "once"})
	require.NoError(t, err)
	require.Equal(t, "a.py:4: once()", got)

	got, err = tool.Call(t.Context(), SymbolArgs{Symbol: "many"})
	require.NoError(t, err)
	require.Equal(t, 60, strings.Count(got, "many()"))
	require.Contains(t, got, "[10 more uses. Search with Grep to see them.]")

	got, err = tool.Call(t.Context(), SymbolArgs{Symbol: "wide"})
	require.NoError(t, err)
	require.True(t, strings.HasSuffix(got, "é..."), got)

	got, err = tool.Call(t.Context(), SymbolArgs{Symbol: "absent"})
	require.NoError(t, err)
	require.Equal(t, "The repository holds no use of absent.", got)
}
