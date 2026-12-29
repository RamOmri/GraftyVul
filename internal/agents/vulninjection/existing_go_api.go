package vulninjection

import (
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"
)

type existingGoPackage struct {
	name    string
	results map[string]int
}

func existingGoAssignmentError(repoPath, filePath, content string) string {
	filePath = path.Clean(filePath)
	if !filepath.IsLocal(filePath) || strings.TrimSpace(repoPath) == "" {
		return ""
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filePath, content, 0)
	if err != nil {
		return ""
	}
	root, err := os.OpenRoot(repoPath)
	if err != nil {
		return ""
	}
	defer root.Close()

	moduleDir, modulePath := existingGoModule(root, filePath)
	if modulePath == "" {
		return ""
	}
	imports := existingGoImports(root, file, moduleDir, modulePath)

	var diagnostic string
	ast.Inspect(file, func(node ast.Node) bool {
		if diagnostic != "" {
			return false
		}
		var targets int
		var values []ast.Expr
		switch node := node.(type) {
		case *ast.AssignStmt:
			targets, values = len(node.Lhs), node.Rhs
		case *ast.ValueSpec:
			targets, values = len(node.Names), node.Values
		default:
			return true
		}
		if len(values) != 1 {
			return true
		}
		call, ok := ast.Unparen(values[0]).(*ast.CallExpr)
		if !ok {
			return true
		}
		selector := existingGoCallSelector(call.Fun)
		if selector == nil {
			return true
		}
		alias, ok := selector.X.(*ast.Ident)
		if !ok || alias.Obj != nil {
			return true
		}
		pkg := imports[alias.Name]
		if pkg == nil {
			return true
		}
		results, known := pkg.results[selector.Sel.Name]
		if !known || results < 0 || results == targets {
			return true
		}
		diagnostic = fmt.Sprintf(
			"%s: assignment mismatch: %d values on the left but "+
				"%s.%s returns %d values",
			fset.Position(node.Pos()), targets,
			alias.Name, selector.Sel.Name, results,
		)
		return false
	})
	return diagnostic
}

func existingGoCallSelector(expr ast.Expr) *ast.SelectorExpr {
	switch expr := ast.Unparen(expr).(type) {
	case *ast.SelectorExpr:
		return expr
	case *ast.IndexExpr:
		return existingGoCallSelector(expr.X)
	case *ast.IndexListExpr:
		return existingGoCallSelector(expr.X)
	default:
		return nil
	}
}

func existingGoModule(root *os.Root, filePath string) (string, string) {
	for dir := path.Dir(filePath); ; dir = path.Dir(dir) {
		body, err := root.ReadFile(path.Join(dir, "go.mod"))
		if err == nil {
			return dir, modfile.ModulePath(body)
		}
		if !errors.Is(err, fs.ErrNotExist) || dir == "." {
			return "", ""
		}
	}
}

func existingGoImports(
	root *os.Root,
	file *ast.File,
	moduleDir, modulePath string,
) map[string]*existingGoPackage {
	imports := make(map[string]*existingGoPackage)
	for _, spec := range file.Imports {
		if spec.Name != nil &&
			(spec.Name.Name == "_" || spec.Name.Name == ".") {
			continue
		}
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		dir := moduleDir
		if importPath != modulePath {
			localPath, ok := strings.CutPrefix(importPath, modulePath+"/")
			if !ok || !fs.ValidPath(localPath) {
				continue
			}
			dir = path.Join(moduleDir, localPath)
		}
		ownerDir, ownerPath := existingGoModule(root, path.Join(dir, "_.go"))
		if ownerDir != moduleDir || ownerPath != modulePath {
			continue
		}
		pkg := readExistingGoPackage(root, dir)
		if pkg == nil {
			continue
		}
		alias := pkg.name
		if spec.Name != nil {
			alias = spec.Name.Name
		}
		if _, duplicate := imports[alias]; duplicate {
			imports[alias] = nil
			continue
		}
		imports[alias] = pkg
	}
	return imports
}

func readExistingGoPackage(root *os.Root, dir string) *existingGoPackage {
	entries, err := fs.ReadDir(root.FS(), dir)
	if err != nil {
		return nil
	}
	buildContext := build.Context{
		OpenFile: func(name string) (io.ReadCloser, error) {
			return root.Open(name)
		},
	}
	pkg := &existingGoPackage{results: make(map[string]int)}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") ||
			strings.HasSuffix(name, "_test.go") ||
			strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") {
			continue
		}
		match, err := buildContext.MatchFile(dir, name)
		if err != nil {
			return nil
		}
		if !match {
			continue
		}
		filePath := path.Join(dir, name)
		body, err := root.ReadFile(filePath)
		if err != nil {
			return nil
		}
		file, err := parser.ParseFile(
			token.NewFileSet(), filePath, body, parser.ParseComments,
		)
		if err != nil {
			return nil
		}
		if goFileHasBuildConstraint(file) {
			continue
		}
		if pkg.name != "" && pkg.name != file.Name.Name {
			return nil
		}
		pkg.name = file.Name.Name
		for _, decl := range file.Decls {
			if general, ok := decl.(*ast.GenDecl); ok {
				for _, spec := range general.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						pkg.results[spec.Name.Name] = -1
					case *ast.ValueSpec:
						for _, name := range spec.Names {
							pkg.results[name.Name] = -1
						}
					}
				}
				continue
			}
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			name, results := fn.Name.Name, fn.Type.Results.NumFields()
			if previous, exists := pkg.results[name]; exists &&
				previous != results {
				pkg.results[name] = -1
				continue
			}
			pkg.results[name] = results
		}
	}
	return pkg
}

func goFileHasBuildConstraint(file *ast.File) bool {
	for _, group := range file.Comments {
		if group.Pos() > file.Package {
			break
		}
		for _, comment := range group.List {
			if constraint.IsGoBuild(comment.Text) ||
				constraint.IsPlusBuild(comment.Text) {
				return true
			}
		}
	}
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err == nil && importPath == "C" {
			return true
		}
	}
	return false
}

type goSibling struct {
	path   string
	file   *ast.File
	staged bool
}

type goImport struct {
	name, path, owner string
}

func goRedeclarationError(repoPath, filePath, content string, staged []WrittenTestFile) string {
	filePath = path.Clean(filePath)
	if !filepath.IsLocal(filePath) || strings.TrimSpace(repoPath) == "" || goIgnoredPath(filePath) {
		return ""
	}
	file, err := parser.ParseFile(token.NewFileSet(), filePath, content, parser.SkipObjectResolution)
	if err != nil {
		return ""
	}
	root, err := os.OpenRoot(repoPath)
	if err != nil {
		return ""
	}
	defer root.Close()

	buildContext := goTestBuildContext(root, append(slices.Clone(staged), WrittenTestFile{Path: filePath, Content: content}))
	if match, err := buildContext.MatchFile(path.Dir(filePath), path.Base(filePath)); err != nil || !match {
		return ""
	}

	importsOf := goImportNamer(root)
	ownNames, ownImports := goTopLevelNames(file), importsOf(filePath, file)
	ownTestMain := strings.HasSuffix(filePath, "_test.go") && goDeclaresTestMain(file)
	declaredIn, importedIn := map[string]string{}, map[string]goImport{}
	var testMain *goSibling
	for _, sibling := range goFolderSiblings(root, &buildContext, filePath, staged) {
		if ownTestMain && testMain == nil && strings.HasSuffix(sibling.path, "_test.go") &&
			strings.TrimSuffix(sibling.file.Name.Name, "_test") == strings.TrimSuffix(file.Name.Name, "_test") &&
			goDeclaresTestMain(sibling.file) {
			testMain = &sibling
		}
		if sibling.file.Name.Name != file.Name.Name {
			continue
		}
		for _, name := range goTopLevelNames(sibling.file) {
			if _, seen := declaredIn[name]; !seen {
				declaredIn[name] = sibling.path
			}
		}
		for _, imported := range importsOf(sibling.path, sibling.file) {
			if _, seen := importedIn[imported.name]; !seen {
				importedIn[imported.name] = imported
			}
		}
	}

	var redeclared, owners, reasons []string
	declarations := map[string]int{}
	for _, name := range ownNames {
		declarations[name]++
		imported, isImported := importedIn[name]
		switch {
		case name == "TestMain" && testMain != nil:
		case declarations[name] == 2:
			reasons = append(reasons, fmt.Sprintf("%s declares %s more than once. Keep one declaration.", filePath, name))
		case declarations[name] > 2:
		case declaredIn[name] != "":
			redeclared = append(redeclared, name)
			if !slices.Contains(owners, declaredIn[name]) {
				owners = append(owners, declaredIn[name])
			}
		case isImported:
			reasons = append(reasons, fmt.Sprintf("%s declares %s, but %s imports %q under that name. Rename your declaration.",
				filePath, name, imported.owner, imported.path))
		}
	}
	for i, imported := range ownImports {
		first := slices.IndexFunc(ownImports, func(other goImport) bool { return other.name == imported.name })
		switch {
		case first < i:
			reasons = append(reasons, fmt.Sprintf("%s imports both %q and %q as %s. Import one of them under another name.",
				filePath, ownImports[first].path, imported.path, imported.name))
		case declaredIn[imported.name] != "":
			reasons = append(reasons, fmt.Sprintf("%s imports %q as %s, but %s declares %s. Import it under another name.",
				filePath, imported.path, imported.name, declaredIn[imported.name], imported.name))
		case slices.Contains(ownNames, imported.name):
			reasons = append(reasons, fmt.Sprintf("%s imports %q as %s and also declares %s. Import it under another name.",
				filePath, imported.path, imported.name, imported.name))
		}
	}
	if testMain != nil {
		advice := "Do the setup inside each test or in a helper the tests call"
		if testMain.staged {
			advice = "Move its setup into the TestMain in " + testMain.path
		}
		reasons = append(reasons, fmt.Sprintf("%s declares TestMain, and %s declares one for the same test binary. "+
			"A package and its external test package build into one test binary, which takes one TestMain. "+
			"Delete your TestMain and do not rename it. %s.", filePath, testMain.path, advice))
	}

	var parts []string
	if len(redeclared) > 0 {
		parts = append(parts, fmt.Sprintf("%s declares %s, which the same package already declares in %s. "+
			"Go refuses a package that declares a name twice, so the whole suite would fail to compile. "+
			"Reuse the existing declaration or rename yours, then write the file again.",
			filePath, strings.Join(redeclared, ", "), strings.Join(owners, " and ")))
	}
	if len(reasons) > 0 {
		parts = append(parts, strings.Join(reasons, " ")+
			" Go would refuse to build the tests, so the whole suite would fail. Fix this, then write the file again.")
	}
	if len(parts) == 0 {
		return ""
	}
	return "REJECTED: " + strings.Join(parts, " ")
}

func goIgnoredPath(filePath string) bool {
	return slices.ContainsFunc(strings.Split(filePath, "/"), func(element string) bool {
		return element == "testdata" || strings.HasPrefix(element, "_") || strings.HasPrefix(element, ".")
	})
}

func goTestBuildContext(root *os.Root, files []WrittenTestFile) build.Context {
	contents := make(map[string]string, len(files))
	for _, file := range files {
		contents[file.Path] = file.Content
	}
	buildContext := build.Default
	buildContext.GOOS, buildContext.GOARCH, buildContext.CgoEnabled = "linux", runtime.GOARCH, false
	buildContext.OpenFile = func(name string) (io.ReadCloser, error) {
		if content, ok := contents[filepath.ToSlash(name)]; ok {
			return io.NopCloser(strings.NewReader(content)), nil
		}
		return root.Open(name)
	}
	return buildContext
}

func goFolderSiblings(root *os.Root, buildContext *build.Context, filePath string, staged []WrittenTestFile) []goSibling {
	dir := path.Dir(filePath)
	var stagedHere []WrittenTestFile
	for _, file := range staged {
		if path.Dir(file.Path) == dir && file.Path != filePath && strings.HasSuffix(file.Path, ".go") {
			stagedHere = append(stagedHere, file)
		}
	}
	isStaged := func(siblingPath string) bool {
		return slices.ContainsFunc(stagedHere, func(file WrittenTestFile) bool { return file.Path == siblingPath })
	}
	builds := func(siblingPath string) bool {
		match, err := buildContext.MatchFile(dir, path.Base(siblingPath))
		return err == nil && match
	}

	var siblings []goSibling
	add := func(siblingPath string, body []byte, staged bool) {
		file, err := parser.ParseFile(token.NewFileSet(), siblingPath, body,
			parser.ParseComments|parser.SkipObjectResolution)
		if err != nil || goFileHasBuildConstraint(file) {
			return
		}
		siblings = append(siblings, goSibling{path: siblingPath, file: file, staged: staged})
	}

	if entries, err := fs.ReadDir(root.FS(), dir); err == nil {
		for _, entry := range entries {
			siblingPath := path.Join(dir, entry.Name())
			if entry.IsDir() || siblingPath == filePath || isStaged(siblingPath) || !builds(siblingPath) {
				continue
			}
			if body, err := root.ReadFile(siblingPath); err == nil {
				add(siblingPath, body, false)
			}
		}
	}
	for _, file := range stagedHere {
		if builds(file.Path) {
			add(file.Path, []byte(file.Content), true)
		}
	}
	return siblings
}

func goDeclaresTestMain(file *ast.File) bool {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name != "TestMain" || len(fn.Type.Params.List) != 1 {
			continue
		}
		if star, ok := fn.Type.Params.List[0].Type.(*ast.StarExpr); ok {
			if selector, ok := star.X.(*ast.SelectorExpr); ok && selector.Sel.Name == "M" {
				return true
			}
		}
	}
	return false
}

func goImportNamer(root *os.Root) func(filePath string, file *ast.File) []goImport {
	packageNames := map[string]string{}
	packageName := func(dir string) string {
		name, seen := packageNames[dir]
		if !seen {
			if pkg := readExistingGoPackage(root, dir); pkg != nil {
				name = pkg.name
			}
			packageNames[dir] = name
		}
		return name
	}
	return func(filePath string, file *ast.File) []goImport {
		moduleDir, modulePath := existingGoModule(root, filePath)
		var imports []goImport
		for _, spec := range file.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				continue
			}
			firstElement, _, _ := strings.Cut(importPath, "/")
			var name string
			switch {
			case spec.Name != nil:
				name = spec.Name.Name
			case modulePath != "" && importPath == modulePath:
				name = packageName(moduleDir)
			case modulePath != "" && strings.HasPrefix(importPath, modulePath+"/"):
				if local := strings.TrimPrefix(importPath, modulePath+"/"); fs.ValidPath(local) {
					name = packageName(path.Join(moduleDir, local))
				}
			case goStandardRoots[firstElement]:
				name = path.Base(importPath)
				if goMajorVersion(name) {
					name = path.Base(path.Dir(importPath))
				}
			}
			if name != "_" && name != "." && isCleanGoIdent(name) {
				imports = append(imports, goImport{name: name, path: importPath, owner: filePath})
			}
		}
		return imports
	}
}

var goStandardRoots = map[string]bool{
	"archive": true, "bufio": true, "bytes": true, "cmp": true, "compress": true, "container": true,
	"context": true, "crypto": true, "database": true, "debug": true, "embed": true, "encoding": true,
	"errors": true, "expvar": true, "flag": true, "fmt": true, "go": true, "hash": true, "html": true,
	"image": true, "index": true, "io": true, "iter": true, "log": true, "maps": true, "math": true,
	"mime": true, "net": true, "os": true, "path": true, "plugin": true, "reflect": true, "regexp": true,
	"runtime": true, "slices": true, "sort": true, "strconv": true, "strings": true, "structs": true,
	"sync": true, "syscall": true, "testing": true, "text": true, "time": true, "unicode": true,
	"unique": true, "unsafe": true, "weak": true,
}

func goMajorVersion(element string) bool {
	digits, ok := strings.CutPrefix(element, "v")
	if !ok || digits == "" {
		return false
	}
	_, err := strconv.Atoi(digits)
	return err == nil
}

func goTopLevelNames(file *ast.File) []string {
	var names []string
	for _, decl := range file.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			if decl.Name.Name == "_" {
				continue
			}
			if decl.Recv != nil && len(decl.Recv.List) > 0 {
				if receiver := goReceiverTypeName(decl.Recv.List[0].Type); receiver != "" {
					names = append(names, receiver+"."+decl.Name.Name)
				}
				continue
			}
			if decl.Name.Name != "init" {
				names = append(names, decl.Name.Name)
			}
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				switch spec := spec.(type) {
				case *ast.TypeSpec:
					if spec.Name.Name != "_" {
						names = append(names, spec.Name.Name)
					}
				case *ast.ValueSpec:
					for _, name := range spec.Names {
						if name.Name != "_" {
							names = append(names, name.Name)
						}
					}
				}
			}
		}
	}
	return names
}

func goReceiverTypeName(expr ast.Expr) string {
	switch expr := ast.Unparen(expr).(type) {
	case *ast.StarExpr:
		return goReceiverTypeName(expr.X)
	case *ast.IndexExpr:
		return goReceiverTypeName(expr.X)
	case *ast.IndexListExpr:
		return goReceiverTypeName(expr.X)
	case *ast.Ident:
		return expr.Name
	}
	return ""
}
