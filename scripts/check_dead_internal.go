//go:build ignore

package main

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

type exportedFunc struct {
	pkgDir string
	name   string
	pos    token.Position
	ident  *ast.Ident
}

func readModulePath(absRoot string) string {
	data, err := os.ReadFile(filepath.Join(absRoot, "go.mod"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "module" {
			return strings.TrimSpace(fields[1])
		}
	}
	return ""
}

func resolveLocalImport(modPath, impPath string, knownPkgs map[string]string) (string, bool) {
	if modPath != "" {
		prefix := modPath + "/"
		if strings.HasPrefix(impPath, prefix) {
			pkgDir := strings.TrimPrefix(impPath, prefix)
			if _, ok := knownPkgs[pkgDir]; ok {
				return pkgDir, true
			}
		}
		return "", false
	}
	if idx := strings.Index(impPath, "/internal/"); idx >= 0 {
		pkgDir := impPath[idx+1:]
		if _, ok := knownPkgs[pkgDir]; ok {
			return pkgDir, true
		}
	}
	return "", false
}

type typeDef struct {
	pkgDir        string
	expr          ast.Expr
	scope         *lexicalScope
	importAliases map[string]string
	dotImports    []string
}

type litKind uint8

const (
	litUnknown litKind = iota
	litStruct
	litValueKey
)

func resolveCompositeLitTarget(
	litType ast.Expr,
	curPkgDir string,
	scope *lexicalScope,
	importAliases map[string]string,
	dotImports []string,
	typeDefs map[string]map[string]typeDef,
	depth int,
) (ast.Expr, string, *lexicalScope, map[string]string, []string, litKind) {
	if litType == nil || depth > 16 {
		return nil, curPkgDir, scope, importAliases, dotImports, litUnknown
	}
	for {
		switch t := litType.(type) {
		case *ast.ParenExpr:
			litType = t.X
		case *ast.IndexExpr:
			litType = t.X
		case *ast.IndexListExpr:
			litType = t.X
		default:
			goto unwrapped
		}
	}
unwrapped:
	switch t := litType.(type) {
	case *ast.MapType, *ast.ArrayType:
		return t, curPkgDir, scope, importAliases, dotImports, litValueKey
	case *ast.StructType:
		return t, curPkgDir, scope, importAliases, dotImports, litStruct
	case *ast.Ident:
		if scope != nil {
			if td, ok := scope.lookupType(t.Name); ok {
				return resolveCompositeLitTarget(td.expr, td.pkgDir, td.scope, td.importAliases, td.dotImports, typeDefs, depth+1)
			}
			if scope.isShadowed(t.Name) {
				return nil, curPkgDir, scope, importAliases, dotImports, litUnknown
			}
		}
		if td, ok := typeDefs[curPkgDir][t.Name]; ok {
			return resolveCompositeLitTarget(td.expr, td.pkgDir, nil, td.importAliases, td.dotImports, typeDefs, depth+1)
		}
		for _, dotPkg := range dotImports {
			if td, ok := typeDefs[dotPkg][t.Name]; ok {
				return resolveCompositeLitTarget(td.expr, td.pkgDir, nil, td.importAliases, td.dotImports, typeDefs, depth+1)
			}
		}
	case *ast.SelectorExpr:
		if pkgIdent, ok := t.X.(*ast.Ident); ok && (scope == nil || !scope.isShadowed(pkgIdent.Name)) {
			if targetPkg, ok := importAliases[pkgIdent.Name]; ok {
				if td, ok := typeDefs[targetPkg][t.Sel.Name]; ok {
					return resolveCompositeLitTarget(td.expr, td.pkgDir, nil, td.importAliases, td.dotImports, typeDefs, depth+1)
				}
			}
		}
	}
	return nil, curPkgDir, scope, importAliases, dotImports, litUnknown
}

func findDeadInternalFuncs(modRoot string) ([]string, error) {
	absRoot, err := filepath.Abs(modRoot)
	if err != nil {
		return nil, err
	}
	funcs, pkgRefs, err := analyzeModule(absRoot)
	if err != nil {
		return nil, err
	}

	sort.Slice(funcs, func(i, j int) bool {
		if funcs[i].pos.Filename != funcs[j].pos.Filename {
			return funcs[i].pos.Filename < funcs[j].pos.Filename
		}
		return funcs[i].pos.Line < funcs[j].pos.Line
	})

	var findings []string
	for _, fn := range funcs {
		if pkgRefs[fn.pkgDir][fn.name] > 0 {
			continue
		}
		rel, _ := filepath.Rel(absRoot, fn.pos.Filename)
		findings = append(findings, fmt.Sprintf("%s:%d: exported internal func %s has no non-test callers",
			filepath.ToSlash(rel), fn.pos.Line, fn.name))
	}
	return findings, nil
}

func analyzeModule(absRoot string) ([]exportedFunc, map[string]map[string]int, error) {
	modPath := readModulePath(absRoot)

	fset := token.NewFileSet()
	type parsedFileInfo struct {
		pkgDir        string
		file          *ast.File
		declIdents    map[*ast.Ident]bool
		importAliases map[string]string
		dotImports    []string
	}
	var parsedFiles []parsedFileInfo
	var funcs []exportedFunc
	pkgNameByDir := make(map[string]string)
	exportedDeclsByPkg := make(map[string]map[string]bool)
	typeDefsByPkg := make(map[string]map[string]typeDef)

	addExportedDecl := func(pkgDir, name string) {
		if exportedDeclsByPkg[pkgDir] == nil {
			exportedDeclsByPkg[pkgDir] = make(map[string]bool)
		}
		exportedDeclsByPkg[pkgDir][name] = true
	}

	err := filepath.WalkDir(absRoot, func(filePath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if base == "bin" || base == ".git" || strings.HasPrefix(base, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(filePath, ".go") || strings.HasSuffix(filePath, "_test.go") {
			return nil
		}

		parsedFile, parseErr := parser.ParseFile(fset, filePath, nil, 0)
		if parseErr != nil {
			return parseErr
		}

		rel, _ := filepath.Rel(absRoot, filePath)
		relSlash := filepath.ToSlash(rel)
		pkgDir := path.Dir(relSlash)
		pkgNameByDir[pkgDir] = parsedFile.Name.Name
		isCheckedInternal := strings.HasPrefix(pkgDir, "internal/") &&
			pkgDir != "internal/e2e" &&
			!strings.HasPrefix(pkgDir, "internal/e2e/")

		declIdents := make(map[*ast.Ident]bool)
		for _, decl := range parsedFile.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv != nil || !ast.IsExported(d.Name.Name) {
					continue
				}
				declIdents[d.Name] = true
				addExportedDecl(pkgDir, d.Name.Name)
				if isCheckedInternal {
					funcs = append(funcs, exportedFunc{
						pkgDir: pkgDir,
						name:   d.Name.Name,
						pos:    fset.Position(d.Name.Pos()),
						ident:  d.Name,
					})
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if ast.IsExported(s.Name.Name) {
							declIdents[s.Name] = true
							addExportedDecl(pkgDir, s.Name.Name)
						}
					case *ast.ValueSpec:
						for _, id := range s.Names {
							if ast.IsExported(id.Name) {
								declIdents[id] = true
								addExportedDecl(pkgDir, id.Name)
							}
						}
					}
				}
			}
		}

		parsedFiles = append(parsedFiles, parsedFileInfo{
			pkgDir:     pkgDir,
			file:       parsedFile,
			declIdents: declIdents,
		})
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	for i := range parsedFiles {
		pf := &parsedFiles[i]
		importAliases := make(map[string]string)
		var dotImports []string
		for _, imp := range pf.file.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			targetPkgDir, ok := resolveLocalImport(modPath, impPath, pkgNameByDir)
			if !ok {
				continue
			}
			if imp.Name != nil {
				switch imp.Name.Name {
				case "_":
				case ".":
					dotImports = append(dotImports, targetPkgDir)
				default:
					importAliases[imp.Name.Name] = targetPkgDir
				}
				continue
			}
			alias := pkgNameByDir[targetPkgDir]
			if alias == "" {
				alias = path.Base(impPath)
			}
			importAliases[alias] = targetPkgDir
		}
		pf.importAliases = importAliases
		pf.dotImports = dotImports

		for _, decl := range pf.file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || ts.Type == nil {
					continue
				}
				if typeDefsByPkg[pf.pkgDir] == nil {
					typeDefsByPkg[pf.pkgDir] = make(map[string]typeDef)
				}
				typeDefsByPkg[pf.pkgDir][ts.Name.Name] = typeDef{
					pkgDir:        pf.pkgDir,
					expr:          ts.Type,
					importAliases: importAliases,
					dotImports:    dotImports,
				}
			}
		}
	}

	pkgRefs := make(map[string]map[string]int) // pkgDir -> name -> count
	addRef := func(pkgDir, name string) {
		if pkgRefs[pkgDir] == nil {
			pkgRefs[pkgDir] = make(map[string]int)
		}
		pkgRefs[pkgDir][name]++
	}

	for _, pf := range parsedFiles {
		scanFileRefs(pf.file, pf.pkgDir, pf.declIdents, pf.importAliases, pf.dotImports, exportedDeclsByPkg, typeDefsByPkg, addRef)
	}

	return funcs, pkgRefs, nil
}

type lexicalScope struct {
	parent     *lexicalScope
	names      map[string]bool
	localTypes map[string]typeDef
}

func (s *lexicalScope) push() *lexicalScope {
	return &lexicalScope{
		parent: s,
		names:  make(map[string]bool),
	}
}

func (s *lexicalScope) declare(name string) {
	if s == nil || name == "" || name == "_" {
		return
	}
	s.names[name] = true
}

func (s *lexicalScope) declareType(name string, td typeDef) {
	if s == nil || name == "" || name == "_" {
		return
	}
	if s.localTypes == nil {
		s.localTypes = make(map[string]typeDef)
	}
	s.localTypes[name] = td
}

func (s *lexicalScope) snapshot() *lexicalScope {
	if s == nil {
		return nil
	}
	var names map[string]bool
	if len(s.names) > 0 {
		names = make(map[string]bool, len(s.names))
		for k, v := range s.names {
			names[k] = v
		}
	}
	var localTypes map[string]typeDef
	if len(s.localTypes) > 0 {
		localTypes = make(map[string]typeDef, len(s.localTypes))
		for k, v := range s.localTypes {
			localTypes[k] = v
		}
	}
	return &lexicalScope{
		parent:     s.parent.snapshot(),
		names:      names,
		localTypes: localTypes,
	}
}

func (s *lexicalScope) lookupType(name string) (typeDef, bool) {
	for cur := s; cur != nil; cur = cur.parent {
		if td, ok := cur.localTypes[name]; ok {
			return td, true
		}
		if cur.names[name] {
			return typeDef{}, false
		}
	}
	return typeDef{}, false
}

func (s *lexicalScope) isShadowed(name string) bool {
	for cur := s; cur != nil; cur = cur.parent {
		if cur.names[name] {
			return true
		}
	}
	return false
}

func scanFileRefs(
	file *ast.File,
	pkgDir string,
	declIdents map[*ast.Ident]bool,
	importAliases map[string]string,
	dotImports []string,
	exportedDeclsByPkg map[string]map[string]bool,
	typeDefsByPkg map[string]map[string]typeDef,
	addRef func(pkgDir, name string),
) {
	rootScope := &lexicalScope{names: make(map[string]bool)}

	var scan func(n ast.Node, scope *lexicalScope)
	scanFieldList := func(fl *ast.FieldList, typeScope, declareScope *lexicalScope) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			if field.Type != nil {
				scan(field.Type, typeScope)
			}
			for _, name := range field.Names {
				declareScope.declare(name.Name)
			}
		}
	}
	scanFuncType := func(ft *ast.FuncType, outer *lexicalScope) *lexicalScope {
		sigScope := outer.push()
		fnScope := sigScope.push()
		if ft != nil {
			scanFieldList(ft.TypeParams, outer, sigScope)
			scanFieldList(ft.Params, sigScope, fnScope)
			scanFieldList(ft.Results, sigScope, fnScope)
		}
		return fnScope
	}

	var scanCompositeLit func(
		lit *ast.CompositeLit,
		scope *lexicalScope,
		inferredType ast.Expr,
		typePkgDir string,
		typeScope *lexicalScope,
		typeAliases map[string]string,
		typeDotImports []string,
	)
	scanCompositeLit = func(
		lit *ast.CompositeLit,
		scope *lexicalScope,
		inferredType ast.Expr,
		typePkgDir string,
		typeScope *lexicalScope,
		typeAliases map[string]string,
		typeDotImports []string,
	) {
		if lit.Type != nil {
			scan(lit.Type, scope)
			inferredType = lit.Type
			typePkgDir = pkgDir
			typeScope = scope
			typeAliases = importAliases
			typeDotImports = dotImports
		}
		resolvedType, rPkg, rScope, rAliases, rDots, kind := resolveCompositeLitTarget(
			inferredType, typePkgDir, typeScope, typeAliases, typeDotImports, typeDefsByPkg, 0,
		)
		var elemExpr ast.Expr
		var keyExpr ast.Expr
		switch rt := resolvedType.(type) {
		case *ast.MapType:
			keyExpr = rt.Key
			elemExpr = rt.Value
		case *ast.ArrayType:
			elemExpr = rt.Elt
		}
		scanElt := func(e ast.Expr, expected ast.Expr) {
			if innerLit, ok := e.(*ast.CompositeLit); ok && innerLit.Type == nil && expected != nil {
				scanCompositeLit(innerLit, scope, expected, rPkg, rScope, rAliases, rDots)
				return
			}
			scan(e, scope)
		}
		for _, elt := range lit.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				if _, isIdentKey := kv.Key.(*ast.Ident); !isIdentKey || kind == litValueKey {
					scanElt(kv.Key, keyExpr)
				}
				scanElt(kv.Value, elemExpr)
				continue
			}
			scanElt(elt, elemExpr)
		}
	}

	scan = func(n ast.Node, scope *lexicalScope) {
		if n == nil {
			return
		}
		switch node := n.(type) {
		case *ast.File:
			for _, d := range node.Decls {
				scan(d, scope)
			}
		case *ast.FuncDecl:
			sigScope := scope.push()
			fnScope := sigScope.push()
			scanFieldList(node.Recv, scope, fnScope)
			if node.Type != nil {
				scanFieldList(node.Type.TypeParams, scope, sigScope)
				scanFieldList(node.Type.Params, sigScope, fnScope)
				scanFieldList(node.Type.Results, sigScope, fnScope)
			}
			if node.Body != nil {
				for _, stmt := range node.Body.List {
					scan(stmt, fnScope)
				}
			}
		case *ast.FuncLit:
			fnScope := scanFuncType(node.Type, scope)
			if node.Body != nil {
				for _, stmt := range node.Body.List {
					scan(stmt, fnScope)
				}
			}
		case *ast.GenDecl:
			for _, spec := range node.Specs {
				scan(spec, scope)
			}
		case *ast.TypeSpec:
			if scope != rootScope {
				scope.declare(node.Name.Name)
				if node.Type != nil {
					scope.declareType(node.Name.Name, typeDef{
						pkgDir:        pkgDir,
						expr:          node.Type,
						scope:         scope.snapshot(),
						importAliases: importAliases,
						dotImports:    dotImports,
					})
				}
			}
			typeScope := scope.push()
			scanFieldList(node.TypeParams, scope, typeScope)
			if node.Type != nil {
				scan(node.Type, typeScope)
			}
		case *ast.StructType:
			if node.Fields != nil {
				for _, field := range node.Fields.List {
					if field.Type != nil {
						scan(field.Type, scope)
					}
				}
			}
		case *ast.InterfaceType:
			if node.Methods != nil {
				for _, method := range node.Methods.List {
					if method.Type != nil {
						scan(method.Type, scope)
					}
				}
			}
		case *ast.ValueSpec:
			if node.Type != nil {
				scan(node.Type, scope)
			}
			for _, v := range node.Values {
				scan(v, scope)
			}
			if scope != rootScope {
				for _, id := range node.Names {
					scope.declare(id.Name)
				}
			}
		case *ast.BlockStmt:
			bScope := scope.push()
			for _, stmt := range node.List {
				scan(stmt, bScope)
			}
		case *ast.IfStmt:
			ifScope := scope.push()
			scan(node.Init, ifScope)
			scan(node.Cond, ifScope)
			if node.Body != nil {
				bScope := ifScope.push()
				for _, stmt := range node.Body.List {
					scan(stmt, bScope)
				}
			}
			scan(node.Else, ifScope)
		case *ast.ForStmt:
			forScope := scope.push()
			scan(node.Init, forScope)
			scan(node.Cond, forScope)
			scan(node.Post, forScope)
			if node.Body != nil {
				bScope := forScope.push()
				for _, stmt := range node.Body.List {
					scan(stmt, bScope)
				}
			}
		case *ast.RangeStmt:
			scan(node.X, scope)
			rScope := scope.push()
			if node.Tok == token.DEFINE {
				if id, ok := node.Key.(*ast.Ident); ok {
					rScope.declare(id.Name)
				}
				if id, ok := node.Value.(*ast.Ident); ok {
					rScope.declare(id.Name)
				}
			} else {
				scan(node.Key, scope)
				scan(node.Value, scope)
			}
			if node.Body != nil {
				bScope := rScope.push()
				for _, stmt := range node.Body.List {
					scan(stmt, bScope)
				}
			}
		case *ast.SwitchStmt:
			swScope := scope.push()
			scan(node.Init, swScope)
			scan(node.Tag, swScope)
			scan(node.Body, swScope)
		case *ast.TypeSwitchStmt:
			tsScope := scope.push()
			scan(node.Init, tsScope)
			var guardVars []string
			if assign, ok := node.Assign.(*ast.AssignStmt); ok && assign.Tok == token.DEFINE {
				for _, rhs := range assign.Rhs {
					scan(rhs, tsScope)
				}
				for _, lhs := range assign.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						guardVars = append(guardVars, id.Name)
					} else {
						scan(lhs, tsScope)
					}
				}
			} else {
				scan(node.Assign, tsScope)
			}
			if node.Body != nil {
				bodyScope := tsScope.push()
				for _, stmt := range node.Body.List {
					if cc, ok := stmt.(*ast.CaseClause); ok {
						for _, e := range cc.List {
							scan(e, bodyScope)
						}
						caseScope := bodyScope.push()
						for _, gv := range guardVars {
							caseScope.declare(gv)
						}
						for _, cStmt := range cc.Body {
							scan(cStmt, caseScope)
						}
						continue
					}
					scan(stmt, bodyScope)
				}
			}
		case *ast.CaseClause:
			for _, e := range node.List {
				scan(e, scope)
			}
			caseScope := scope.push()
			for _, stmt := range node.Body {
				scan(stmt, caseScope)
			}
		case *ast.SelectStmt:
			scan(node.Body, scope)
		case *ast.CommClause:
			commScope := scope.push()
			scan(node.Comm, commScope)
			for _, stmt := range node.Body {
				scan(stmt, commScope)
			}
		case *ast.AssignStmt:
			for _, rhs := range node.Rhs {
				scan(rhs, scope)
			}
			if node.Tok == token.DEFINE {
				for _, lhs := range node.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						scope.declare(id.Name)
					} else {
						scan(lhs, scope)
					}
				}
			} else {
				for _, lhs := range node.Lhs {
					scan(lhs, scope)
				}
			}
		case *ast.CompositeLit:
			scanCompositeLit(node, scope, nil, pkgDir, scope, importAliases, dotImports)
		case *ast.SelectorExpr:
			if xIdent, ok := node.X.(*ast.Ident); ok {
				if ast.IsExported(node.Sel.Name) && !scope.isShadowed(xIdent.Name) {
					if targetPkgDir, imported := importAliases[xIdent.Name]; imported {
						addRef(targetPkgDir, node.Sel.Name)
					}
				}
				return
			}
			scan(node.X, scope)
		case *ast.Ident:
			if declIdents[node] || !ast.IsExported(node.Name) || scope.isShadowed(node.Name) {
				return
			}
			addRef(pkgDir, node.Name)
			for _, dotPkgDir := range dotImports {
				if exportedDeclsByPkg[dotPkgDir][node.Name] {
					addRef(dotPkgDir, node.Name)
				}
			}
		default:
			ast.Inspect(node, func(child ast.Node) bool {
				if child == nil || child == node {
					return true
				}
				scan(child, scope)
				return false
			})
		}
	}

	scan(file, rootScope)
}

func runSelfTest() error {
	tmpDir, err := os.MkdirTemp("", "dead-internal-selftest-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	if err := os.MkdirAll(filepath.Join(tmpDir, "internal", "probe"), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(tmpDir, "internal", "other"), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(tmpDir, "cmd", "app"), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(tmpDir, "cmd", "aliasapp"), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(tmpDir, "cmd", "dotapp"), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(tmpDir, "cmd", "shadowapp"), 0o755); err != nil {
		return err
	}

	probeSrc := `package probe

func LiveFunc() {}
func AliasedFunc() {}
func DotFunc() {}
func DeadFunc() {}
func ShadowedParamFunc() {}
func ShadowedRecvFunc() {}
func ShadowedLocalFunc() {}
func ShadowedIfFunc() {}
func ShadowedSwitchFunc() {}
func DotShadowedFunc() {}
func DotFieldKeyFunc() {}
func DotMapKeyFunc() {}
func DotLocalMapKeyFunc() {}
func DotOuterScopedMapKeyFunc() {}
func DotSameBlockShadowedMapKeyFunc() {}
func DotSameBlockLaterStructKeyFunc() {}
type ParamType struct{}
`
	if err := os.WriteFile(filepath.Join(tmpDir, "internal", "probe", "probe.go"), []byte(probeSrc), 0o644); err != nil {
		return err
	}
	otherSrc := "package other\n\nfunc DeadFunc() {}\nfunc OtherOnlyExported() {}\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "internal", "other", "other.go"), []byte(otherSrc), 0o644); err != nil {
		return err
	}
	// other.DeadFunc() and widget{}.DeadFunc() must NOT satisfy internal/probe.DeadFunc.
	appSrc := "package main\n\nimport (\n\t\"example.com/internal/other\"\n\t\"example.com/internal/probe\"\n)\n\ntype widget struct{}\nfunc (widget) DeadFunc() {}\n\nfunc main() {\n\tprobe.LiveFunc()\n\tother.DeadFunc()\n\twidget{}.DeadFunc()\n}\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "cmd", "app", "main.go"), []byte(appSrc), 0o644); err != nil {
		return err
	}
	aliasSrc := "package main\n\nimport p \"example.com/internal/probe\"\n\nfunc main() { p.AliasedFunc() }\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "cmd", "aliasapp", "main.go"), []byte(aliasSrc), 0o644); err != nil {
		return err
	}
	dotSrc := `package main

import . "example.com/internal/probe"

type box struct {
	DotFieldKeyFunc int
}

type namedMap map[any]int

func OtherOnlyExported() {}

func main() {
	DotFunc()
	DotShadowedFunc := 1
	_ = DotShadowedFunc
	_ = box{DotFieldKeyFunc: 1}
	_ = namedMap{DotMapKeyFunc: 1}
	type localNamedMap map[any]int
	_ = localNamedMap{DotLocalMapKeyFunc: 1}
	type outerMapBase map[any]int
	type outerScopedMap outerMapBase
	{
		type outerMapBase struct {
			DotOuterScopedMapKeyFunc int
		}
		_ = outerScopedMap{DotOuterScopedMapKeyFunc: 1}
	}
	type outerSameBlockMap map[any]int
	{
		type sameBlockAlias outerSameBlockMap
		type outerSameBlockMap struct {
			DotSameBlockShadowedMapKeyFunc int
			DotSameBlockLaterStructKeyFunc int
		}
		_ = sameBlockAlias{DotSameBlockShadowedMapKeyFunc: 1}
		type laterSameBlockAlias outerSameBlockMap
		_ = laterSameBlockAlias{DotSameBlockLaterStructKeyFunc: 1}
	}
	OtherOnlyExported()
}
`
	if err := os.WriteFile(filepath.Join(tmpDir, "cmd", "dotapp", "main.go"), []byte(dotSrc), 0o644); err != nil {
		return err
	}
	shadowSrc := `package main

import "example.com/internal/probe"

type localDummy struct{}

func (localDummy) ShadowedParamFunc() {}
func (localDummy) ShadowedRecvFunc() {}
func (localDummy) ShadowedLocalFunc() {}
func (localDummy) ShadowedIfFunc() {}
func (localDummy) ShadowedSwitchFunc() {}

func byParam(probe localDummy) {
	probe.ShadowedParamFunc()
}

func sigAfterParam(probe int, _ probe.ParamType) {}

func (probe localDummy) byRecv() {
	probe.ShadowedRecvFunc()
}

func switchGuardShadow(v any) {
	switch probe := v.(type) {
	case probe.ParamType:
		_ = probe
	case localDummy:
		probe.ShadowedSwitchFunc()
	}
}

func main() {
	byParam(localDummy{})
	sigAfterParam(1, probe.ParamType{})
	_ = func(probe int, _ probe.ParamType) {}
	localDummy{}.byRecv()
	switchGuardShadow(nil)
	probe := localDummy{}
	probe.ShadowedLocalFunc()
	if probe := (localDummy{}); true {
		probe.ShadowedIfFunc()
	}
}
`
	if err := os.WriteFile(filepath.Join(tmpDir, "cmd", "shadowapp", "main.go"), []byte(shadowSrc), 0o644); err != nil {
		return err
	}

	wantDead := []string{
		"DeadFunc",
		"DotFieldKeyFunc",
		"DotSameBlockLaterStructKeyFunc",
		"DotShadowedFunc",
		"ShadowedIfFunc",
		"ShadowedLocalFunc",
		"ShadowedParamFunc",
		"ShadowedRecvFunc",
		"ShadowedSwitchFunc",
	}
	checkFindings := func(label string, findings []string) error {
		var gotProbe []string
		for _, f := range findings {
			if strings.Contains(f, "internal/probe/probe.go") {
				gotProbe = append(gotProbe, f)
			}
		}
		if len(gotProbe) != len(wantDead) {
			return fmt.Errorf("%s: got probe findings %v, want %d dead funcs (%v)", label, gotProbe, len(wantDead), wantDead)
		}
		for _, name := range wantDead {
			found := false
			for _, f := range gotProbe {
				if strings.Contains(f, " "+name+" ") {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("%s: missing expected dead func %s in %v", label, name, gotProbe)
			}
		}
		for _, live := range []string{"LiveFunc", "AliasedFunc", "DotFunc", "DotMapKeyFunc", "DotLocalMapKeyFunc", "DotOuterScopedMapKeyFunc", "DotSameBlockShadowedMapKeyFunc"} {
			for _, f := range gotProbe {
				if strings.Contains(f, " "+live+" ") {
					return fmt.Errorf("%s: live func %s falsely flagged in %v", label, live, gotProbe)
				}
			}
		}
		return nil
	}

	findings, err := findDeadInternalFuncs(tmpDir)
	if err != nil {
		return err
	}
	if err := checkFindings("no-gomod", findings); err != nil {
		return err
	}
	_, refsNoMod, err := analyzeModule(tmpDir)
	if err != nil {
		return err
	}
	if refsNoMod["internal/probe"]["ParamType"] != 4 {
		return fmt.Errorf("no-gomod: ParamType refs = %d, want 4 (FuncDecl param, call arg, FuncLit param, TypeSwitch case)", refsNoMod["internal/probe"]["ParamType"])
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "go.mod"), []byte("module example.com\n\ngo 1.27.4\n"), 0o644); err != nil {
		return err
	}
	findingsMod, err := findDeadInternalFuncs(tmpDir)
	if err != nil {
		return err
	}
	if err := checkFindings("with-gomod", findingsMod); err != nil {
		return err
	}
	_, refsMod, err := analyzeModule(tmpDir)
	if err != nil {
		return err
	}
	if refsMod["internal/probe"]["ParamType"] != 4 {
		return fmt.Errorf("with-gomod: ParamType refs = %d, want 4", refsMod["internal/probe"]["ParamType"])
	}
	return nil
}

func main() {
	selfTest := flag.Bool("self-test", false, "Verify check_dead_internal flags synthetic dead exports cleanly")
	flag.Parse()

	if *selfTest {
		if err := runSelfTest(); err != nil {
			fmt.Fprintf(os.Stderr, "check_dead_internal -self-test: %v\n", err)
			os.Exit(1)
		}
		return
	}

	modRoot := "."
	if flag.NArg() > 0 {
		modRoot = flag.Arg(0)
	}
	findings, err := findDeadInternalFuncs(modRoot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check_dead_internal: %v\n", err)
		os.Exit(2)
	}
	for _, f := range findings {
		fmt.Fprintln(os.Stderr, f)
	}
	if len(findings) > 0 {
		os.Exit(1)
	}
}
