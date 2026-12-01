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

func findDeadInternalFuncs(modRoot string) ([]string, error) {
	absRoot, err := filepath.Abs(modRoot)
	if err != nil {
		return nil, err
	}

	fset := token.NewFileSet()
	var funcs []exportedFunc
	samePkgRefs := make(map[string]map[string]int) // pkgDir -> name -> count
	crossPkgRefs := make(map[string]int)           // name -> count

	err = filepath.WalkDir(absRoot, func(filePath string, d fs.DirEntry, walkErr error) error {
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
		isCheckedInternal := strings.HasPrefix(pkgDir, "internal/") &&
			pkgDir != "internal/e2e" &&
			!strings.HasPrefix(pkgDir, "internal/e2e/")

		declIdents := make(map[*ast.Ident]bool)
		selIdents := make(map[*ast.Ident]bool)

		for _, decl := range parsedFile.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !ast.IsExported(fn.Name.Name) {
				continue
			}
			declIdents[fn.Name] = true
			if isCheckedInternal {
				funcs = append(funcs, exportedFunc{
					pkgDir: pkgDir,
					name:   fn.Name.Name,
					pos:    fset.Position(fn.Name.Pos()),
					ident:  fn.Name,
				})
			}
		}

		ast.Inspect(parsedFile, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				selIdents[sel.Sel] = true
				if ast.IsExported(sel.Sel.Name) {
					crossPkgRefs[sel.Sel.Name]++
				}
			}
			return true
		})

		if samePkgRefs[pkgDir] == nil {
			samePkgRefs[pkgDir] = make(map[string]int)
		}
		ast.Inspect(parsedFile, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok || declIdents[id] || selIdents[id] || !ast.IsExported(id.Name) {
				return true
			}
			samePkgRefs[pkgDir][id.Name]++
			return true
		})
		return nil
	})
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
		if crossPkgRefs[fn.name] > 0 || samePkgRefs[fn.pkgDir][fn.name] > 0 {
			continue
		}
		rel, _ := filepath.Rel(absRoot, fn.pos.Filename)
		findings = append(findings, fmt.Sprintf("%s:%d: exported internal func %s has no non-test callers",
			filepath.ToSlash(rel), fn.pos.Line, fn.name))
	}
	return findings, nil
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
	if err := os.MkdirAll(filepath.Join(tmpDir, "cmd", "app"), 0o755); err != nil {
		return err
	}
	probeSrc := "package probe\n\nfunc LiveFunc() {}\nfunc DeadFunc() {}\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "internal", "probe", "probe.go"), []byte(probeSrc), 0o644); err != nil {
		return err
	}
	appSrc := "package main\n\nimport \"example.com/internal/probe\"\n\nfunc main() { probe.LiveFunc() }\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "cmd", "app", "main.go"), []byte(appSrc), 0o644); err != nil {
		return err
	}

	findings, err := findDeadInternalFuncs(tmpDir)
	if err != nil {
		return err
	}
	if len(findings) != 1 || !strings.Contains(findings[0], "DeadFunc") || strings.Contains(findings[0], "LiveFunc") {
		return fmt.Errorf("unexpected self-test findings: %v (want exactly DeadFunc)", findings)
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
