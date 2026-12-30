package checks

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/state"
)

// processTextNames are the names under which the code reads what an account
// wrote about its own process: struct fields, parameters, files in /proc/PID
// and the redaction every quoted command line goes through.
var processTextNames = map[string]bool{
	"comm": true, "parentcomm": true, "cmdline": true, "redactcommandline": true,
}

// processText follows process text through assignments and return values. A
// function that receives it as a parameter is found by the parameter's name.
type processText struct {
	sources *producerSources
	objects map[any]bool    // by the parser's object
	returns map[string]bool // package and function name
}

func (p *processText) returned(f *ast.File, call *ast.CallExpr) bool {
	d := p.sources.declaration(f, call.Fun)
	if fn, ok := d.node.(*ast.FuncDecl); ok {
		return p.returns[d.file.Name.Name+"."+fn.Name.Name]
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && p.returns[f.Name.Name+"."+sel.Sel.Name]
}

// quotes reports whether e carries process text. A comparison only judges it.
func (p *processText) quotes(f *ast.File, e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.BinaryExpr:
			return !found && v.Op == token.ADD
		case *ast.BasicLit:
			s, ok := stringLit(v)
			found = found || (ok && processTextNames[filepath.Base(s)])
		case *ast.SelectorExpr:
			found = found || processTextNames[strings.ToLower(v.Sel.Name)]
		case *ast.Ident:
			found = found || p.objects[v.Obj]
		case *ast.CallExpr:
			found = found || p.returned(f, v)
		}
		return !found
	})
	return found
}

// spread marks the variables and functions of f that carry process text and
// reports whether any is new.
func (p *processText) spread(f *ast.File) bool {
	before := len(p.objects) + len(p.returns)
	mark := func(e ast.Expr) {
		for {
			switch v := e.(type) {
			case *ast.IndexExpr:
				e = v.X
				continue
			case *ast.SelectorExpr:
				e = v.X
				continue
			case *ast.UnaryExpr:
				e = v.X
				continue
			case *ast.Ident:
				if v.Obj != nil {
					p.objects[v.Obj] = true
				}
			}
			return
		}
	}
	for _, decl := range f.Decls {
		ast.Inspect(decl, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.Field:
				for _, name := range v.Names {
					if processTextNames[strings.ToLower(name.Name)] {
						mark(name)
					}
				}
			case *ast.AssignStmt:
				for i, lhs := range v.Lhs {
					if p.quotes(f, v.Rhs[min(i, len(v.Rhs)-1)]) {
						mark(lhs)
					}
				}
			case *ast.RangeStmt:
				if v.Value != nil && p.quotes(f, v.X) {
					mark(v.Value)
				}
			case *ast.ReturnStmt:
				for _, result := range v.Results {
					if fn, ok := decl.(*ast.FuncDecl); ok && p.quotes(f, result) {
						p.returns[f.Name.Name+"."+fn.Name.Name] = true
					}
				}
			case *ast.CallExpr:
				// A builder collects text through its methods or fmt.Fprintf.
				sel, ok := v.Fun.(*ast.SelectorExpr)
				for _, arg := range v.Args {
					if !ok || !p.quotes(f, arg) {
						continue
					}
					if strings.HasPrefix(sel.Sel.Name, "Write") {
						mark(sel.X)
					} else if strings.HasPrefix(sel.Sel.Name, "Fprint") {
						mark(v.Args[0])
					}
				}
			}
			return true
		})
	}
	return len(p.objects)+len(p.returns) > before
}

// The account that starts a process writes its command name and command line.
// So a path rule for a check that quotes them must match the program that
// runs, or the file the finding names, and never a path in that text.
func TestChecksQuotingProcessTextMatchOnlyTheProgram(t *testing.T) {
	root := repoRootFromSource(t)
	fset, byDir := parseProductionSources(t, root)
	p := &processText{newProducerSources(root, byDir), map[any]bool{}, map[string]bool{}}
	for changed := true; changed; {
		changed = false
		for f := range p.sources.files {
			changed = p.spread(f) || changed
		}
	}
	found := map[string]bool{}
	var missing []string
	for _, files := range byDir {
		consts, returns := packageStringValues(files)
		for _, f := range files {
			for _, decl := range f.Decls {
				ast.Inspect(decl, func(n ast.Node) bool {
					lit, isLit := n.(*ast.CompositeLit)
					if !isLit {
						return true
					}
					typ := p.sources.shape(p.sources.literalType(f, lit))
					if typ.expr == nil || !p.sources.finding(typ) {
						return true
					}
					fields := map[string]ast.Expr{}
					for _, elt := range lit.Elts {
						if kv, ok := elt.(*ast.KeyValueExpr); ok {
							fields[kv.Key.(*ast.Ident).Name] = kv.Value
						}
					}
					quoted := false
					for _, name := range []string{"Message", "Details"} {
						quoted = quoted || (fields[name] != nil && p.quotes(f, fields[name]))
					}
					// The text can also be added to the finding later.
					if assign, ok := p.sources.parents[lit].(*ast.AssignStmt); ok && len(assign.Lhs) == 1 {
						quoted = quoted || p.quotes(f, assign.Lhs[0])
					}
					if !quoted || fields["FilePath"] != nil {
						return true
					}
					where, _ := filepath.Rel(root, fset.Position(lit.Pos()).String())
					names, ok := resolveCheckNames(fields["Check"], decl, consts, returns)
					if !ok {
						missing = append(missing, where+": check name not resolved")
					}
					for _, name := range names {
						found[name] = true
						if !state.ProgramOnly(name) {
							missing = append(missing, where+": "+name)
						}
					}
					return true
				})
			}
		}
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("%s quotes process text but is not in processTextChecks of internal/state", m)
	}
	// Checks that quote it through a field, a variable and a helper.
	for _, name := range []string{"suspicious_process", "database_dump", "perf_php_processes", "java_spawned_shell", "kernel_mitigation"} {
		if !found[name] {
			t.Errorf("the scan no longer sees %s quote process text", name)
		}
	}
}
