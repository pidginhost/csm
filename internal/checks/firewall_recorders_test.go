package checks

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// TestFirewallMutationsHaveRecorders finds every exported engine method that
// can write the saved rows, open a journal record or send a kernel batch, and
// checks its entry in firewallMutations. Names are followed without types, so
// it can only find too many methods, never too few.
func TestFirewallMutationsHaveRecorders(t *testing.T) {
	const (
		save   = "writeStateLocked"   // the only writer of the engine's rows
		intent = "beginActionLocked"  // opens a journal record
		kernel = "Flush"              // sends an nftables batch
		engine = "internal/firewall/" // the walk of call sites skips this package
	)
	files, err := filepath.Glob(filepath.Join(repoRootFromSource(t), engine, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	uses := map[string]map[string]bool{}
	exported := map[string]bool{}
	for _, path := range files {
		// The stub for other platforms changes nothing.
		if strings.HasSuffix(path, "_test.go") || filepath.Base(path) == "engine_other.go" {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			name := fn.Name.Name
			if fn.Name.IsExported() && strings.HasSuffix(stampSiteKey("engine.go", fn), ":Engine."+name) {
				exported[name] = true
			}
			if uses[name] == nil {
				uses[name] = map[string]bool{}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					uses[name][id.Name] = true
				}
				return true
			})
		}
	}
	reach := func(from string) map[string]bool {
		seen := map[string]bool{}
		var walk func(string)
		walk = func(name string) {
			for next := range uses[name] {
				if !seen[next] {
					seen[next] = true
					walk(next)
				}
			}
		}
		walk(from)
		return seen
	}
	for _, name := range []string{save, intent} {
		if uses[name] == nil {
			t.Fatalf("the engine has no %s; update this test", name)
		}
	}
	for name := range exported {
		reached := reach(name)
		if !reached[save] && !reached[intent] && !reached[kernel] {
			if _, listed := firewallMutations[name]; listed {
				t.Errorf("firewallMutations lists %s, which changes nothing", name)
			}
			continue
		}
		recorder, listed := firewallMutations[name]
		if !listed {
			t.Errorf("engine method %s changes the firewall but names no recorder", name)
			continue
		}
		switch recorder {
		case recordJournal, recordExpiry: // expiry shares the path and is skipped there
			if !reached[intent] {
				t.Errorf("%s is listed as %s but never opens a journal record", name, recorder)
			}
		case recordLedger, recordStartup, recordRefresh:
			if reached[intent] {
				t.Errorf("%s is listed as %s but opens a journal record", name, recorder)
			}
		default:
			t.Errorf("%s names %q, which is not a recorder", name, recorder)
		}
	}
	for name := range firewallMutations {
		if !exported[name] {
			t.Errorf("firewallMutations lists %s, which the engine does not have", name)
		}
	}
}
