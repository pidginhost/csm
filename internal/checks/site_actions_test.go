package checks

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/sourcewalk"
)

// Site authority belongs to what an operator starts. Each place that hands
// it out is listed here with the person behind it; a new one is a decision,
// not a refactoring.
var siteAuthoritySources = map[string]string{
	"cmd/csm/clean.go":                         "csm clean, typed by an operator",
	"internal/webui/api.go":                    "a fix, a bulk fix or a re-check clicked in the web UI",
	"internal/daemon/scanjob.go":               "a scan with quarantine, started by an operator",
	"internal/webui/performance_api.go":        "a performance fix clicked in the web UI",
	"internal/webui/api_quarantine_restore.go": "a restore clicked in the web UI",
}

func TestSiteAuthorityComesOnlyFromOperators(t *testing.T) {
	root := filepath.Join("..", "..")
	var got []string
	for _, tree := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, tree), sourcewalk.IgnoreVanished(filepath.Join(root, tree), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			grants := false
			ast.Inspect(file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.FuncDecl:
					// The constructor's own body.
					return n.Name.Name != "NewSiteActions"
				case *ast.CompositeLit:
					typ := n.Type
					if sel, ok := typ.(*ast.SelectorExpr); ok {
						typ = sel.Sel
					}
					if id, ok := typ.(*ast.Ident); ok && id.Name == "SiteActions" {
						grants = true
					}
				case *ast.Ident:
					grants = grants || n.Name == "NewSiteActions"
				}
				return true
			})
			if grants {
				got = append(got, filepath.ToSlash(rel))
			}
			return nil
		}))
		if err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(got)
	var want []string
	for file := range siteAuthoritySources {
		want = append(want, file)
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("site authority is created in %v, want only %v", got, want)
	}
}
