package ci

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// firewallFileNames returns the uses of the firewall's saved files in one
// source file: their path in one string, or a call that joins it.
func firewallFileNames(t *testing.T, path string, src any) (uses []string) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	saved := func(name string) bool { return name == "state.json" || name == "lease.json" }
	text := func(e ast.Expr) string {
		if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			s, _ := strconv.Unquote(lit.Value)
			return s
		}
		return ""
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.BasicLit:
			if dir, name := filepath.Split(text(n)); saved(name) && filepath.Base(dir) == "firewall" {
				uses = append(uses, fset.Position(n.Pos()).String())
			}
		case *ast.CallExpr:
			var dir bool
			for _, arg := range n.Args {
				dir = dir || filepath.Base(text(arg)) == "firewall"
				if dir && saved(text(arg)) {
					uses = append(uses, fset.Position(n.Pos()).String())
				}
			}
		}
		return true
	})
	return uses
}

// The saved rows are in the database, and state.json and lease.json are only
// copies that can be behind it. Whoever needs a row asks firewall.LoadRows or
// firewall.LoadState.
func TestFirewallStateFilesHaveOneReader(t *testing.T) {
	root := filepath.Join("..", "..")
	owners := []string{"internal/firewall/state.go", "internal/firewall/state_copy.go", "internal/firewall/clock_reset.go", "internal/store/archive.go"}
	seen := map[string]bool{}
	for _, tree := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, tree), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			name, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			for _, use := range firewallFileNames(t, path, nil) {
				seen[name] = true
				if !slices.Contains(owners, name) && !strings.HasPrefix(name, "internal/store/firewall_") {
					t.Errorf("%s reads or writes a saved firewall file: use firewall.LoadRows or firewall.LoadState", use)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !seen["internal/firewall/state.go"] || !seen["internal/store/archive.go"] {
		t.Errorf("the scan missed the known readers: %v", seen)
	}
}

func TestFirewallFileNamesAreFound(t *testing.T) {
	for source, want := range map[string]int{
		`filepath.Join(p, "firewall", "state.json")`:           1,
		`filepath.Join(p, "firewall", "lease.json")`:           1,
		`os.ReadFile(p + "/firewall/state.json")`:              1,
		`os.ReadFile("firewall/lease.json")`:                   1,
		`filepath.Join(p, "state.json")`:                       0,
		`filepath.Join(p, "firewall", "rollback.nft")`:         0,
		`filepath.Join("/var/lib/csm/firewall", "state.json")`: 1,
	} {
		if got := firewallFileNames(t, "x.go", "package x\nvar _ = "+source); len(got) != want {
			t.Errorf("%s: %v, want %d", source, got, want)
		}
	}
}
