package admissionowner

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The privileged helper will run this package, so neither it nor anything it
// imports may bring in a detector. Files of every build tag count.
func TestOwnerDoesNotReachDetectors(t *testing.T) {
	const module = "github.com/pidginhost/csm/"
	detectors := map[string]bool{
		"internal/checks": true, "internal/signatures": true, "internal/phptaint": true, "internal/jstaint": true,
	}
	via := map[string]string{"internal/admissionowner": ""}
	queue := []string{"internal/admissionowner"}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		if detectors[pkg] {
			chain := pkg
			for p := via[pkg]; p != ""; p = via[p] {
				chain = p + " -> " + chain
			}
			t.Errorf("detector reached: %s", chain)
			continue
		}
		dir := filepath.Join("..", "..", filepath.FromSlash(pkg))
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, e.Name()), nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, imp := range file.Imports {
				path, _ := strconv.Unquote(imp.Path.Value)
				dep, internal := strings.CutPrefix(path, module)
				if _, seen := via[dep]; internal && !seen {
					via[dep] = pkg
					queue = append(queue, dep)
				}
			}
		}
	}
	for _, pkg := range []string{"internal/admission", "internal/store", "internal/firewall"} {
		if _, seen := via[pkg]; !seen {
			t.Errorf("walk never reached %s", pkg)
		}
	}
}
