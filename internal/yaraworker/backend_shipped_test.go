//go:build linux

package yaraworker

import (
	"context"
	"slices"
	"strings"
	"testing"

	csm "github.com/pidginhost/csm"
	"github.com/pidginhost/csm/internal/workerproc"
)

// useShippedRules stands a rule text in for the one the build ships. The fake
// engine reads the marker line, the daemon the declaration.
func useShippedRules(t *testing.T, words ...string) string {
	t.Helper()
	var text strings.Builder
	for _, w := range words {
		text.WriteString("rule " + w + " { condition: true }\nmarker:" + w + "\n")
	}
	previous := csm.ShippedYARARules
	csm.ShippedYARARules = text.String()
	t.Cleanup(func() { csm.ShippedYARARules = previous })
	return text.String()
}

func shippedMatches(t *testing.T, b *Backend, data string) []string {
	t.Helper()
	matches, err := b.ScanBytesChecked([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range matches {
		if m.Shipped {
			names = append(names, m.RuleName)
		}
	}
	return names
}

func TestBackendMarksOnlyShippedRules(t *testing.T) {
	shipped := useShippedRules(t, "evil")
	fx := &backendFixture{dir: rulesDir(t, map[string]string{
		"malware.yar":         shipped,
		"yara-forge-core.yar": "rule forge { condition: true }\nmarker:forge\n",
	})}
	b := newBackend(t, fx)
	if err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := shippedMatches(t, b, "evil forge"); !slices.Equal(got, []string{"evil"}) {
		t.Fatalf("shipped matches = %v, want only evil", got)
	}

	// The operator edits the file: the same rule is no longer the shipped one.
	writeRule(t, fx.dir, "malware.yar", shipped+"// tuned\n")
	if err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := shippedMatches(t, b, "evil forge"); len(got) != 0 {
		t.Fatalf("shipped matches after an edit = %v, want none", got)
	}
}

// A reload can land while a worker is starting with the older rules. Its
// matches must be read against the rules it holds, not the newer ones.
func TestBackendShippedFollowsLoadedRules(t *testing.T) {
	shipped := useShippedRules(t, "evil")
	fx := &backendFixture{dir: rulesDir(t, map[string]string{
		"malware.yar": "rule evil { condition: false }\nmarker:evil\n",
	})}
	var b *Backend
	scan := newHelper("worker")
	fx.scanFn = func(ctx context.Context) (workerproc.Process, error) {
		if scan.launches.Load() == 0 {
			writeRule(t, fx.dir, "malware.yar", shipped)
			if err := b.Reload(); err != nil {
				t.Errorf("reload during launch: %v", err)
			}
		}
		return scan.launch(ctx)
	}
	b = newBackend(t, fx)
	if err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := shippedMatches(t, b, "evil"); len(got) != 0 {
		t.Fatalf("a match of the edited rules was read as shipped: %v", got)
	}
	if got := shippedMatches(t, b, "evil"); !slices.Equal(got, []string{"evil"}) {
		t.Fatalf("the next scan did not use the reloaded rules: %v", got)
	}
}
