//go:build yara

package checks

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/corpusgate"
	"github.com/pidginhost/csm/internal/yara"
)

// TestYARAResponseAgainstCleanCorpus is the dry run of the automatic response
// to YARA matches. A finding on clean code costs a look, a move costs a site,
// so no file of any pinned release may meet the whole bar.
func TestYARAResponseAgainstCleanCorpus(t *testing.T) {
	var roots []string
	for _, env := range []string{"YARA_FP_CORPUS", "PHPTAINT_LIBRARIES"} {
		root, err := corpusgate.Root(env)
		if err != nil {
			t.Fatal(err)
		}
		if root == "" {
			t.Skip(env + " not set")
		}
		roots = append(roots, root)
	}
	scanner, _ := shippedRules(t)
	sources, _, err := yara.ReadSources(filepath.Join("..", "..", "configs"), nil)
	if err != nil {
		t.Fatal(err)
	}
	shipped := yara.ShippedRuleNames(sources)
	if len(shipped) == 0 {
		t.Fatal("no rule counts as shipped, so the run proves nothing")
	}
	report := corpusgate.Report{Engine: "yara-response", Hits: map[string]int{}, Thresholds: map[string]int{}}
	// Zeroes too, so the report names every rule the run covered.
	for name := range shipped {
		report.Hits[name] = 0
	}
	unproven := map[string]int{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil || !entry.Type().IsRegular() {
				return walkErr
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			// A larger file has no digest and never gets a response.
			if !CanFingerprintContent(info.Size()) {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			report.Scanned++
			// Realtime judges the head of a code file, the scans all of it.
			windows := [][]byte{data}
			if len(data) > RealtimeCodeHeadBytes {
				windows = append(windows, data[:RealtimeCodeHeadBytes])
			}
			acts := map[string]bool{}
			for _, window := range windows {
				matches, err := yara.ScanBytesChecked(scanner, path, window)
				if err != nil {
					return err
				}
				for _, m := range matches {
					f := scheduledYARAFinding(m, path, nil, "")
					if f.RuleMayQuarantine {
						acts[m.RuleName] = acts[m.RuleName] || realtimeMatchAt(f, path, window, nil)
					}
				}
			}
			for rule, act := range acts {
				if !act {
					unproven[rule]++
					continue
				}
				report.Hits[rule]++
				t.Errorf("%s would act on %s", rule, path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := report.Save(); err != nil {
		t.Fatal(err)
	}
	if err := report.Validate(); err != nil {
		t.Error(err)
	}
	if report.Scanned < 100 {
		t.Fatalf("only %d files scanned, want at least 100", report.Scanned)
	}
	t.Logf("scanned %d files; accepted rules that matched without the content proof: %v", report.Scanned, unproven)
}
