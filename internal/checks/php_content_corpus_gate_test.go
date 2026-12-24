package checks

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/contenttype"
	"github.com/pidginhost/csm/internal/corpusgate"
)

// TestPHPContentAgainstCleanCorpus requires the scheduled PHP analysis to leave
// vendor code alone: two indicators in one file are enough to quarantine it.
//
//	PHPCONTENT_CORPUS=/path/to/corpus go test ./internal/checks/ -run TestPHPContentAgainstCleanCorpus -v
func TestPHPContentAgainstCleanCorpus(t *testing.T) {
	root, err := corpusgate.Root("PHPCONTENT_CORPUS")
	if err != nil {
		t.Fatal(err)
	}
	if root == "" {
		t.Skip("PHPCONTENT_CORPUS not set")
	}
	report := corpusgate.Report{Engine: "phpcontent", Hits: map[string]int{"indicators": 0}, Thresholds: map[string]int{}}
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || !entry.Type().IsRegular() {
			return walkErr
		}
		content, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if !contenttype.HasPHPOpenTag(content) {
			return nil
		}
		report.Scanned++
		if indicators := PHPContentIndicators(content); len(indicators) > 0 {
			report.Hits["indicators"]++
			t.Errorf("%s: %v", path, indicators)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := report.Save(); err != nil {
		t.Fatal(err)
	}
	if err := report.Validate(); err != nil {
		t.Fatal(err)
	}
	if report.Scanned < 100 {
		t.Fatalf("only %d PHP files under %s, want at least 100", report.Scanned, root)
	}
	t.Logf("analyzed %d PHP files", report.Scanned)
}
