package catalog

import (
	"regexp"
	"testing"

	"github.com/pidginhost/csm/internal/kmitigation"
)

var (
	entryID = regexp.MustCompile(`^cve-\d{4}-\d{4,}-[a-z0-9-]+$`)
	cveID   = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
)

func TestCatalogEntriesAreWellFormed(t *testing.T) {
	entries := All()
	if len(entries) == 0 {
		t.Fatal("catalog is empty")
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if !entryID.MatchString(e.ID) {
			t.Errorf("entry ID %q is not cve-YYYY-NNNN-name", e.ID)
		}
		if seen[e.ID] {
			t.Errorf("duplicate entry ID %q", e.ID)
		}
		seen[e.ID] = true
		if len(e.CVEs) == 0 {
			t.Errorf("%s lists no CVEs", e.ID)
		}
		for _, cve := range e.CVEs {
			if !cveID.MatchString(cve) {
				t.Errorf("%s: CVE %q is malformed", e.ID, cve)
			}
		}
		if e.Summary == "" {
			t.Errorf("%s has no summary", e.ID)
		}
		if e.DefaultMode != kmitigation.ModeDetect && e.DefaultMode != kmitigation.ModeBlock {
			t.Errorf("%s DefaultMode = %q", e.ID, e.DefaultMode)
		}
		if e.DefaultMode == kmitigation.ModeBlock && e.Kind != kmitigation.KindBlock {
			t.Errorf("%s defaults to block but cannot refuse", e.ID)
		}
		if (e.Spec != nil) != kmitigation.Built {
			t.Errorf("%s loader availability disagrees with the build", e.ID)
		}
	}
}

func TestCatalogLookup(t *testing.T) {
	e, ok := Lookup("cve-2026-31431-af-alg-block")
	if !ok || e.Owner != "detection.af_alg_backend" {
		t.Fatalf("Lookup(af-alg-block) = %+v, %v", e, ok)
	}
	if _, ok := Lookup("cve-2026-0000-missing"); ok {
		t.Fatal("Lookup found a missing entry")
	}
}

// The unexplained-root entry is configured like the catalog, but its
// programs are not LSM programs, so the generic loop must never start it.
func TestCatalogLookupKnowsUnexplainedRoot(t *testing.T) {
	e, ok := Lookup("unexplained-root")
	if !ok || e.ID != kmitigation.UnexplainedRoot.ID || e.Owner != "" {
		t.Fatalf("Lookup(unexplained-root) = %+v, %v", e, ok)
	}
	for _, e := range All() {
		if e.ID == kmitigation.UnexplainedRoot.ID {
			t.Fatal("All() lists unexplained-root")
		}
	}
}
