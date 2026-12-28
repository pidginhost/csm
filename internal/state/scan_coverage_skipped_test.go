package state

import (
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

func TestSkippedFoldersHoldOnlyWhatIsBelow(t *testing.T) {
	const check = "db_magic_trigger"
	const site = "/home/alice/public_html"
	for name, tc := range map[string]struct {
		scope string
		held  bool
	}{
		"site itself":          {SiteScopes(site), false},
		"site below":           {SiteScopes(site + "/shop"), true},
		"sibling name":         {SiteScopes(site + "-old"), false},
		"private site itself":  {PrivateUnitScope("db", site), false},
		"private site below":   {PrivateUnitScope("db", site+"/shop/x"), true},
		"account":              {AccountScopes("/home/alice"), false},
		"left out by name":     {SiteScopes("/home/alice/big/d9"), true},
		"beside a name":        {SiteScopes("/home/alice/big/d8"), false},
		"below a left out one": {SiteScopes("/home/alice/big/d9/x"), true},
	} {
		t.Run(name, func(t *testing.T) {
			st := openTestStore(t)
			st.PurgeAndMergeFindings(nil, []alert.Finding{{Check: check, DedupKey: name, CoverageScope: tc.scope}})
			skipped := map[string]map[string]bool{check: {site + "/": true, "/home/alice/big/d9": true}}
			st.PurgeAndMergeFindingsDerivedWithCoverage([]string{check}, nil, &ScanCoverage{UnreadSites: skipped, SkippedSites: skipped}, nil, nil)
			if got := len(st.LatestFindings()) == 1; got != tc.held {
				t.Errorf("held = %t, want %t", got, tc.held)
			}
		})
	}
}

// A finding of an install that the search did not reach must survive an
// otherwise complete list of installs.
func TestSkippedFolderHoldsWPCoreFinding(t *testing.T) {
	const check = "wp_core_integrity"
	st := openTestStore(t)
	st.PurgeAndMergeFindings(nil, []alert.Finding{
		{Check: check, DedupKey: "nested", CoverageScope: WPCoreScope("/home/alice/public_html/a/b")},
		{Check: check, DedupKey: "removed", CoverageScope: WPCoreScope("/home/alice/old")},
	})
	skipped := map[string]map[string]bool{check: {"/home/alice/public_html/": true}}
	st.PurgeAndMergeFindingsDerivedWithCoverage([]string{check}, nil, &ScanCoverage{
		UnreadSites: skipped, SkippedSites: skipped,
		CompletedScopes: map[string]map[string]bool{check: {WPCoreInventory: true}},
	}, nil, nil)
	if got := st.LatestFindings(); len(got) != 1 || got[0].DedupKey != "nested" {
		t.Errorf("kept %v, want only the install below the limit", got)
	}
}
