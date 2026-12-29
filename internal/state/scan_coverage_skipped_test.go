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

func TestSkippedWPCoreScopeSurvivesRestart(t *testing.T) {
	const root = "/home/alice/site\xff"
	const check = "wp_core_integrity"
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.SetLatestFindings([]alert.Finding{{Check: check, DedupKey: "nested", CoverageScope: WPCoreScope(root + "/blog")}})
	if closeErr := st.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	skipped := map[string]map[string]bool{check: {root + "/": true}}
	st.PurgeAndMergeFindingsDerivedWithCoverage([]string{check}, nil, &ScanCoverage{
		UnreadSites: skipped, SkippedSites: skipped,
	}, nil, nil)
	if got := st.LatestFindings(); len(got) != 1 || got[0].CoverageScope != WPCoreScope(root+"/blog") {
		t.Fatalf("lost the original site after restart: %v", got)
	}
	st.PurgeAndMergeFindingsDerivedWithCoverage(nil, nil, &ScanCoverage{
		CompletedScopes: map[string]map[string]bool{check: {WPCoreScope(root + "/blog"): true}},
	}, nil, nil)
	if got := st.LatestFindings(); len(got) != 0 {
		t.Errorf("completed verification retained %v", got)
	}
}

// Older core reports identify the installation in the aggregate key or
// name a modified file. A file directly in a verified root cannot belong
// to an installation below it.
func TestSkippedDiscoveryOfLegacyWPCore(t *testing.T) {
	const root = "/home/alice/site"
	const checked = root + "/blog"
	const child = checked + "/shop"
	const check = "wp_core_integrity"
	for _, partial := range []bool{false, true} {
		st := openTestStore(t)
		var before []alert.Finding
		for _, path := range []string{root, checked, child} {
			before = append(before,
				alert.Finding{Check: check, DedupKey: "extraneous:" + path},
				alert.Finding{Check: check, FilePath: path + "/index.php", Message: path},
			)
		}
		st.SetLatestFindings(before)
		skipped := map[string]map[string]bool{check: {root + "/": true}}
		coverage := &ScanCoverage{
			UnreadSites: skipped, SkippedSites: skipped,
			DiscoveredSites: map[string]map[string]bool{check: {checked: true}},
		}
		purge := []string{check}
		if partial {
			purge = nil
			coverage.CompletedScopes = map[string]map[string]bool{check: {
				WPCoreScope(root): true, WPCoreScope(checked): true, WPCoreInventory: true,
			}}
		}
		st.PurgeAndMergeFindingsDerivedWithCoverage(purge, nil, coverage, nil, nil)
		var aggregate, file bool
		rows := st.LatestFindings()
		for _, row := range rows {
			aggregate = aggregate || row.DedupKey == "extraneous:"+child
			file = file || row.FilePath == child+"/index.php"
		}
		if len(rows) != 2 || !aggregate || !file {
			t.Errorf("partial=%t retained %v, want both reports for the skipped child alone", partial, rows)
		}
	}
}

func TestSkippedDiscoveryOnlySettlesTheExactSite(t *testing.T) {
	const root = "/home/alice/site"
	const checked = root + "/blog"
	const check = "db_magic_trigger"
	for _, private := range []bool{false, true} {
		scope := func(path string) string {
			if private {
				return PrivateUnitScope("db", path)
			}
			return SiteScopes(path)
		}
		for _, hardError := range []bool{false, true} {
			st := openTestStore(t)
			st.SetLatestFindings([]alert.Finding{
				{Check: check, DedupKey: "read", CoverageScope: scope(checked)},
				{Check: check, DedupKey: "child", CoverageScope: scope(checked + "/child")},
				{Check: check, DedupKey: "legacy", FilePath: root},
				{Check: check, DedupKey: "legacy direct", FilePath: checked},
				{Check: check, DedupKey: "legacy child", FilePath: root + "/sibling"},
			})
			gaps := map[string]bool{root + "/": true}
			if hardError {
				gaps[checked] = true
			}
			st.PurgeAndMergeFindingsDerivedWithCoverage([]string{check}, nil, &ScanCoverage{
				UnreadSites:     map[string]map[string]bool{check: gaps},
				SkippedSites:    map[string]map[string]bool{check: {root + "/": true}},
				DiscoveredSites: map[string]map[string]bool{check: {checked: true}},
			}, nil, nil)
			kept := make(map[string]bool)
			for _, row := range st.LatestFindings() {
				kept[row.DedupKey] = true
			}
			if kept["read"] != hardError || kept["legacy direct"] != hardError || !kept["child"] || kept["legacy"] || !kept["legacy child"] {
				t.Errorf("private=%t read error=%t kept %v", private, hardError, kept)
			}
		}
	}
}
