package state

import (
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

// Plugin findings stored before scopes name their site only in the details.
func legacyPluginDetails(check, path string) string {
	if check == "outdated_plugins" {
		return "Path: " + path + "\nOutdated plugins (1):\n- forms (Forms): 1.0 -> 2.0 [high]"
	}
	return "Injection (CVE-2099-0001). Installed forms 1.0 is active; fixed in 2.0.\nReference: https://example.com/a\nPath: " + path
}

func TestLegacyPluginFindingFollowsItsOwnSite(t *testing.T) {
	const read, unread = "/home/alice/public_html", "/home/bob/public_html"
	const odd = "/home/bob/shop\xff"
	for _, check := range []string{"outdated_plugins", "vulnerable_plugins"} {
		for name, tc := range map[string]struct {
			details string
			kept    bool
		}{
			"read site":        {legacyPluginDetails(check, read), false},
			"unread site":      {legacyPluginDetails(check, unread), true},
			"odd unread name":  {legacyPluginDetails(check, odd), true},
			"below unread":     {legacyPluginDetails(check, unread+"/blog"), true},
			"line break":       {legacyPluginDetails(check, read+"\nPath: "+read), true},
			"carriage return":  {legacyPluginDetails(check, read+"\r"), true},
			"unclean path":     {legacyPluginDetails(check, unread+"/../elsewhere"), true},
			"forged layout":    {legacyPluginDetails(check, read+"\nOutdated plugins (1):\nx"), true},
			"relative path":    {legacyPluginDetails(check, "public_html"), true},
			"no path":          {"Installed forms 1.0", true},
			"path in mid-text": {"See Path: " + read + " for forms", true},
		} {
			t.Run(check+"/"+name, func(t *testing.T) {
				dir := t.TempDir()
				st, err := Open(dir)
				if err != nil {
					t.Fatal(err)
				}
				st.SetLatestFindings([]alert.Finding{{Check: check, Message: "old", Details: tc.details}})
				// The stored JSON changes a name that is not valid UTF-8.
				if err = st.Close(); err != nil {
					t.Fatal(err)
				}
				if st, err = Open(dir); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = st.Close() }()
				gaps := &ScanCoverage{UnreadSites: map[string]map[string]bool{check: {unread: true, odd: true}}}
				before := st.LatestFindings()
				if len(before) != 1 {
					t.Fatalf("reopened with %d findings, want one", len(before))
				}
				retired, kept := st.PurgeAndMergeFindingsDerivedWithCoverage([]string{check}, nil, gaps, nil, nil)
				got := st.LatestFindings()
				key := before[0].Key()
				if tc.kept {
					if len(got) != 1 || got[0].Key() != key || len(retired) != 0 || !slices.Equal(kept, []string{key}) {
						t.Errorf("want %q kept, got %v, retired %v, kept %v", key, got, retired, kept)
					}
				} else if len(got) != 0 || len(kept) != 0 || len(retired) != 1 || retired[0].Key() != key {
					t.Errorf("want %q retired, got %v, retired %v, kept %v", key, got, retired, kept)
				}
			})
		}
	}
}

// Before the per-site list, each plugin had its own finding. An apparent
// list header in the directory name must not hide the rest of that path.
func TestLegacyOutdatedPluginLayouts(t *testing.T) {
	const check = "outdated_plugins"
	const read = "/home/alice/site"
	const unread = read + "\nOutdated plugins (1):\n- forms"
	const single = "\nInstalled: 1.0\nAvailable: 2.0\nSeverity: high"
	gaps := &ScanCoverage{UnreadSites: map[string]map[string]bool{check: {unread: true}}}
	for name, tc := range map[string]struct {
		details string
		keep    bool
	}{
		"single plugin":       {"Path: " + read + single, false},
		"header in directory": {"Path: " + unread + single, true},
		"missing path label":  {unread, true},
		"truncated header":    {"Path: " + read + "\nOutdated plugins (", true},
		"single in directory": {legacyPluginDetails(check, read+single), true},
	} {
		t.Run(name, func(t *testing.T) {
			old := alert.Finding{Check: check, Details: tc.details}
			got, retired := purgeAndMergeLatestWithCoverage([]alert.Finding{old}, []string{check}, nil, gaps, true)
			if (len(got) == 1) != tc.keep || len(got)+len(retired) != 1 {
				t.Errorf("keep = %t, got %v, retired %v", tc.keep, got, retired)
			}
		})
	}
}

func TestLegacyPluginSkippedSites(t *testing.T) {
	const dir = "/home/alice/site"
	const read = dir + "/shop"
	const failed = dir + "/blog"
	const odd = dir + "/news\xff"
	const lossy = dir + "/news\ufffd"
	for _, check := range []string{"outdated_plugins", "vulnerable_plugins"} {
		t.Run(check, func(t *testing.T) {
			gaps := &ScanCoverage{
				UnreadSites:     map[string]map[string]bool{check: {dir + "/": true, failed: true}},
				SkippedSites:    map[string]map[string]bool{check: {dir + "/": true}},
				DiscoveredSites: map[string]map[string]bool{check: {read: true, failed: true, lossy: true}},
			}
			var rows []alert.Finding
			for name, path := range map[string]string{
				"parent": dir, "read": read, "child": read + "/nested", "failed": failed,
				"odd": odd, "persisted": lossy, "sibling": dir + "/other",
			} {
				rows = append(rows, alert.Finding{Check: check, Message: name, Details: legacyPluginDetails(check, path)})
			}
			got, retired := purgeAndMergeLatestWithCoverage(rows, []string{check}, nil, gaps, true)
			var kept []string
			for _, row := range got {
				kept = append(kept, row.Message)
			}
			slices.Sort(kept)
			if len(retired) != 2 || !slices.Equal(kept, []string{"child", "failed", "odd", "persisted", "sibling"}) {
				t.Errorf("kept %v, want only skipped, failed or ambiguous sites", kept)
			}
		})
	}
}

func TestLegacyPluginIncompleteCheckWithSiteGaps(t *testing.T) {
	const site = "/home/alice/site"
	for _, check := range []string{"outdated_plugins", "vulnerable_plugins"} {
		old := alert.Finding{Check: check, Details: legacyPluginDetails(check, site)}
		gaps := &ScanCoverage{
			IncompleteChecks: map[string]bool{check: true},
			UnreadSites:      map[string]map[string]bool{check: {"/home/bob/site": true}},
			CompletedScopes:  map[string]map[string]bool{check: {"": true}},
		}
		got, retired := purgeAndMergeLatestWithCoverage([]alert.Finding{old}, []string{check}, nil, gaps, true)
		if len(got) != 1 || got[0].Key() != old.Key() || len(retired) != 0 {
			t.Errorf("%s: incomplete site list retired %v", check, retired)
		}
	}
}

// A new report must not hide the unread site of the row it replaces, even
// when the same report comes twice.
func TestLegacyPluginRefreshCannotForgetUnreadSite(t *testing.T) {
	const read, unread = "/home/alice/site", "/home/bob/site"
	for _, check := range []string{"outdated_plugins", "vulnerable_plugins"} {
		old := alert.Finding{Check: check, DedupKey: "same", Details: legacyPluginDetails(check, unread)}
		fresh := old
		fresh.Details = legacyPluginDetails(check, read)
		fresh.CoverageScope = SiteScopes(read)
		gaps := &ScanCoverage{UnreadSites: map[string]map[string]bool{check: {unread: true}}}
		for _, batch := range [][]alert.Finding{{fresh}, {fresh, fresh}} {
			got, retired := purgeAndMergeLatestWithCoverage([]alert.Finding{old}, []string{check}, batch, gaps, true)
			if len(got) != 1 || got[0].Details != fresh.Details || got[0].CoverageScope != SiteScopes(read, unread) || len(retired) != 0 {
				t.Fatalf("%s: %d reports did not refresh both sites: %v", check, len(batch), got)
			}
			next, retired := purgeAndMergeLatestWithCoverage(got, []string{check}, nil, gaps, true)
			if len(next) != 1 || next[0].Key() != old.Key() || next[0].CoverageScope != SiteScopes(unread) || len(retired) != 0 {
				t.Errorf("%s: %d reports lost the unread site, got %v then %v", check, len(batch), got, next)
			}
			other := &ScanCoverage{UnreadSites: map[string]map[string]bool{check: {read: true}}}
			last, retired := purgeAndMergeLatestWithCoverage(next, []string{check}, nil, other, true)
			if len(last) != 0 || len(retired) != 1 || retired[0].Key() != old.Key() {
				t.Errorf("%s: finding still active after both sites checked clean: %v", check, last)
			}
		}
	}
}

func TestLegacyPluginRefreshCannotNarrowLossyName(t *testing.T) {
	const read, unread = "/home/alice/shop\ufffd", "/home/alice/shop\xff"
	for _, check := range []string{"outdated_plugins", "vulnerable_plugins"} {
		// After JSON the unread site has the same spelling as the read one.
		old := alert.Finding{Check: check, Details: legacyPluginDetails(check, read)}
		fresh := old
		fresh.CoverageScope = SiteScopes(read)
		gaps := &ScanCoverage{UnreadSites: map[string]map[string]bool{check: {unread: true}}}
		got, _ := purgeAndMergeLatestWithCoverage([]alert.Finding{old}, []string{check}, []alert.Finding{fresh}, gaps, true)
		next, retired := purgeAndMergeLatestWithCoverage(got, []string{check}, nil, gaps, true)
		if len(next) != 1 || next[0].Key() != old.Key() || len(retired) != 0 {
			t.Errorf("%s: lost the unread name after refresh", check)
		}
	}
}

func TestLegacyAccountFindingDoesNotUsePluginDetails(t *testing.T) {
	const check = "admin_overlap"
	old := alert.Finding{Check: check, Details: legacyPluginDetails("vulnerable_plugins", "/home/alice/site")}
	fresh := old
	fresh.CoverageScope = AccountScopes("/home/alice")
	gaps := &ScanCoverage{UnreadSites: map[string]map[string]bool{check: {"/home/bob/site": true}}}
	got, _ := purgeAndMergeLatestWithCoverage([]alert.Finding{old}, []string{check}, []alert.Finding{fresh}, gaps, true)
	if len(got) != 1 || got[0].CoverageScope != "" {
		t.Fatalf("narrowed a legacy account finding to the reported account: %v", got)
	}
}

func TestLegacyPluginFindingTakesTheReportedScope(t *testing.T) {
	const read = "/home/alice/public_html"
	for _, check := range []string{"outdated_plugins", "vulnerable_plugins"} {
		old := alert.Finding{Check: check, Message: "same", Details: legacyPluginDetails(check, read)}
		fresh := old
		fresh.CoverageScope = SiteScopes(read)
		gaps := &ScanCoverage{UnreadSites: map[string]map[string]bool{check: {"/home/bob/public_html": true}}}
		got, _ := purgeAndMergeLatestWithCoverage([]alert.Finding{old}, []string{check}, []alert.Finding{fresh}, gaps, true)
		if len(got) != 1 || got[0].CoverageScope != fresh.CoverageScope {
			t.Errorf("%s: got %+v, want one finding with the reported scope", check, got)
		}
		// A partial inventory can re-report its last known list for this site.
		gaps.IncompleteChecks = map[string]bool{check: true}
		got, _ = purgeAndMergeLatestWithCoverage([]alert.Finding{old}, nil, []alert.Finding{fresh}, gaps, true)
		if len(got) != 1 || got[0].CoverageScope != fresh.CoverageScope {
			t.Errorf("%s: incomplete refresh discarded the site's scope: %+v", check, got)
		}
	}
}
