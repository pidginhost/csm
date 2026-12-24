package state

import (
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

func TestUnreadOwnersShrinkAfterCleanReads(t *testing.T) {
	const check = "db_malicious_event"
	const a, b, c = "/home/alice/shop", "/home/alice/news", "/home/alice/main"
	row := func(scope string) alert.Finding {
		return alert.Finding{Check: check, DedupKey: "shared", CoverageScope: scope}
	}
	run := func(prior []alert.Finding, lost string, fresh ...alert.Finding) []alert.Finding {
		t.Helper()
		gaps := &ScanCoverage{UnreadSites: map[string]map[string]bool{check: {lost: true}}}
		got, _ := purgeAndMergeLatestWithCoverage(prior, []string{check}, fresh, gaps, true)
		return got
	}
	for _, fresh := range [][]alert.Finding{nil, {row(SiteScopes(c))}} {
		got := run([]alert.Finding{row(SiteScopes(a, b))}, b, fresh...)
		if len(got) != 1 {
			t.Fatalf("lost shared finding: %+v", got)
		}
		if next := run(got, a); len(next) != 0 {
			t.Errorf("clean owner held a later scan: %+v", next)
		}
	}
	// A report during a partial scan cannot identify every owner of a legacy row.
	got := run([]alert.Finding{row("")}, b, row(SiteScopes(a)))
	if next := run(got, b); len(next) != 1 {
		t.Error("an incomplete scan narrowed a legacy finding")
	}
	// A timeout also cannot prove that the absent owners have gone away.
	got, _ = purgeAndMergeLatestWithCoverage([]alert.Finding{row(SiteScopes(a, b))}, nil, []alert.Finding{row(SiteScopes(a))}, &ScanCoverage{IncompleteChecks: map[string]bool{check: true}}, true)
	if next := run(got, b); len(next) != 1 {
		t.Error("a timeout forgot an owner")
	}
}

func TestUnreadSiteSurvivesPersistence(t *testing.T) {
	const path = "/home/alice/shop\xff"
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.SetLatestFindings([]alert.Finding{{Check: "db_malicious_trigger", DedupKey: "x", CoverageScope: SiteScopes(path)}})
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	gaps := &ScanCoverage{UnreadSites: map[string]map[string]bool{"db_malicious_trigger": {path: true}}}
	st.PurgeAndMergeFindingsDerivedWithCoverage([]string{"db_malicious_trigger"}, nil, gaps, nil, nil)
	if len(st.LatestFindings()) != 1 {
		t.Fatal("unread directory lost its scope on restart")
	}
}

func TestUnreadPartialNonSiteCanGainScope(t *testing.T) {
	old := alert.Finding{Check: "perf_memory", DedupKey: "swap_high"}
	now := old
	now.CoverageScope = "swap"
	gaps := &ScanCoverage{IncompleteChecks: map[string]bool{old.Check: true}}
	got, _ := purgeAndMergeLatestWithCoverage([]alert.Finding{old}, nil, []alert.Finding{now}, gaps, true)
	if len(got) != 1 || got[0].CoverageScope != "swap" {
		t.Fatal("lost the independent scope of a partial check")
	}
}

func TestUnreadNestedCronProtectsPreviousParent(t *testing.T) {
	const owner = "perf_wp_cron"
	const root = "/home/alice/public_html"
	old := alert.Finding{Check: owner, DedupKey: "cron", CoverageScope: SiteScopes(root)}
	gaps := &ScanCoverage{UnreadSites: map[string]map[string]bool{owner: {root + "/shop": true}}}
	got, _ := purgeAndMergeLatestWithCoverage([]alert.Finding{old}, []string{owner}, nil, gaps, true)
	if len(got) != 1 {
		t.Fatal("unread child site lost a finding scoped to its earlier parent root")
	}
}

func TestUnreadUnitKeepsItsSitesOnReport(t *testing.T) {
	const check, a, b = "db_post_injection", "/home/alice/shop", "/home/alice/blog"
	old := alert.Finding{Check: check, DedupKey: "shared", CoverageScope: UnitScope("db1", a, b)}
	fresh := old
	fresh.CoverageScope = UnitScope("db1", a)
	gaps := &ScanCoverage{UnreadSites: map[string]map[string]bool{check: {b: true}}}
	got, _ := purgeAndMergeLatestWithCoverage([]alert.Finding{old}, []string{check}, []alert.Finding{fresh}, gaps, true)
	if len(got) != 1 || got[0].CoverageScope != old.CoverageScope {
		t.Fatal("a second report dropped the unread site")
	}
}

func TestUnreadLegacyWaitsForFullScan(t *testing.T) {
	const check = "perf_wp_cron"
	old := alert.Finding{Check: check, DedupKey: "legacy"}
	gaps := &ScanCoverage{
		UnreadSites:     map[string]map[string]bool{check: {"/home/alice/shop": true}},
		CompletedScopes: map[string]map[string]bool{check: {"": true}},
	}
	got, _ := purgeAndMergeLatestWithCoverage([]alert.Finding{old}, []string{check}, nil, gaps, true)
	if len(got) != 1 {
		t.Fatal("partial coverage retired an unscoped finding")
	}
	gaps.UnreadSites = nil
	if next, _ := purgeAndMergeLatestWithCoverage(got, []string{check}, nil, gaps, true); len(next) != 0 {
		t.Fatal("full scan retained the unscoped finding")
	}
}

func TestManyUnreadSitesMergeInTime(t *testing.T) {
	const count = 20000
	sites := make(map[string]bool, count)
	findings := make([]alert.Finding, 0, 2*count)
	for i := range count {
		site := fmt.Sprintf("/home/alice/site%d", i)
		sites[site+"/nested"] = true
		findings = append(findings,
			alert.Finding{Check: "perf_wp_cron", DedupKey: site, CoverageScope: SiteScopes(site)},
			alert.Finding{Check: "perf_wp_cron", DedupKey: "read " + site, CoverageScope: SiteScopes(site + "-read")})
	}
	coverage := &ScanCoverage{UnreadSites: map[string]map[string]bool{"perf_wp_cron": sites}}
	scopes := mergeCoverage{ScanCoverage: coverage}
	start, held := time.Now(), 0
	for _, f := range findings {
		if _, unread := scopes.unreadScope(f); unread {
			held++
		}
	}
	if held != count {
		t.Errorf("held %d findings, want %d", held, count)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %v", took)
	}
}

func TestUnreadParentsMatchLiteralDirectoryPrefixes(t *testing.T) {
	const check = "perf_wp_cron"
	for _, tc := range []struct {
		parent, unread string
		want           bool
	}{
		{"/", "/home/alice", false},
		{"/home/alice", "/home/alice-old/sub", false},
		{"/home/alice", "/home/alice/shop/../../bob", true},
		{"/home/alice", "/home/other/../alice/shop", false},
		{"/home/alice", "/home/alice/shop", true},
	} {
		c := &ScanCoverage{UnreadSites: map[string]map[string]bool{check: {tc.unread: true}}}
		f := alert.Finding{Check: check, CoverageScope: SiteScopes(tc.parent)}
		scopes := mergeCoverage{ScanCoverage: c}
		if _, got := scopes.unreadScope(f); got != tc.want {
			t.Errorf("parent %q, unread %q: held = %v", tc.parent, tc.unread, got)
		}
	}
}

func TestUnreadParentsBelongToOneMerge(t *testing.T) {
	const check = "perf_wp_cron"
	const root = "/home/alice/shop"
	f := alert.Finding{Check: check, CoverageScope: SiteScopes(root)}
	c := &ScanCoverage{UnreadSites: map[string]map[string]bool{check: {root + "/blog": true}}}
	merge := func() int {
		got, _ := purgeAndMergeLatestWithCoverage([]alert.Finding{f}, []string{check}, nil, c, true)
		return len(got)
	}
	if merge() != 1 {
		t.Fatal("unread child did not hold its parent")
	}
	c.UnreadSites[check] = map[string]bool{"/home/bob/shop": true}
	if merge() != 0 {
		t.Fatal("a previous merge still held the parent")
	}
}
