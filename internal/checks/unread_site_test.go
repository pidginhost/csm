package checks

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

func TestScanSiteKeepsAGapAndItsFindingsInTheSite(t *testing.T) {
	ctx, whole := withIncompleteCheckCollector(t.Context())
	ctx, paths := withCoveragePathCollector(ctx)
	const root = "/home/alice/shop"
	found := scanSite(ctx, root, func(ctx context.Context) []alert.Finding {
		markCheckIncomplete(ctx, "db_objects")
		return []alert.Finding{{Check: "db_malicious_event"}}
	})
	if len(found) != 1 || found[0].CoverageScope != state.SiteScopes(root) {
		t.Errorf("findings = %+v", found)
	}
	if whole.contains("db_objects") || !maps.Equal(paths.unreadSites("db_objects"), map[string]bool{root: true}) {
		t.Errorf("whole = %v, sites = %v", whole.contains("db_objects"), paths.unreadSites("db_objects"))
	}
	// Out of time, no site was at fault.
	stopped, stop := context.WithCancel(ctx)
	stop()
	scanSite(stopped, root, func(ctx context.Context) []alert.Finding {
		markCheckIncomplete(ctx, "db_content_joomla")
		return nil
	})
	if !whole.contains("db_content_joomla") {
		t.Error("a scan that was cut short blames one site")
	}
}

func TestFindingsNameTheirSites(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	const root = "/home/alice/public_html"
	accounts := state.AccountScopes("/home/alice", "/home/bob")
	overlap := buildAdminOverlapFindings(map[string][]store.AdminEmailEntry{"a@example.com": {{Account: "bob"}, {Account: "alice"}}})
	reuse := buildCredentialReuseFindings(map[string]map[string]struct{}{"x": {"bob": {}, "alice": {}}}, 2)
	vulnerable := buildVulnPluginFinding(root, store.SitePlugins{}, store.SitePluginEntry{}, pluginVuln{})
	myisam := newWPMyISAMFinding(&wpMyISAMScope{installs: []wpMyISAMInstall{
		{wpInstall: wpInstall{DocRoot: root}}, {wpInstall: wpInstall{DocRoot: "/home/alice/shop"}},
	}}, wpInstall{})
	for name, tc := range map[string]struct {
		got  []alert.Finding
		want string
	}{
		"admin_overlap":      {overlap, accounts},
		"credential_reuse":   {reuse, accounts},
		"vulnerable_plugins": {[]alert.Finding{vulnerable}, state.SiteScopes(root)},
		"perf_wp_myisam":     {[]alert.Finding{myisam}, state.SiteScopes(root, "/home/alice/shop")},
	} {
		if len(tc.got) != 1 || tc.got[0].CoverageScope != tc.want {
			t.Errorf("%s: %+v, want scope %q", name, tc.got, tc.want)
		}
	}

	db := setupPluginStore(t)
	if err := db.SetSitePlugins(root, store.SitePlugins{Plugins: []store.SitePluginEntry{
		{Slug: "seo", Status: "active", InstalledVersion: "1.0", UpdateVersion: "2.0"},
	}}); err != nil {
		t.Fatal(err)
	}
	if got := evaluatePluginCache(db); len(got) != 1 || got[0].CoverageScope != state.SiteScopes(root) {
		t.Errorf("outdated_plugins: %+v", got)
	}
}

// Two sites use one database: its findings belong to both of them.
func TestSharedDatabaseBelongsToEachOfItsSites(t *testing.T) {
	config1 := databaseCoverageConfig("shared")
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": config1, "/home/alice/shop/wp-config.php": config1,
	}, nil)
	previous := wpInstallScanner
	t.Cleanup(func() { wpInstallScanner = previous })
	wpInstallScanner = func(context.Context, string, wpDBCreds, string) []alert.Finding {
		return []alert.Finding{{Check: "db_post_injection", Severity: alert.High}}
	}
	mysqlclient.SetPerAccountQueryForTest(func(context.Context, mysqlclient.Creds, string, ...any) ([]string, error) { return nil, nil })
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	st := newCrontabTestStore(t)
	run := func() []alert.Finding {
		ctx, gaps := WithCoverageGaps(t.Context())
		found, purge := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{{"db_content", CheckDatabaseContent}}, "deep", true)
		StoreLatestScanFindingsWithCoverage(st, purge, found, gaps.Snapshot())
		return slices.DeleteFunc(st.LatestFindings(), func(f alert.Finding) bool { return f.Check != "db_post_injection" })
	}
	if got := run(); len(got) != 1 {
		t.Fatalf("findings = %+v", got)
	}
	// The first site is gone and the second cannot be read any more.
	withDatabaseCoverageInstalls(t, map[string]string{"/home/alice/shop/wp-config.php": "<?php\n"}, nil)
	if got := run(); len(got) != 1 {
		t.Errorf("the unread site lost its finding: %+v", got)
	}
	// Read again without a hit, it clears.
	withDatabaseCoverageInstalls(t, map[string]string{"/home/alice/shop/wp-config.php": config1}, nil)
	wpInstallScanner = func(context.Context, string, wpDBCreds, string) []alert.Finding { return nil }
	if got := run(); len(got) != 0 {
		t.Errorf("a clean scan kept %+v", got)
	}
}

func TestSitesStayingUnread(t *testing.T) {
	emptyUnreadCounters(t)
	lost := map[string]bool{"/home/alice/public_html": true}
	for range stuckCheckRuns - 1 {
		unreadSiteRuns.record("db_objects", lost)
		unreadSiteRuns.record("admin_overlap", lost)
	}
	if got := SitesStayingUnread(); len(got) != 0 {
		t.Errorf("reported too early: %v", got)
	}
	unreadSiteRuns.record("db_objects", lost)
	unreadSiteRuns.record("admin_overlap", nil)
	unreadSiteRuns.record("admin_overlap", lost)
	home := map[string]bool{"/home/bob": true, "/home/bob/shop": true}
	for range stuckCheckRuns {
		unreadSiteRuns.record("credential_reuse", home)
	}
	if got := SitesStayingUnread(); got["/home/bob"] != nil || len(got["/home/bob/shop"]) != 1 {
		t.Errorf("a home hides its document root: %v", got)
	}
	unreadSiteRuns.record("credential_reuse", nil)
	if got := SitesStayingUnread(); len(got) != 1 || !slices.Equal(got["/home/alice/public_html"], []string{"db_objects"}) {
		t.Errorf("unread sites = %v", got)
	}
}

// Whichever of two sites on one schema is scanned last, the finding stays
// while either of them may still have it.
func TestSharedSchemaSurvivesOneRemovedAndOneUnreadSite(t *testing.T) {
	login := databaseCoverageConfig("shared")
	const main, shop = "/home/alice/public_html/wp-config.php", "/home/alice/shop/wp-config.php"
	previous := dbObjectScanner
	t.Cleanup(func() { dbObjectScanner = previous })
	dbObjectScanner = func(account string, creds wpDBCreds) ([]dbObjectFinding, error) {
		return []dbObjectFinding{{Account: account, Schema: creds.dbName, Kind: dbObjectEvent, Name: "x", IsMalw: true}}, nil
	}
	for _, removed := range []string{main, shop} {
		other := shop
		if removed == shop {
			other = main
		}
		for _, both := range []bool{true, false} {
			st := newCrontabTestStore(t)
			run := func(files map[string]string) int {
				withDatabaseCoverageInstalls(t, files, nil)
				ctx, gaps := WithCoverageGaps(t.Context())
				found, purge := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{{"db_objects", CheckDatabaseObjects}}, "deep", true)
				StoreLatestScanFindingsWithCoverage(st, purge, found, gaps.Snapshot())
				return len(slices.DeleteFunc(st.LatestFindings(), func(f alert.Finding) bool { return f.Check != "db_malicious_event" }))
			}
			if got := run(map[string]string{main: login, shop: login}); got != 1 {
				t.Fatalf("%d findings", got)
			}
			if both {
				// One more scan sees the other site unread first.
				run(map[string]string{removed: login, other: "<?php\n"})
			}
			if got := run(map[string]string{other: "<?php\n"}); got != 1 {
				t.Errorf("%s removed, %s unread (in two scans: %v): %d findings", removed, other, both, got)
			}
		}
	}
}

// One broken site must not make every scan list the plugins of all sites.
func TestBrokenSiteDoesNotRepeatThePluginRefresh(t *testing.T) {
	db := setupPluginStore(t)
	roots := pluginQueueRoots(t, 5)
	broken := filepath.Dir(roots[0])
	var lists atomic.Int32
	withMockCmd(t, &mockCmd{runContextStdout: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		if !strings.Contains(command, "plugin list") {
			return []byte("https://example.com"), nil
		}
		lists.Add(1)
		if strings.Contains(command, broken) {
			return nil, errors.New("unavailable")
		}
		return []byte("[]"), nil
	}})
	for scan := range 3 {
		ctx, _ := withIncompleteCheckCollector(t.Context())
		ctx, paths := withCoveragePathCollector(ctx)
		ensurePluginCacheFresh(ctx, nil, db)
		if got := paths.unreadSites("outdated_plugins"); !maps.Equal(got, map[string]bool{broken: true}) {
			t.Errorf("scan %d: unread sites = %v", scan, got)
		}
	}
	if got := lists.Load(); got != 5 {
		t.Errorf("%d plugin lists for 5 sites in 3 scans", got)
	}
}

func TestManyUnreadSitesOfOneAccount(t *testing.T) {
	emptyUnreadCounters(t)
	withAccountHomeRoots(t, "/home")
	const count = 20000
	sites := map[string]bool{"/home/bob/public_html": true}
	for i := range count {
		sites[fmt.Sprintf("/home/alice/site%d", i)] = true
	}
	start := time.Now()
	for range stuckCheckRuns {
		unreadSiteRuns.record("db_objects", sites)
	}
	want := map[string][]string{"/home/alice": {"db_objects"}, "/home/bob/public_html": {"db_objects"}}
	if got := SitesStayingUnread(); !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("%d sites reported, want the home of alice and the site of bob", len(got))
	}
	dirs := newDirSet(slices.Collect(maps.Keys(sites)))
	for i := range count {
		if !dirs.holds(fmt.Sprintf("/home/alice/site%d/wp", i)) || dirs.holds(fmt.Sprintf("/home/alice/site%d-old", i)) {
			t.Fatalf("wrong match for site %d", i)
		}
	}
	// Comparing each site with each takes minutes.
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %v", took)
	}
}

func TestUnreadReportCountsDistinctSitesAcrossChecks(t *testing.T) {
	emptyUnreadCounters(t)
	withAccountHomeRoots(t, "/home")
	const first, second = "db_objects", "outdated_plugins"
	a, b := map[string]bool{}, map[string]bool{}
	for i := range maxUnreadSitesPerAccount {
		site := fmt.Sprintf("/home/alice/site%d", i)
		a[site], b[site] = true, true
	}
	for range stuckCheckRuns {
		unreadSiteRuns.record(first, a)
		unreadSiteRuns.record(second, b)
	}
	if got := SitesStayingUnread(); len(got) != len(a) {
		t.Fatalf("counted the same site twice: %v", got)
	}
	b["/home/alice/extra"] = true
	for range stuckCheckRuns {
		unreadSiteRuns.record(second, b)
	}
	want := map[string][]string{"/home/alice": {first, second}}
	if got := SitesStayingUnread(); !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("account exceeded the report limit: %v", got)
	}
	unreadSiteRuns.record(second, nil)
	if got := SitesStayingUnread(); len(got) != len(a) {
		t.Errorf("collapse lost individual streaks: %v", got)
	}
}

func TestDirSetMatchesLocalRelativePaths(t *testing.T) {
	paths := []string{"", ".", "..", "../..", "../a", "../../a", "a", "a/b", "ab", "a/../b", "/", "/a/", "/a/b", "/ab", "//a/../b"}
	for _, dir := range paths {
		set := newDirSet([]string{dir})
		for _, path := range paths {
			rel, err := filepath.Rel(dir, path)
			if want := err == nil && filepath.IsLocal(rel); set.holds(path) != want {
				t.Errorf("dir %q holds %q: want %v", dir, path, want)
			}
		}
	}
}

// emptyUnreadCounters gives a test counters of its own. The real ones live as
// long as the process, and other tests fill them.
func emptyUnreadCounters(t *testing.T) {
	t.Helper()
	sites, runs := unreadSiteRuns.runs, incompleteRuns.runs
	unreadSiteRuns.runs, incompleteRuns.runs = nil, nil
	t.Cleanup(func() { unreadSiteRuns.runs, incompleteRuns.runs = sites, runs })
}
