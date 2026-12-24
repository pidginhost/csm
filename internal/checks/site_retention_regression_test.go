package checks

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

func evaluatePluginCache(db *store.DB) []alert.Finding {
	return evaluatePluginSites(db, db.AllSitePlugins())
}

func TestUnresolvedAliasProtectsPriorTargetOnlyInItsHome(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	const alias = "/home2/alice/shop"
	withMockOS(t, &mockOS{
		readFile: func(path string) ([]byte, error) {
			if path == userdataDomainsPath {
				return []byte("shop.example: alice==root==addon==example.com==" + alias + "\n"), nil
			}
			return nil, os.ErrNotExist
		},
		lstat: func(path string) (os.FileInfo, error) {
			return nil, &os.PathError{Op: "lstat", Path: path, Err: os.ErrPermission}
		},
	})
	d := discoverWPInstalls(t.Context(), "")
	if unread := newDirSet(d.unread); d.incomplete || !unread.holds("/home2/alice/sites/old") || unread.holds("/home2/bob/other") {
		t.Errorf("unresolved alias protects %q", d.unread)
	}
}

func TestPartialPluginRefreshKeepsBothChecksInformed(t *testing.T) {
	db := setupPluginStore(t)
	roots := pluginQueueRoots(t, 2)
	lost := filepath.Dir(roots[0])
	if err := db.SetSitePlugins(lost, store.SitePlugins{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	withMockCmd(t, &mockCmd{runContextStdout: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		if strings.Contains(command, "plugin list") {
			if strings.Contains(command, lost) {
				return nil, errors.New("unavailable")
			}
			return []byte("[]"), nil
		}
		return []byte("https://example.com"), nil
	}})
	for range 2 {
		ctx, whole := withIncompleteCheckCollector(t.Context())
		ctx, paths := withCoveragePathCollector(ctx)
		ensurePluginCacheFresh(withWPInstallCache(ctx), nil, db)
		for _, name := range []string{"outdated_plugins", "vulnerable_plugins"} {
			if whole.contains(name) || !maps.Equal(paths.unreadSites(name), map[string]bool{lost: true}) {
				t.Errorf("%s lost site coverage: %v", name, paths.unreadSites(name))
			}
		}
		if prev, ok := db.GetSitePlugins(lost); !ok || prev.Domain != "example.com" {
			t.Fatal("lost last inventory")
		}
	}
}

func TestUnreadSiteRejectsBaselineAndPlainPurge(t *testing.T) {
	st := newCrontabTestStore(t)
	check := namedCheck{"db_objects", func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
		markSiteUnread(ctx, "db_objects", "/home/alice/site")
		return []alert.Finding{{Check: "db_malicious_event", Message: "partial"}}
	}}
	if _, purge := runParallel(&config.Config{}, st, []namedCheck{check}, "test", true); slices.Contains(purge, "db_malicious_event") {
		t.Fatalf("unsafe purge: %v", purge)
	}
	ctx, _ := WithCoverageGaps(t.Context())
	if got, purge := runParallelWithContext(ctx, &config.Config{}, st.BeginBaseline(), []namedCheck{check}, "test", true); len(got) != 0 || slices.Contains(purge, "db_malicious_event") {
		t.Fatalf("accepted partial baseline: %v %v", got, purge)
	}
}

func TestUnreadMovedDatabaseStillHasAnOwner(t *testing.T) {
	const old = "/home/alice/main/wp-config.php"
	const moved = "/home/alice/shop/wp-config.php"
	st := newCrontabTestStore(t)
	mysqlclient.SetPerAccountQueryForTest(func(context.Context, mysqlclient.Creds, string, ...any) ([]string, error) {
		return nil, errors.New("unavailable")
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	configText := databaseCoverageConfig("shared")
	withDatabaseCoverageInstalls(t, map[string]string{old: configText}, nil)
	creds, ok := parseWPConfigChecked(old)
	if !ok {
		t.Fatal("missing initial config")
	}
	unit := dbContentDedupKey("alice", creds, "wp_")
	st.SetLatestFindings([]alert.Finding{{Check: "db_post_injection", DedupKey: "x", CoverageScope: state.UnitScope(unit, filepath.Dir(old))}})
	withDatabaseCoverageInstalls(t, map[string]string{moved: configText}, nil)
	ctx, gaps := WithCoverageGaps(t.Context())
	got, purge := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{{"db_content", CheckDatabaseContent}}, "deep", true)
	StoreLatestScanFindingsWithCoverage(st, purge, got, gaps.Snapshot())
	if !containsFindingCheck(st.LatestFindings(), "db_post_injection") {
		t.Fatal("unread database lost its finding after a move")
	}
}

func TestWPSubscriptionOwnsNestedHomeNames(t *testing.T) {
	withAccountHomeRoots(t, "/var/www/vhosts")
	if got := wpConfigUser("/var/www/vhosts/example.com/home/bob"); got != "example.com" {
		t.Errorf("subscription attributed to %q", got)
	}
}

func TestMagentoAddonHasIndependentCoverage(t *testing.T) {
	const main = "/home/alice/public_html/app/etc/env.php"
	const addon = "/home/alice/addon/app/etc/local.xml"
	withAccountHomeRoots(t, "/home")
	withCMSConfigOS(t, &mockOSGlobRoots{files: []string{main, addon}, mockOS: mockOS{readFile: func(path string) ([]byte, error) {
		if path == main {
			return []byte(canonicalM2EnvPHP()), nil
		}
		return nil, os.ErrPermission
	}}})
	mysqlclient.SetPerAccountQueryForTest(func(context.Context, mysqlclient.Creds, string, ...any) ([]string, error) { return nil, nil })
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	ctx, paths := withCoveragePathCollector(t.Context())
	CheckMagentoContent(ctx, &config.Config{}, nil)
	if got := paths.unreadSites("db_content_magento"); !maps.Equal(got, map[string]bool{"/home/alice/addon": true}) {
		t.Errorf("missing addon failure: %v", got)
	}
}

func TestUnreadNumberedHomeHoldsAccountFinding(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	const body = "alice.example: alice==root==main==alice.example==/home2/alice/shop\n"
	withCMSConfigOS(t, wpUserdataFS(body, "/home2/alice/shop/wp-config.php"))
	db := setupPluginStore(t)
	for _, user := range []string{"alice", "bob"} {
		if err := db.RecordAdminEmail("editor@example.com", user, "site", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	got := CheckAdminEmailOverlap(t.Context(), nil, nil)
	if len(got) != 1 || got[0].CoverageScope != state.AccountScopes("/home2/alice", "/home/bob") {
		t.Fatalf("account homes = %q", got)
	}
}

func TestUnreadStatusDoesNotHidePersistentParent(t *testing.T) {
	const check = "db_objects"
	t.Cleanup(func() { unreadSiteRuns.record(check, nil) })
	const parent = "/home/alice/site"
	for range stuckCheckRuns - 1 {
		unreadSiteRuns.record(check, map[string]bool{parent: true})
	}
	unreadSiteRuns.record(check, map[string]bool{parent: true, parent + "/blog": true})
	if !slices.Contains(SitesStayingUnread()[parent], check) {
		t.Error("a new child gap hid a persistent site failure")
	}
}

func TestCanceledSharedRefreshReportsWholeGap(t *testing.T) {
	db := setupPluginStore(t)
	pluginQueueRoots(t, 1)
	cycle := withWPInstallCache(t.Context())
	ctx, cancel := context.WithCancel(cycle)
	defer cancel()
	withMockCmd(t, &mockCmd{runContextStdout: func(context.Context, string, ...string) ([]byte, error) { cancel(); return nil, context.Canceled }})
	ensurePluginCacheFresh(ctx, nil, db)
	waiter, gaps := withIncompleteCheckCollector(cycle)
	ensurePluginCacheFresh(waiter, nil, db)
	if !gaps.contains("outdated_plugins") || !gaps.contains("vulnerable_plugins") {
		t.Error("waiter treated canceled inventory as complete")
	}
}

func TestUnreadMissingStorePreventsPurge(t *testing.T) {
	prev := store.Global()
	store.SetGlobal(nil)
	t.Cleanup(func() { store.SetGlobal(prev) })
	for name, fn := range map[string]CheckFunc{"admin_overlap": CheckAdminEmailOverlap, "outdated_plugins": CheckOutdatedPlugins, "vulnerable_plugins": CheckVulnerablePlugins} {
		ctx, whole := withIncompleteCheckCollector(t.Context())
		fn(ctx, nil, nil)
		if !whole.contains(name) {
			t.Errorf("%s would purge without storage", name)
		}
	}
}

func TestUnreadInvalidPluginListDoesNotReplaceInventory(t *testing.T) {
	db := setupPluginStore(t)
	root := filepath.Dir(pluginQueueRoots(t, 1)[0])
	if err := db.SetSitePlugins(root, store.SitePlugins{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{"null", "[null]"} {
		withMockCmd(t, &mockCmd{runContextStdout: func(context.Context, string, ...string) ([]byte, error) { return []byte(output), nil }})
		ctx, paths := withCoveragePathCollector(t.Context())
		refreshPluginCache(ctx, db)
		site, ok := db.GetSitePlugins(root)
		if !ok || site.Domain != "example.com" || !paths.unreadSites("outdated_plugins")[root] {
			t.Errorf("%s replaced inventory or lost coverage", output)
		}
	}
}

func TestUnreadMapCannotReassignNestedHome(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	if docrootBelongsToCPanelUser("/home/alice/home/bob/shop", "bob") {
		t.Fatal("nested directory changed the account boundary")
	}
}

func TestUnreadPluginStorePreventsPurge(t *testing.T) {
	db := setupPluginStore(t)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	withDatabaseCoverageInstalls(t, nil, nil)
	for name, fn := range map[string]CheckFunc{"outdated_plugins": CheckOutdatedPlugins, "vulnerable_plugins": CheckVulnerablePlugins} {
		ctx, whole := withIncompleteCheckCollector(t.Context())
		fn(ctx, nil, nil)
		if !whole.contains(name) {
			t.Errorf("%s would purge after a failed cache read", name)
		}
	}
}

func TestUnreadAliasKeepsPreviousPathAfterMove(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	const old, moved = "/home/alice/shop", "/home/alice/store"
	withMockOS(t, &mockOS{
		glob: func(string) ([]string, error) {
			return []string{old + "/wp-config.php"}, nil
		},
		lstat: func(path string) (os.FileInfo, error) {
			switch path {
			case old:
				return accountScanFakeInfo{name: "shop", mode: os.ModeSymlink}, nil
			case moved:
				return accountScanFakeInfo{name: "store", mode: os.ModeDir, isDir: true}, nil
			case moved + "/wp-config.php":
				return accountScanFakeInfo{name: "wp-config.php"}, nil
			}
			return nil, os.ErrNotExist
		},
		readlink: func(string) (string, error) { return "store", nil },
	})
	db := setupPluginStore(t)
	if err := db.SetSitePlugins(old, store.SitePlugins{Domain: "example.com"}); err != nil {
		t.Fatal(err)
	}
	withMockCmd(t, &mockCmd{runContextStdout: func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("unavailable")
	}})
	ctx, paths := withCoveragePathCollector(t.Context())
	ctx = withWPInstallCache(ctx)
	CheckOutdatedPlugins(ctx, nil, nil)
	CheckDatabaseContent(ctx, nil, nil)
	for _, owner := range []string{"outdated_plugins", "db_content"} {
		if got := paths.unreadSites(owner); !maps.Equal(got, map[string]bool{old: true, moved: true}) {
			t.Errorf("%s lost a name for the site: %v", owner, got)
		}
	}
	if _, ok := db.GetSitePlugins(old); !ok {
		t.Fatal("pruned the last inventory under its former path")
	}
}

func TestUnreadLogScopeSurvivesPersistence(t *testing.T) {
	const log = "/home/alice/shop\xff/error_log"
	scope := errorLogCoverageScope(log)
	data, err := json.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	var saved string
	if err := json.Unmarshal(data, &saved); err != nil || scope != saved {
		t.Fatal("lost log coverage identity on restart")
	}
}

func TestUnreadObjectScanCapPreventsPurge(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/site/wp-config.php": databaseCoverageConfig("first"),
		"/home/bob/blog/wp-config.php":   databaseCoverageConfig("second"),
	}, nil)
	old := dbObjectScanner
	t.Cleanup(func() { dbObjectScanner = old })
	scanned := 0
	dbObjectScanner = func(string, wpDBCreds) ([]dbObjectFinding, error) {
		scanned++
		return nil, nil
	}
	cfg := &config.Config{}
	cfg.Thresholds.AccountScanMaxFiles = 1
	ctx, whole := withIncompleteCheckCollector(t.Context())
	CheckDatabaseObjects(ctx, cfg, nil)
	if scanned != 1 || !whole.contains("db_objects") {
		t.Errorf("scanned %d installs, incomplete = %v", scanned, whole.contains("db_objects"))
	}
}

func TestUnreadMovedSchemaRetainsObjectsUntilRead(t *testing.T) {
	const old = "/home/alice/shop/wp-config.php"
	const moved = "/home2/alice/store/wp-config.php"
	st := newCrontabTestStore(t)
	previous := dbObjectScanner
	t.Cleanup(func() { dbObjectScanner = previous })
	run := func(path string, hits []dbObjectFinding, readErr error) bool {
		withDatabaseCoverageInstalls(t, map[string]string{path: databaseCoverageConfig("shared")}, nil)
		withAccountHomeRoots(t, "/home", "/home2")
		scanned := false
		dbObjectScanner = func(account string, _ wpDBCreds) ([]dbObjectFinding, error) {
			scanned = account == "alice"
			return hits, readErr
		}
		ctx, gaps := WithCoverageGaps(t.Context())
		found, purge := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{{"db_objects", CheckDatabaseObjects}}, "deep", true)
		StoreLatestScanFindingsWithCoverage(st, purge, found, gaps.Snapshot())
		if !scanned {
			t.Fatal("did not query the moved schema for alice")
		}
		return containsFindingCheck(st.LatestFindings(), "db_malicious_event")
	}
	if !run(old, []dbObjectFinding{{Account: "alice", Schema: "shared", Kind: dbObjectEvent, Name: "x", IsMalw: true}}, nil) {
		t.Fatal("missing initial finding")
	}
	if !run(moved, nil, errors.New("unavailable")) {
		t.Fatal("unread schema lost its objects after a move")
	}
	if run(moved, nil, nil) {
		t.Fatal("clean schema retained its finding")
	}
}
