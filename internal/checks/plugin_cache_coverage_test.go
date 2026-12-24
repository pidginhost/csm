package checks

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/store"
)

func TestCachedPluginRefreshKeepsFailedNames(t *testing.T) {
	db := setupPluginStore(t)
	configs := pluginQueueRoots(t, 4)
	const alias = "/home/alice/shop"
	broken := filepath.Dir(configs[0])
	refused := refusedCommand(t)
	configs[1] = "/home/alice/public_html/site\xff/wp-config.php"
	invalid := filepath.Dir(configs[1])
	withMockCmd(t, &mockCmd{runContextStdout: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		switch {
		case !strings.Contains(command, "plugin list"):
			return []byte("https://example.com"), nil
		case strings.Contains(command, broken):
			return []byte("Error: This does not seem to be a WordPress installation."), refused
		case strings.Contains(command, invalid):
			return nil, errors.New("unavailable")
		default:
			return []byte("[]"), nil
		}
	}})
	if err := db.SetSitePlugins(alias, store.SitePlugins{Account: "alice"}); err != nil {
		t.Fatal(err)
	}
	ctx := withWPInstallCache(t.Context())
	discovery := discoverWPInstalls(ctx, "")
	discovery.aliases = map[string][]string{broken: {alias, alias + "-old"}}
	wpInstallCacheFrom(ctx).byAccount[""] = discovery
	want := map[string]bool{broken: true, invalid: true, alias: true, alias + "-old": true}
	for i, parent := range []context.Context{ctx, withWPInstallCache(t.Context())} {
		run, paths := withCoveragePathCollector(parent)
		if !ensurePluginCacheFresh(run, nil, db) {
			t.Fatalf("scan %d: half the sites succeeded but the cache is stale", i)
		}
		for _, owner := range []string{"outdated_plugins", "vulnerable_plugins"} {
			if got := paths.unreadSites(owner); !maps.Equal(got, want) {
				t.Errorf("scan %d: %s gaps = %#v, want %#v", i, owner, got, want)
			}
		}
	}
}

func TestPluginRefreshCannotPublishWithoutHistory(t *testing.T) {
	db := setupPluginStore(t)
	pluginQueueRoots(t, 2)
	withMockCmd(t, &mockCmd{runContextStdout: func(context.Context, string, ...string) ([]byte, error) {
		return []byte("[]"), nil
	}})
	if err := db.SetMetaString("wp_verification:plugins", "{"); err != nil {
		t.Fatal(err)
	}
	ctx, whole := withIncompleteCheckCollector(t.Context())
	if ensurePluginCacheFresh(ctx, nil, db) || !db.GetPluginRefreshTime().IsZero() || !whole.contains("wp_plugin_inventory") {
		t.Fatal("published a fresh cache without verification history")
	}
}

func TestPluginCacheWaitsForPendingHistory(t *testing.T) {
	db := setupPluginStore(t)
	if err := db.SetPluginRefreshTime(time.Now()); err != nil {
		t.Fatal(err)
	}
	call := &pluginCacheRefreshCall{done: make(chan struct{})}
	pluginCacheRefreshMu.Lock()
	pluginCacheRefreshes[db] = call
	pluginCacheRefreshMu.Unlock()
	defer func() {
		pluginCacheRefreshMu.Lock()
		delete(pluginCacheRefreshes, db)
		close(call.done)
		pluginCacheRefreshMu.Unlock()
	}()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if r := ensurePluginCacheFreshShared(ctx, nil, db); r.finished || r.fresh {
		t.Fatal("a fresh timestamp bypassed an unfinished inventory")
	}
}

func TestPluginCacheAfterScopedDiscoveryAndLateAttempt(t *testing.T) {
	db := setupPluginStore(t)
	const alice, bob = "/home/alice/shop", "/home/bob/blog"
	at := time.Now()
	for _, path := range []string{alice, bob} {
		if err := db.SetSitePlugins(path, store.SitePlugins{Account: wpConfigUser(path)}); err != nil {
			t.Fatal(err)
		}
	}
	sites := map[string]string{alice: "alice", bob: "bob"}
	if err := db.UpdateWPVerification("plugins", at, "", sites, map[string]store.WPVerificationResult{
		alice: {State: "unverified"}, bob: {State: "unverified"},
	}, true); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateWPVerification("plugins", at.Add(time.Minute), "alice", nil, nil, true); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateWPVerification("plugins", at.Add(-time.Minute), "", sites, map[string]store.WPVerificationResult{
		alice: {State: "verified"}, bob: {State: "verified"},
	}, true); err != nil {
		t.Fatal(err)
	}
	if got := cachedPluginRefresh(db).unread; !maps.Equal(got, map[string]bool{alice: true, bob: true}) {
		t.Errorf("stale inventories lost coverage after pruning and a late success: %v", got)
	}
	if err := db.DeleteSitePlugins(alice); err != nil {
		t.Fatal(err)
	}
	if got := cachedPluginRefresh(db).unread; !maps.Equal(got, map[string]bool{bob: true}) {
		t.Errorf("removed inventory still held: %v", got)
	}
}

func TestAccountPluginRefreshDoesNotCoverHost(t *testing.T) {
	db := setupPluginStore(t)
	const other = "/home/bob/blog"
	if err := db.SetSitePlugins(other, store.SitePlugins{Account: "bob"}); err != nil {
		t.Fatal(err)
	}
	configs := pluginQueueRoots(t, 2)
	withMockCmd(t, &mockCmd{runContextStdout: func(context.Context, string, ...string) ([]byte, error) {
		return []byte("[]"), nil
	}})
	cycle := withWPInstallCache(t.Context())
	account := ContextWithAccountScope(cycle, "alice")
	wpInstallCacheFrom(cycle).byAccount["alice"] = wpDiscovery{installs: []wpInstall{{ConfigPath: configs[0]}}}
	ensurePluginCacheFresh(account, nil, db)
	if _, ok := db.GetSitePlugins(other); !ok || !db.GetPluginRefreshTime().IsZero() {
		t.Error("account inventory pruned another site or stamped the host")
	}
	if sites := pluginSitesForCheck(account, db, "outdated_plugins"); len(sites) != 1 || sites[filepath.Dir(configs[0])].Account != "alice" {
		t.Errorf("account scan returned other inventories: %v", sites)
	}
	first := filepath.Dir(configs[0])
	withMockCmd(t, &mockCmd{runContextStdout: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), first) {
			return nil, errors.New("unavailable")
		}
		return []byte("[]"), nil
	}})
	ensurePluginCacheFresh(cycle, nil, db)
	if _, ok := db.GetSitePlugins(filepath.Dir(configs[1])); !ok || db.GetPluginRefreshTime().IsZero() {
		t.Error("host consumer reused the account refresh")
	}
	if got := cachedPluginRefresh(db).unread; !maps.Equal(got, map[string]bool{first: true}) {
		t.Errorf("account success masked the failed host attempt: %v", got)
	}
}

func TestLatePluginRefreshUsesActualAttemptOrder(t *testing.T) {
	db := setupPluginStore(t)
	configs := pluginQueueRoots(t, 3)
	early := withWPInstallCache(t.Context())
	wpInstallCacheFrom(early).started = time.Now().Add(-time.Hour)
	site := filepath.Dir(configs[0])
	// A later scan reached its inventory first. It succeeded on this site
	// but did not refresh enough other sites to publish a timestamp.
	if err := db.UpdateWPVerification("plugins", time.Now(), "", map[string]string{site: "alice"},
		map[string]store.WPVerificationResult{site: {State: "verified"}}, false); err != nil {
		t.Fatal(err)
	}
	withMockCmd(t, &mockCmd{runContextStdout: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), site) {
			return nil, errors.New("unavailable")
		}
		return []byte("[]"), nil
	}})
	if !ensurePluginCacheFresh(early, nil, db) {
		t.Fatal("one failed site prevented a host refresh")
	}
	if got := cachedPluginRefresh(db).unread; !maps.Equal(got, map[string]bool{site: true}) {
		t.Errorf("last failed attempt lost to an earlier success: %v", got)
	}
}

func TestScopedCachedPluginsOnlyReportOwnSites(t *testing.T) {
	db := setupPluginStore(t)
	const alice, bob = "/home/alice/shop", "/home/bob/blog"
	for _, path := range []string{alice, bob} {
		if err := db.SetSitePlugins(path, store.SitePlugins{Account: wpConfigUser(path)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.UpdateWPVerification("plugins", time.Now(), "", map[string]string{alice: "alice", bob: "bob"},
		map[string]store.WPVerificationResult{alice: {State: "unverified"}, bob: {State: "unverified"}}, true); err != nil {
		t.Fatal(err)
	}
	if err := db.SetPluginRefreshTime(time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, paths := withCoveragePathCollector(ContextWithAccountScope(t.Context(), "alice"))
	ensurePluginCacheFresh(ctx, nil, db)
	if got := paths.unreadSites("outdated_plugins"); !maps.Equal(got, map[string]bool{alice: true}) {
		t.Errorf("account gaps = %v", got)
	}
	if got := pluginSitesForCheck(ctx, db, "outdated_plugins"); len(got) != 1 || got[alice].Account != "alice" {
		t.Errorf("account inventories = %v", got)
	}
}

func TestLatePluginRefreshCannotPruneNewerSite(t *testing.T) {
	db := setupPluginStore(t)
	configs := pluginQueueRoots(t, 3)
	early := withWPInstallCache(t.Context())
	cycle := wpInstallCacheFrom(early)
	cycle.started = time.Now().Add(-time.Hour)
	cycle.byAccount[""] = wpDiscovery{installs: []wpInstall{{ConfigPath: configs[0]}}}
	site := filepath.Dir(configs[2])
	if err := db.SetSitePlugins(site, store.SitePlugins{Account: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateWPVerification("plugins", time.Now(), "", map[string]string{site: "alice"},
		map[string]store.WPVerificationResult{site: {State: "unverified"}}, false); err != nil {
		t.Fatal(err)
	}
	withMockCmd(t, &mockCmd{runContextStdout: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), site) {
			return nil, errors.New("unavailable")
		}
		return []byte("[]"), nil
	}})
	ensurePluginCacheFresh(early, nil, db)
	if _, ok := db.GetSitePlugins(site); !ok || !cachedPluginRefresh(db).unread[site] {
		t.Fatal("older discovery pruned the newer failed site")
	}
}
