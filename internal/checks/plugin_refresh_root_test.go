package checks

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/store"
)

type domainMapOS struct {
	OS
	data    string
	err     error
	globErr error
}

func (o domainMapOS) ReadFile(path string) ([]byte, error) {
	if path == userdataDomainsPath {
		return []byte(o.data), o.err
	}
	return o.OS.ReadFile(path)
}

func (o domainMapOS) Glob(pattern string) ([]string, error) {
	matches, err := o.OS.Glob(pattern)
	return matches, errors.Join(err, o.globErr)
}

func TestPluginRefreshInventoriesNestedAddon(t *testing.T) {
	base := writeConfigTree(t, map[string]string{"home/alice/addon/sites/blog/wp-config.php": ""})
	home := filepath.Join(base, "home")
	site := filepath.Join(home, "alice/addon/sites/blog")
	withAccountHomeRoots(t, home)
	db := setupPluginStore(t)
	panel := "addon.example: alice==alice==main==addon.example==" + filepath.Join(home, "alice/addon") + "\n"
	withMockOS(t, domainMapOS{OS: osFS, data: panel})
	var lists atomic.Int32
	withMockCmd(t, &mockCmd{runContextStdout: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "plugin list") {
			lists.Add(1)
			return []byte("[]"), nil
		}
		return []byte("https://blog.example"), nil
	}})
	for range 2 {
		ctx, paths := withCoveragePathCollector(t.Context())
		if !ensurePluginCacheFresh(withWPInstallCache(ctx), nil, db) {
			t.Fatal("nested inventory did not finish")
		}
		for _, owner := range []string{"outdated_plugins", "vulnerable_plugins"} {
			if gaps := paths.unreadSites(owner); len(gaps) != 0 {
				t.Errorf("%s left unread sites %v", owner, gaps)
			}
		}
	}
	if cached, ok := db.GetSitePlugins(site); !ok || cached.Account != "alice" || lists.Load() != 1 {
		t.Errorf("nested inventory present = %t, owner = %q, lists = %d", ok, cached.Account, lists.Load())
	}
}

// One document root that cannot be followed must not make every scan list the
// plugins of all sites, and must stay reported while the lists are reused.
func TestUnreadRootDoesNotRepeatThePluginRefresh(t *testing.T) {
	for _, tc := range []struct {
		name            string
		link            func(shop, other string) error
		mapErr, globErr error
		lists           int32
	}{
		{name: "broken link", lists: 5, link: func(shop, _ string) error { return os.Symlink("shop", shop) }},
		{name: "link to another account", lists: 5, link: func(shop, other string) error { return os.Symlink(other, shop) }},
		{name: "linked config", lists: 5, link: func(shop, other string) error {
			return errors.Join(os.Mkdir(shop, 0700), os.Symlink(filepath.Join(other, "wp-config.php"), filepath.Join(shop, "wp-config.php")))
		}},
		{name: "incomplete glob", lists: 15, globErr: errPartialListing, link: func(shop, _ string) error { return os.Symlink("shop", shop) }},
		{name: "unread domain map", lists: 15, mapErr: os.ErrPermission, link: func(shop, other string) error { return os.Symlink(other, shop) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "home")
			withAccountHomeRoots(t, home)
			db := setupPluginStore(t)
			for i := range 5 {
				site := filepath.Join(home, "alice", "public_html", "site"+strconv.Itoa(i))
				if err := errors.Join(os.MkdirAll(site, 0700), os.WriteFile(filepath.Join(site, "wp-config.php"), nil, 0600)); err != nil {
					t.Fatal(err)
				}
			}
			// Keep the foreign target beyond the two levels below Bob's root.
			other := filepath.Join(home, "bob", "sites", "region", "web", "blog")
			if err := errors.Join(os.MkdirAll(other, 0700), os.WriteFile(filepath.Join(other, "wp-config.php"), nil, 0600)); err != nil {
				t.Fatal(err)
			}
			shop, removed := filepath.Join(home, "alice", "shop"), filepath.Join(home, "bob", "removed")
			if err := tc.link(shop, other); err != nil {
				t.Fatal(err)
			}
			withMockOS(t, domainMapOS{OS: osFS, data: "shop.example: alice==root==addon==shop.example==" + shop + "\n", err: tc.mapErr, globErr: tc.globErr})
			// Both had a list, and the last attempt on the removed site failed.
			for _, site := range []string{shop, removed} {
				if err := db.SetSitePlugins(site, store.SitePlugins{Account: wpConfigUser(site)}); err != nil {
					t.Fatal(err)
				}
			}
			if err := db.UpdateWPVerification("plugins", time.Now().Add(-time.Hour), "", map[string]string{shop: "alice", removed: "bob"},
				map[string]store.WPVerificationResult{shop: {State: "verified"}, removed: {State: "unverified"}}, true); err != nil {
				t.Fatal(err)
			}
			var lists atomic.Int32
			withMockCmd(t, &mockCmd{runContextStdout: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if strings.Contains(strings.Join(args, " "), "plugin list") {
					lists.Add(1)
					return []byte("[]"), nil
				}
				return []byte("https://example.com"), nil
			}})
			scan := func() (map[string]bool, bool) {
				ctx, whole := withIncompleteCheckCollector(t.Context())
				ctx, paths := withCoveragePathCollector(ctx)
				ensurePluginCacheFresh(withWPInstallCache(ctx), nil, db)
				outdated, vulnerable := paths.unreadSites("outdated_plugins"), paths.unreadSites("vulnerable_plugins")
				if !maps.Equal(outdated, vulnerable) {
					t.Errorf("the checks differ: %v and %v", outdated, vulnerable)
				}
				return outdated, whole.contains("outdated_plugins")
			}
			incomplete := tc.mapErr != nil || tc.globErr != nil
			first, whole := scan()
			if !first[shop] || first[removed] || whole != incomplete {
				t.Fatalf("first scan: unread sites = %v, whole check: %v", first, whole)
			}
			for range 2 {
				if got, whole := scan(); !maps.Equal(got, first) || whole != incomplete {
					t.Errorf("later scan: unread sites = %v, want %v, whole check: %v", got, first, whole)
				}
			}
			if got := lists.Load(); got != tc.lists {
				t.Errorf("%d plugin lists for 5 sites in 3 scans, want %d", got, tc.lists)
			}
			if _, ok := db.GetSitePlugins(shop); !ok {
				t.Error("lost the last list of the unread root")
			}
			if _, ok := db.GetSitePlugins(removed); ok != incomplete {
				t.Errorf("retained missing site = %v, discovery incomplete = %v", ok, incomplete)
			}
			if incomplete {
				return
			}
			// Repaired, the root is reported until its plugins are listed again.
			if err := errors.Join(os.RemoveAll(shop), os.Mkdir(shop, 0700), os.WriteFile(filepath.Join(shop, "wp-config.php"), nil, 0600)); err != nil {
				t.Fatal(err)
			}
			if got, _ := scan(); !maps.Equal(got, first) {
				t.Errorf("repaired before the next refresh: unread sites = %v, want %v", got, first)
			}
			if err := db.SetPluginRefreshTime(time.Time{}); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if got, _ := scan(); len(got) != 0 {
					t.Errorf("refreshed after the repair: unread sites = %v", got)
				}
			}
		})
	}
}

func TestCachedPluginRefreshDropsRemovedAliasOfUnreadRoot(t *testing.T) {
	db := setupPluginStore(t)
	configs := pluginQueueRoots(t, 1)
	const root, alias, gone = "/home/alice/shop", "/home/alice/store", "/home/alice/old"
	for _, path := range []string{root, alias, gone} {
		if err := db.SetSitePlugins(path, store.SitePlugins{Account: "alice", Domain: "shop.example"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.UpdateWPVerification("plugins", time.Now().Add(-time.Hour), "", map[string]string{root: "alice"},
		map[string]store.WPVerificationResult{root: {State: "unverified", Aliases: [][]byte{[]byte(alias), []byte(gone)}}}, true); err != nil {
		t.Fatal(err)
	}
	withMockCmd(t, &mockCmd{runContextStdout: func(context.Context, string, ...string) ([]byte, error) {
		return []byte("[]"), nil
	}})
	cycle := withWPInstallCache(t.Context())
	wpInstallCacheFrom(cycle).byAccount[""] = wpDiscovery{
		installs: []wpInstall{{ConfigPath: configs[0]}},
		unread:   []string{root},
		aliases:  map[string][]string{root: {alias}},
	}
	for i, parent := range []context.Context{cycle, t.Context(), ContextWithAccountScope(t.Context(), "alice"), ContextWithAccountScope(t.Context(), "bob")} {
		ctx, paths := withCoveragePathCollector(parent)
		if !ensurePluginCacheFresh(ctx, nil, db) {
			t.Fatal("unread root prevented host refresh")
		}
		want := map[string]bool{root: true, alias: true}
		if AccountFromContext(ctx) == "bob" {
			want = nil
		}
		for _, owner := range []string{"outdated_plugins", "vulnerable_plugins"} {
			if got := paths.unreadSites(owner); !maps.Equal(got, want) {
				t.Errorf("scan %d: %s gaps = %v, want %v", i, owner, got, want)
			}
		}
	}
	if _, ok := db.GetSitePlugins(gone); ok {
		t.Error("removed alias kept its list")
	}
	for _, path := range []string{root, alias} {
		if list, ok := db.GetSitePlugins(path); !ok || list.Domain != "shop.example" {
			t.Errorf("lost previous list for %s", path)
		}
	}
}
