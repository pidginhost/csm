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
	data string
	err  error
}

func (o domainMapOS) ReadFile(path string) ([]byte, error) {
	if path == userdataDomainsPath {
		return []byte(o.data), o.err
	}
	return o.OS.ReadFile(path)
}

// One document root that cannot be followed must not make every scan list the
// plugins of all sites, and must stay reported while the lists are reused.
func TestUnreadRootDoesNotRepeatThePluginRefresh(t *testing.T) {
	for _, tc := range []struct {
		name  string
		link  func(shop, other string) error
		mapOf error
		lists int32
	}{
		{name: "broken link", lists: 5, link: func(shop, _ string) error { return os.Symlink("shop", shop) }},
		{name: "link to another account", lists: 5, link: func(shop, other string) error { return os.Symlink(other, shop) }},
		{name: "linked config", lists: 5, link: func(shop, other string) error {
			return errors.Join(os.Mkdir(shop, 0700), os.Symlink(filepath.Join(other, "wp-config.php"), filepath.Join(shop, "wp-config.php")))
		}},
		{name: "unread domain map", lists: 15, mapOf: os.ErrPermission, link: func(shop, other string) error { return os.Symlink(other, shop) }},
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
			// Not in a place where discovery looks for a site of bob.
			other := filepath.Join(home, "bob", "sites", "blog")
			if err := errors.Join(os.MkdirAll(other, 0700), os.WriteFile(filepath.Join(other, "wp-config.php"), nil, 0600)); err != nil {
				t.Fatal(err)
			}
			shop, removed := filepath.Join(home, "alice", "shop"), filepath.Join(home, "bob", "removed")
			if err := tc.link(shop, other); err != nil {
				t.Fatal(err)
			}
			withMockOS(t, domainMapOS{OS: osFS, data: "shop.example: alice==root==addon==shop.example==" + shop + "\n", err: tc.mapOf})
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
			first, _ := scan()
			if !first[shop] || first[removed] {
				t.Fatalf("first scan: unread sites = %v", first)
			}
			for range 2 {
				if got, whole := scan(); !maps.Equal(got, first) || whole != (tc.mapOf != nil) {
					t.Errorf("later scan: unread sites = %v, want %v, whole check: %v", got, first, whole)
				}
			}
			if got := lists.Load(); got != tc.lists {
				t.Errorf("%d plugin lists for 5 sites in 3 scans, want %d", got, tc.lists)
			}
			if _, ok := db.GetSitePlugins(shop); !ok {
				t.Error("lost the last list of the unread root")
			}
			if tc.mapOf != nil {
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
