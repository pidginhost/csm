package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

func TestCMSOperatorHomeLayouts(t *testing.T) {
	for _, tc := range []struct {
		name, volume, account, target string
		panel                         platform.Panel
	}{
		{"moved account", "home", "alice", "../disk/alice", platform.PanelCPanel},
		{"moved subscription", "vhosts", "shop.example", "../disk/alice", platform.PanelPlesk},
		{"other account", "home", "alice", "bob", platform.PanelCPanel},
		{"linked numbered volume", "home", "alice", "../home2/alice", platform.PanelCPanel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withInventoryPanel(t, tc.panel)
			physical := "disk/alice"
			if tc.target == "bob" {
				physical = "home/bob"
			}
			base := writeConfigTree(t, map[string]string{
				tc.volume + "/placeholder":                  "",
				physical + "/public_html/wp-config.php":     "",
				physical + "/public_html/configuration.php": largeSiteJoomla,
				physical + "/releases/a/b/c/wp-config.php":  "",
				"log-files/configuration.php":               "",
				"log-files/wp-config.php":                   "",
			})
			root := filepath.Join(base, tc.volume)
			home := filepath.Join(root, tc.account)
			wpDiscoverySymlink(t, "disk", filepath.Join(base, "home2"))
			wpDiscoverySymlink(t, tc.target, home)
			wpDiscoverySymlink(t, "public_html", filepath.Join(home, "www"))
			wpDiscoverySymlink(t, filepath.Join(base, "log-files"), filepath.Join(home, "access-logs"))
			wpDiscoverySymlink(t, filepath.Join(base, physical, "releases/a/b/c"), filepath.Join(home, "public_html/shop"))
			withAccountHomeRoots(t, root)
			withMockOS(t, realOS{})
			scopes := []string{""}
			if tc.panel == platform.PanelCPanel {
				scopes = append(scopes, tc.account)
			}
			for _, scope := range scopes {
				ctx, whole := withIncompleteCheckCollector(withWPInstallCache(ContextWithAccountScope(t.Context(), scope)))
				ctx, gaps := withCoveragePathCollector(ctx)
				for _, marker := range []string{"wp-config.php", "configuration.php"} {
					owner := marker
					if marker == "wp-config.php" {
						owner = "db_content"
					}
					var got []string
					for _, path := range nestedCMSPaths(ctx, marker) {
						if isPathWithinOrEqual(path, home) {
							got = append(got, path)
						}
					}
					want := []string{filepath.Join(home, "public_html", marker)}
					if marker == "wp-config.php" {
						want = append(want, filepath.Join(home, "releases/a/b/c", marker))
					}
					slices.Sort(got)
					if !slices.Equal(got, want) || whole.contains(owner) || len(gaps.reportedSites(owner)) != 0 {
						t.Errorf("scope %q %s got %v, want %v without gaps, incomplete=%t gaps=%v", scope, marker, got, want, whole.contains(owner), gaps.reportedSites(owner))
					}
				}
			}
			if tc.panel == platform.PanelCPanel {
				if got, ok := joomlaVerifyInstalls(t.Context(), tc.account); !ok || len(got) != 1 || got[0].dbName != "site" {
					t.Errorf("re-check returned %d installs, ok=%t, want only the main site", len(got), ok)
				}
			}
			creds, matched, err := joomlaVerifyInstall(t.Context(), filepath.Join(home, "www/configuration.php"))
			if err != nil || !matched || creds.dbName != "site" {
				t.Errorf("linked configuration matched=%t err=%v, want the main site's login", matched, err)
			}
		})
	}
}

// A home may name another home, but a directory inside it is replaceable.
// Check every step even when the final directory looks like an ordinary home.
func TestCMSHomeLinkStopsAtAccount(t *testing.T) {
	for _, target := range []string{
		"bob/moved", "bob/child/../../carol", "bob/absent", "../home2/bob/moved",
		"../home2/bob/child", "../home2/bob/child/../moved", "../shared/carol", ".",
	} {
		t.Run(target, func(t *testing.T) {
			base := writeConfigTree(t, map[string]string{
				"accounts/bob/child/placeholder":                "",
				"accounts/carol/public_html/wp-config.php":      "",
				"accounts/carol/public_html/configuration.php":  largeSiteJoomla,
				"other/bob/child/public_html/configuration.php": largeSiteJoomla,
				"other/bob/child/public_html/wp-config.php":     "",
			})
			root := filepath.Join(base, "home")
			wpDiscoverySymlink(t, "accounts", root)
			wpDiscoverySymlink(t, "other", filepath.Join(base, "home2"))
			wpDiscoverySymlink(t, "../carol", filepath.Join(root, "bob/moved"))
			wpDiscoverySymlink(t, "../../accounts/carol", filepath.Join(base, "other/bob/moved"))
			shared := filepath.Join(base, "shared")
			if err := os.Mkdir(shared, 0o700); err != nil {
				t.Fatal(err)
			}
			wpDiscoverySymlink(t, "../accounts/carol", filepath.Join(shared, "carol"))
			if err := os.Chmod(shared, 0o777); err != nil { // #nosec G302 -- model a directory writable by customers.
				t.Fatal(err)
			}
			home := filepath.Join(root, "alice")
			wpDiscoverySymlink(t, target, home)
			withAccountHomeRoots(t, root)
			withMockOS(t, realOS{})
			for _, scope := range []string{"", "alice"} {
				ctx, whole := withIncompleteCheckCollector(withWPInstallCache(ContextWithAccountScope(t.Context(), scope)))
				ctx, gaps := withCoveragePathCollector(ctx)
				for _, marker := range []string{"wp-config.php", "configuration.php"} {
					owner := marker
					if marker == "wp-config.php" {
						owner = "db_content"
					}
					for _, path := range nestedCMSPaths(ctx, marker) {
						if isPathWithinOrEqual(path, home) || scope != "" {
							t.Errorf("scope %q returned %s through the account", scope, path)
						}
					}
					if !gaps.unreadSites(owner)[home] || whole.contains(owner) {
						t.Errorf("scope %q %s incomplete=%t gaps=%v, want an account gap", scope, marker, whole.contains(owner), gaps.unreadSites(owner))
					}
				}
			}
			if _, ok := cmsVerifyInstalls(t.Context(), "alice", "configuration.php", func(_ context.Context, path string) (wpDBCreds, bool, error) {
				t.Errorf("re-check loaded %s", path)
				return wpDBCreds{}, false, nil
			}); ok {
				t.Error("re-check reported a complete account")
			}
			if _, err := readCMSConfig(t.Context(), filepath.Join(home, "public_html/configuration.php")); err == nil {
				t.Error("opened a configuration through the account")
			}
		})
	}
}

func TestCMSUnreadDirectLinksHoldFindings(t *testing.T) {
	for _, tc := range []struct {
		owner, check, alias, marker string
	}{
		{"db_content", "db_post_injection", "public_html/shop", "wp-config.php"},
		{"db_content_joomla", "joomla_content_injection", "shop", "configuration.php"},
	} {
		t.Run(tc.owner, func(t *testing.T) {
			base := writeConfigTree(t, map[string]string{
				"alice/public_html/" + tc.marker: "",
				"bob/public_html/" + tc.marker:   "",
			})
			withMockOS(t, realOS{})
			withAccountHomeRoots(t, base)
			link := filepath.Join(base, "alice", tc.alias)
			wpDiscoverySymlink(t, "shop", link)
			st := newCrontabTestStore(t)
			st.SetLatestFindings([]alert.Finding{
				{Check: tc.check, DedupKey: "unread", CoverageScope: state.SiteScopes(link)},
				{Check: tc.check, DedupKey: "clean", CoverageScope: state.SiteScopes(filepath.Join(base, "bob/public_html"))},
			})
			got := scanLargeSite(t, st, tc.owner, func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
				var paths []string
				if tc.marker == "wp-config.php" {
					paths = nestedCMSPaths(ctx, tc.marker)
				} else {
					paths = cmsDiscover(ctx, tc.owner, "*/*/"+tc.marker)
				}
				slices.Sort(paths)
				want := []string{filepath.Join(base, "alice/public_html", tc.marker), filepath.Join(base, "bob/public_html", tc.marker)}
				if !slices.Equal(paths, want) {
					t.Errorf("read %q, want both accessible sites %q", paths, want)
				}
				return nil
			})
			if len(got) != 1 || got[0].DedupKey != "unread" {
				t.Errorf("kept %d findings, want only the unread site", len(got))
			}
		})
	}
}

// Host discovery walks the physical home once. A previous account scan
// may have named a nested site through the other home.
func TestCMSLinkedHomeNestedCoverage(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"bob/public_html/one/two/wp-config.php":     "",
		"bob/public_html/one/two/configuration.php": "",
	})
	wpDiscoverySymlink(t, "bob", filepath.Join(base, "alice"))
	wpDiscoverySymlink(t, "public_html", filepath.Join(base, "bob/www"))
	withAccountHomeRoots(t, base)
	withMockOS(t, realOS{})
	alias := filepath.Join(base, "alice/public_html/one/two")
	oldName := filepath.Join(base, "alice/www/one/two")
	root := filepath.Join(base, "bob/public_html/one/two")
	for _, marker := range []string{"wp-config.php", "configuration.php"} {
		t.Run(marker, func(t *testing.T) {
			owner := marker
			if marker == "wp-config.php" {
				owner = "db_content"
			}
			if got := nestedCMSPaths(ContextWithAccountScope(t.Context(), "alice"), marker); !slices.Equal(got, []string{filepath.Join(alias, marker)}) {
				t.Fatalf("account scan returned %q, want the nested site through the alias", got)
			}
			ctx, gaps := withCoveragePathCollector(t.Context())
			if got := nestedCMSPaths(ctx, marker); !slices.Equal(got, []string{filepath.Join(root, marker)}) || len(gaps.reportedSites(owner)) != 0 {
				t.Fatalf("host scan returned %q with gaps %v, want the site once", got, gaps.reportedSites(owner))
			}
			markSiteUnread(ctx, owner, root)
			if held := gaps.unreadSites(owner); !held[root] || !held[alias] || !held[oldName] {
				t.Errorf("failed site read held %v, want both home names and the former site name", held)
			}
			old := cmsWalkTime
			t.Cleanup(func() { cmsWalkTime = old })
			cmsWalkTime = 0
			ctx, gaps = withCoveragePathCollector(t.Context())
			if got := nestedCMSPaths(ctx, marker); len(got) != 0 {
				t.Errorf("a direct probe returned the nested site %q", got)
			}
			if skipped := gaps.skippedSites(owner); !directoryHolds(skipped, alias) || !directoryHolds(skipped, root) || !directoryHolds(skipped, oldName) {
				t.Errorf("limited search held %v, want both home names and the former site name", skipped)
			}
		})
	}
}

// A site can move with its parent without the parent itself holding
// a configuration. The previous finding still names the old directory.
func TestCMSLinkedParentNestedCoverage(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"alice/public_html/blog/site/wp-config.php":     "",
		"alice/public_html/blog/site/configuration.php": "",
	})
	home := filepath.Join(base, "alice")
	wpDiscoverySymlink(t, "public_html", filepath.Join(home, "www"))
	withAccountHomeRoots(t, base)
	withMockOS(t, realOS{})
	root := filepath.Join(home, "public_html/blog/site")
	alias := filepath.Join(home, "www/blog/site")
	for _, marker := range []string{"wp-config.php", "configuration.php"} {
		t.Run(marker, func(t *testing.T) {
			owner := marker
			if marker == "wp-config.php" {
				owner = "db_content"
			}
			ctx, gaps := withCoveragePathCollector(t.Context())
			if got := nestedCMSPaths(ctx, marker); !slices.Equal(got, []string{filepath.Join(root, marker)}) || len(gaps.reportedSites(owner)) != 0 {
				t.Fatalf("found %q with gaps %v, want the site once", got, gaps.reportedSites(owner))
			}
			markSiteUnread(ctx, owner, root)
			if !gaps.unreadSites(owner)[alias] {
				t.Errorf("failed read lost %s", alias)
			}
			old := cmsWalkTime
			t.Cleanup(func() { cmsWalkTime = old })
			cmsWalkTime = 0
			ctx, gaps = withCoveragePathCollector(t.Context())
			if got := nestedCMSPaths(ctx, marker); len(got) != 0 || !directoryHolds(gaps.skippedSites(owner), alias) {
				t.Errorf("limited search found %q with gaps %v, want %s held", got, gaps.skippedSites(owner), alias)
			}
		})
	}
}

func TestCMSLinkedRegisteredVolume(t *testing.T) {
	base := withPartitionedAccounts(t, "alice:x:1001:1001::BASE/home2/alice:/bin/sh\n", "alice")
	root := filepath.Join(base, "home2")
	wpDiscoverySymlink(t, "disk", root)
	home := filepath.Join(root, "alice")
	for _, dir := range []string{"public_html", "public_html/a/b"} {
		wpDiscoveryConfig(t, filepath.Join(base, "disk/alice", dir))
		writeCMSVerifyFiles(t, home, map[string]string{dir + "/configuration.php": largeSiteJoomla}, nil)
	}
	wpDiscoveryConfig(t, filepath.Join(base, "disk/other/public_html"))
	for _, scope := range []string{"", "alice"} {
		ctx, whole := withIncompleteCheckCollector(withWPInstallCache(ContextWithAccountScope(t.Context(), scope)))
		ctx, gaps := withCoveragePathCollector(ctx)
		for _, marker := range []string{"wp-config.php", "configuration.php"} {
			got := nestedCMSPaths(ctx, marker)
			slices.Sort(got)
			want := []string{filepath.Join(home, "public_html/a/b", marker), filepath.Join(home, "public_html", marker)}
			owner := marker
			if marker == "wp-config.php" {
				owner = "db_content"
			}
			if !slices.Equal(got, want) || whole.contains(owner) || len(gaps.reportedSites(owner)) != 0 {
				t.Errorf("scope %q %s returned %q, want %q without gaps", scope, marker, got, want)
			}
		}
		for _, site := range wpInstalls(ctx, "db_content") {
			if site.Account != "alice" {
				t.Errorf("site %s has account %q", site.DocRoot, site.Account)
			}
		}
		if user, ok := cmsAccount(withCMSInventory(ctx), filepath.Join(home, "public_html/configuration.php")); !ok || user != "alice" {
			t.Errorf("registered site has account %q, ok=%t", user, ok)
		}
	}
	if got, ok := joomlaVerifyInstalls(t.Context(), "alice"); !ok || len(got) != 1 {
		t.Errorf("re-check returned %d installs, ok=%t", len(got), ok)
	}
}

func TestCMSRecheckDoesNotDismissUnreadSiteLinks(t *testing.T) {
	base := writeConfigTree(t, map[string]string{"alice/public_html/configuration.php": largeSiteJoomla})
	withAccountHomeRoots(t, base)
	withMockOS(t, realOS{})
	wpDiscoverySymlink(t, "cache", filepath.Join(base, "alice/cache"))
	if _, ok := joomlaVerifyInstalls(t.Context(), "alice"); ok {
		t.Error("unresolved direct link let a clean site clear the account")
	}
}

func TestCMSSharedHomeSiteLinks(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"disk/bob/public_html/index.html":           "",
		"disk/bob/releases/a/b/c/wp-config.php":     "",
		"disk/bob/releases/a/b/c/configuration.php": largeSiteJoomla,
	})
	volume := filepath.Join(base, "home")
	wpDiscoverySymlink(t, "disk", volume)
	alice := filepath.Join(volume, "alice")
	bob := filepath.Join(volume, "bob")
	wpDiscoverySymlink(t, "bob", alice)
	site := "releases/a/b/c"
	wpDiscoverySymlink(t, filepath.Join(bob, site), filepath.Join(alice, "shop"))
	wpDiscoverySymlink(t, filepath.Join(alice, site), filepath.Join(bob, "public_html/store"))
	wpDiscoverySymlink(t, "../../bob/"+site, filepath.Join(bob, "public_html/front"))
	wpDiscoverySymlink(t, "../../../home/bob/"+site, filepath.Join(bob, "public_html/catalog"))
	withAccountHomeRoots(t, volume)
	withMockOS(t, realOS{})
	for _, home := range []string{alice, bob} {
		ctx, gaps := withCoveragePathCollector(ContextWithAccountScope(t.Context(), filepath.Base(home)))
		root := filepath.Join(home, site)
		found := lookupWPInstalls(ctx, "")
		found.apply(ctx, "db_content")
		if got := wpInstallConfigPaths(found.installs); !slices.Equal(got, []string{filepath.Join(root, "wp-config.php")}) || len(gaps.reportedSites("db_content")) != 0 {
			t.Errorf("%s returned %q with gaps %v, want the WordPress site once", home, got, gaps.reportedSites("db_content"))
		}
		for _, name := range []string{"shop", "public_html/store", "public_html/front", "public_html/catalog"} {
			if !slices.Contains(found.aliases[root], filepath.Join(home, name)) {
				t.Errorf("%s missing from aliases %v", name, found.aliases[root])
			}
		}
		if got := nestedCMSPaths(ctx, "configuration.php"); !slices.Equal(got, []string{filepath.Join(root, "configuration.php")}) || len(gaps.reportedSites("configuration.php")) != 0 {
			t.Errorf("%s returned %q with gaps %v, want the Joomla site once", home, got, gaps.reportedSites("configuration.php"))
		}
		if installs, ok := joomlaVerifyInstalls(ctx, filepath.Base(home)); !ok || len(installs) != 1 {
			t.Errorf("%s re-check found %d sites, ok=%t", home, len(installs), ok)
		}
	}
}

func TestCMSDirectMarkerPlainFiles(t *testing.T) {
	for _, marker := range []string{"sites/default/settings.php", "app/etc/env.php", "config/defines.inc.php"} {
		t.Run(marker, func(t *testing.T) {
			dir, _, _ := strings.Cut(marker, "/")
			base := writeConfigTree(t, map[string]string{
				"alice/public_html/" + marker: "",
				"alice/notes/" + dir:          "",
			})
			withAccountHomeRoots(t, base)
			withMockOS(t, realOS{})
			ctx, gaps := withCoveragePathCollector(t.Context())
			want := filepath.Join(base, "alice/public_html", marker)
			if got := nestedCMSPaths(ctx, marker); !slices.Equal(got, []string{want}) || len(gaps.reportedSites(marker)) != 0 {
				t.Errorf("found %q with gaps %v, want only %s", got, gaps.reportedSites(marker), want)
			}
			installs, ok := cmsVerifyInstalls(ctx, "alice", marker, func(_ context.Context, path string) (wpDBCreds, bool, error) {
				if path != want {
					t.Errorf("unexpected config %s", path)
				}
				return wpDBCreds{dbUser: "alice", dbName: "shop"}, true, nil
			})
			if !ok || len(installs) != 1 {
				t.Errorf("re-check found %d sites, ok=%t", len(installs), ok)
			}
		})
	}
}

func TestCMSDirectLinkCannotReturnThroughAnotherAccount(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"alice/live/a/b/c/wp-config.php":     "",
		"alice/live/a/b/c/configuration.php": largeSiteJoomla,
		"bob/index.html":                     "",
	})
	home := filepath.Join(base, "alice")
	wpDiscoverySymlink(t, "../alice/live/a/b/c", filepath.Join(base, "bob/back"))
	wpDiscoverySymlink(t, "../bob/back", filepath.Join(home, "shop"))
	withAccountHomeRoots(t, base)
	withMockOS(t, realOS{})
	ctx, gaps := withCoveragePathCollector(ContextWithAccountScope(t.Context(), "alice"))
	for _, marker := range []string{"wp-config.php", "configuration.php"} {
		owner := marker
		if marker == "wp-config.php" {
			owner = "db_content"
		}
		if got := nestedCMSPaths(ctx, marker); len(got) != 0 || !gaps.unreadSites(owner)[filepath.Join(home, "shop")] {
			t.Errorf("found %q with gaps %v, want an unread shop", got, gaps.unreadSites(owner))
		}
		if _, err := readCMSConfig(ctx, filepath.Join(home, "shop", marker)); err == nil {
			t.Error("configuration read followed a link through another account")
		}
	}
}

func withCMSPanelRoot(t *testing.T, volume, site string) {
	t.Helper()
	withAccountHomeRoots(t, volume)
	withMockOS(t, realOS{})
	file := filepath.Join(t.TempDir(), "userdatadomains")
	if err := os.WriteFile(file, []byte("site.example: alice==alice==main==site.example=="+site+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(SetUserdataDomainsPathForTest(file))
}

func TestCMSMappedHomeRoute(t *testing.T) {
	for _, moved := range []bool{false, true} {
		base := writeConfigTree(t, map[string]string{
			"disk/bob/index.html":               "",
			"disk/carol/live/wp-config.php":     "",
			"disk/carol/live/configuration.php": largeSiteJoomla,
		})
		root := filepath.Join(base, "home2")
		home := filepath.Join(root, "alice")
		site := filepath.Join(home, "live")
		wpDiscoverySymlink(t, "disk", root)
		wpDiscoverySymlink(t, "../carol", filepath.Join(root, "bob/redirect"))
		target := "carol"
		if moved {
			target = "bob/redirect"
		}
		wpDiscoverySymlink(t, target, home)
		t.Run(target, func(t *testing.T) {
			withCMSPanelRoot(t, filepath.Join(base, "home"), site)
			ctx, whole := withIncompleteCheckCollector(withWPInstallCache(t.Context()))
			ctx, gaps := withCoveragePathCollector(ctx)
			for _, marker := range []string{"wp-config.php", "configuration.php"} {
				owner := marker
				if marker == "wp-config.php" {
					owner = "db_content"
				}
				got := nestedCMSPaths(ctx, marker)
				want := []string{filepath.Join(site, marker)}
				if moved {
					want = nil
				}
				if !slices.Equal(got, want) || whole.contains(owner) || directoryHolds(gaps.unreadSites(owner), site) != moved {
					t.Errorf("got %q with gaps %v, want %q and unread=%t", got, gaps.unreadSites(owner), want, moved)
				}
			}
			wantCount := 1
			if moved {
				wantCount = 0
			}
			if installs, ok := joomlaVerifyInstalls(ctx, "alice"); ok == moved || len(installs) != wantCount {
				t.Errorf("re-check returned %d installs, ok=%t", len(installs), ok)
			}
			if moved {
				// Check the individual lookups as well as the result. The
				// operator's link must fail before entering Bob's home.
				withMockOS(t, &mockOS{readlink: os.Readlink, open: os.Open, lstat: func(path string) (os.FileInfo, error) {
					if strings.HasPrefix(path, home+"/") || strings.HasPrefix(path, filepath.Join(base, "disk/bob")+"/") {
						t.Errorf("inspected %s below a replaceable name", path)
					}
					return os.Lstat(path)
				}})
				if dir, err := openAccountDirectory(site); err == nil {
					_ = dir.Close()
					t.Error("opened a site inside another account")
				}
			}
		})
	}
}

func TestCMSOtherPhysicalVolumeBoundary(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"home/index.html":                             "",
		"disk/bob/site/public_html/wp-config.php":     "",
		"disk/bob/site/public_html/configuration.php": largeSiteJoomla,
	})
	root := filepath.Join(base, "home")
	other := filepath.Join(base, "home2")
	home := filepath.Join(root, "alice")
	wpDiscoverySymlink(t, "disk", other)
	wpDiscoverySymlink(t, "../disk/bob/site", home)
	withAccountHomeRoots(t, root, other)
	withMockOS(t, realOS{})
	ctx, gaps := withCoveragePathCollector(ContextWithAccountScope(t.Context(), "alice"))
	if got := wpInstalls(ctx, "db_content"); len(got) != 0 || !gaps.unreadSites("db_content")[home] {
		t.Errorf("found %v with gaps %v, want an unread account", got, gaps.unreadSites("db_content"))
	}
	if _, ok := joomlaVerifyInstalls(ctx, "alice"); ok {
		t.Error("re-check used a subdirectory of another account as a home")
	}
}

func TestCMSLinkedVolumeParentBoundary(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"disk/home/bob/site/public_html/wp-config.php": "",
	})
	wpDiscoverySymlink(t, "disk", filepath.Join(base, "storage"))
	volume := filepath.Join(base, "storage/home")
	home := filepath.Join(volume, "alice")
	wpDiscoverySymlink(t, "bob/site", home)
	withAccountHomeRoots(t, volume)
	withMockOS(t, realOS{})
	ctx, gaps := withCoveragePathCollector(ContextWithAccountScope(t.Context(), "alice"))
	if got := wpInstalls(ctx, "db_content"); len(got) != 0 || !gaps.unreadSites("db_content")[home] {
		t.Errorf("found %v with gaps %v, want an unread account", got, gaps.unreadSites("db_content"))
	}
}

func TestCMSHomeParentMustProtectTenantDirectory(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"home/index.html":                      "",
		"disk/moved/public_html/wp-config.php": "",
	})
	volume := filepath.Join(base, "home")
	home := filepath.Join(volume, "alice")
	wpDiscoverySymlink(t, "../disk/moved", home)
	withAccountHomeRoots(t, volume)
	withMockOS(t, realOS{})
	// The hosting user owns the directory, even in an unprivileged test.
	trusted := fileOwnerTrusted
	fileOwnerTrusted = func(info os.FileInfo) bool { return info.Name() != "moved" && trusted(info) }
	t.Cleanup(func() { fileOwnerTrusted = trusted })
	if got := wpInstalls(t.Context(), "db_content"); len(got) != 1 || got[0].Account != "alice" {
		t.Fatalf("ordinary moved home found %v, want Alice's site", got)
	}
	// The sticky bit still lets the owner replace their own directory.
	if err := os.Chmod(filepath.Join(base, "disk"), os.ModeSticky|0o777); err != nil { // #nosec G302 -- simulate a shared temporary folder.
		t.Fatal(err)
	}
	ctx, gaps := withCoveragePathCollector(t.Context())
	if got := wpInstalls(ctx, "db_content"); len(got) != 0 || !gaps.unreadSites("db_content")[home] {
		t.Errorf("found %v with gaps %v, want an unread account", got, gaps.unreadSites("db_content"))
	}
}

// Without a link there is no route to protect. The scan reads the homes
// where they are, whoever may write to the directory above them.
func TestCMSOpenVolumeWithoutLinksIsRead(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    os.FileMode
		foreign string
	}{
		{"group can write", 0o775, "alice"},
		{"anyone can write", 0o777, "alice"},
		{"owned by another user", 0o755, "home"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := writeConfigTree(t, map[string]string{
				"home/alice/public_html/wp-config.php":     "",
				"home/alice/public_html/configuration.php": largeSiteJoomla,
				"disk/moved/public_html/wp-config.php":     "",
			})
			volume := filepath.Join(base, "home")
			if err := os.Chmod(volume, tc.mode); err != nil {
				t.Fatal(err)
			}
			withAccountHomeRoots(t, volume)
			withMockOS(t, realOS{})
			trusted := fileOwnerTrusted
			fileOwnerTrusted = func(info os.FileInfo) bool { return info.Name() != tc.foreign && trusted(info) }
			t.Cleanup(func() { fileOwnerTrusted = trusted })
			ctx, gaps := withCoveragePathCollector(t.Context())
			want := filepath.Join(volume, "alice/public_html/wp-config.php")
			if got := wpInstalls(ctx, "db_content"); len(got) != 1 || got[0].ConfigPath != want || len(gaps.unreadSites("db_content")) != 0 {
				t.Errorf("found %v with gaps %v, want Alice's site", got, gaps.unreadSites("db_content"))
			}
			if got, ok := joomlaVerifyInstalls(t.Context(), "alice"); !ok || len(got) != 1 {
				t.Errorf("re-check returned %d installs, ok=%t", len(got), ok)
			}
			// Someone else could have moved a link here.
			linked := filepath.Join(volume, "linked")
			wpDiscoverySymlink(t, "../disk/moved", linked)
			withMockOS(t, &mockOS{lstat: os.Lstat, readlink: func(path string) (string, error) {
				t.Errorf("read a link in an open volume: %s", path)
				return os.Readlink(path)
			}})
			if got, err := resolveAccountHome(linked); !errors.Is(err, os.ErrInvalid) {
				t.Errorf("link in an open volume resolved to %q, %v, want refusal", got, err)
			}
		})
	}
}

// A link in the volume still counts when the walk reaches the home.
func TestCMSLinkedVolumeRequiresProtectedHome(t *testing.T) {
	base := writeConfigTree(t, map[string]string{"disk/alice/public_html/wp-config.php": ""})
	volume := filepath.Join(base, "home")
	disk := filepath.Join(base, "disk")
	home := filepath.Join(volume, "alice")
	wpDiscoverySymlink(t, "disk", volume)
	withAccountHomeRoots(t, volume)
	withMockOS(t, realOS{})
	trusted := fileOwnerTrusted
	fileOwnerTrusted = func(info os.FileInfo) bool { return info.Name() != "alice" && trusted(info) }
	t.Cleanup(func() { fileOwnerTrusted = trusted })
	if got, err := resolveAccountHome(home); err != nil || got != filepath.Join(disk, "alice") {
		t.Fatalf("protected home resolved to %q, %v", got, err)
	}
	for _, mode := range []os.FileMode{0o775, os.ModeSticky | 0o777} {
		if err := os.Chmod(disk, mode); err != nil {
			t.Fatal(err)
		}
		// The sticky bit protects the operator's entries, but Alice
		// can still replace her directory inside the linked volume.
		got, err := resolveAccountHome(volume)
		if mode&os.ModeSticky != 0 {
			if err != nil || got != disk {
				t.Fatalf("sticky volume resolved to %q, %v, want %s", got, err, disk)
			}
		} else if !errors.Is(err, os.ErrInvalid) {
			t.Errorf("link to a group-writable volume resolved to %q, %v, want refusal", got, err)
		}
		if got, err = resolveAccountHome(home); !errors.Is(err, os.ErrInvalid) {
			t.Errorf("home in linked volume with mode %v resolved to %q, %v, want refusal", mode, got, err)
		}
	}
}

// A writable parent lets the entry change between the last lookup and
// the open. Even a link back to the same directory needs a protected route.
func TestCMSHomeChangedBeforeOpen(t *testing.T) {
	for _, entry := range []string{"home", "home/alice"} {
		t.Run(entry, func(t *testing.T) {
			base := writeConfigTree(t, map[string]string{"home/alice/public_html/wp-config.php": ""})
			volume := filepath.Join(base, "home")
			home := filepath.Join(volume, "alice")
			replace := filepath.Join(base, entry)
			if err := os.Chmod(filepath.Dir(replace), 0o777); err != nil { // #nosec G302 -- model a writable parent in the test tree.
				t.Fatal(err)
			}
			withAccountHomeRoots(t, volume)
			changed := false
			withMockOS(t, &mockOS{readlink: os.Readlink, open: os.Open, lstat: func(path string) (os.FileInfo, error) {
				info, err := os.Lstat(path)
				if err == nil && path == home && !changed {
					if renameErr := os.Rename(replace, replace+".old"); renameErr != nil {
						t.Fatal(renameErr)
					}
					wpDiscoverySymlink(t, filepath.Base(replace)+".old", replace)
					changed = true
				}
				return info, err
			}})
			_, site, err := resolveCMSSite(home, "public_html")
			if !changed {
				t.Fatal("home lookup did not run")
			}
			if err == nil || errors.Is(err, errWPDocrootMissing) || errors.Is(err, errCMSNotDirectory) {
				t.Errorf("changed route resolved to %q, %v, want an unread site", site, err)
			}
		})
	}
}

func TestCMSRecheckEmptyHomeAlias(t *testing.T) {
	base := writeConfigTree(t, map[string]string{"alice/public_html/configuration.php": largeSiteJoomla})
	home := filepath.Join(base, "alice")
	wpDiscoverySymlink(t, ".", filepath.Join(home, "current"))
	withAccountHomeRoots(t, base)
	withMockOS(t, realOS{})
	if got, ok := joomlaVerifyInstalls(t.Context(), "alice"); !ok || len(got) != 1 {
		t.Errorf("re-check with an empty alias returned %d installs, ok=%t", len(got), ok)
	}
	writeCMSVerifyFiles(t, home, map[string]string{"configuration.php": largeSiteJoomla}, nil)
	if _, ok := joomlaVerifyInstalls(t.Context(), "alice"); ok {
		t.Error("re-check ignored the unread marker at the alias")
	}
}

func TestCMSConfigRechecksLinkBoundary(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"alice/live/configuration.php": largeSiteJoomla,
		"bob/index.html":               "",
	})
	withAccountHomeRoots(t, base)
	withMockOS(t, realOS{})
	link := filepath.Join(base, "alice/current")
	next := filepath.Join(base, "alice/next")
	wpDiscoverySymlink(t, "live", link)
	wpDiscoverySymlink(t, "../alice/live", filepath.Join(base, "bob/redirect"))
	wpDiscoverySymlink(t, "../bob/redirect", next)
	path := filepath.Join(link, "configuration.php")
	dir, err := cmsConfigFolder(path)
	if err != nil {
		t.Fatal(err)
	}
	// The inode still matches after the switch. The route no longer does.
	changed := false
	data, err := readCMSConfigIn(t.Context(), dir, path, func(_ os.FileInfo) error {
		if renameErr := os.Rename(next, link); renameErr != nil {
			t.Fatal(renameErr)
		}
		changed = true
		return nil
	})
	if !changed || data != nil || !errors.Is(err, errFileChanged) {
		t.Errorf("changed=%t read %d bytes err=%v, want the replaced link rejected", changed, len(data), err)
	}
}

func TestCMSAbsentPanelRootRechecksLinkBoundary(t *testing.T) {
	base := writeConfigTree(t, map[string]string{
		"alice/sites/deep/index.html": "",
		"bob/index.html":              "",
	})
	missing := filepath.Join(base, "alice/sites/deep/missing")
	withCMSPanelRoot(t, base, missing)
	ctx, gaps := withCoveragePathCollector(withWPInstallCache(t.Context()))
	if index := lookupCMSInventory(ctx, ""); !slices.Equal(index.missing, []string{missing}) {
		t.Fatalf("absent panel roots = %v, want %s", index.missing, missing)
	}
	wpDiscoverySymlink(t, "../../../bob/absent", missing)
	if got := wpInstalls(ctx, "db_content"); len(got) != 0 || !gaps.unreadSites("db_content")[missing] {
		t.Errorf("found %v with gaps %v, want the changed panel root held", got, gaps.unreadSites("db_content"))
	}
}

// Each unread directory fans out to all of its aliases in the verification
// cache. A run of broken links must not repeat the same account gap for each.
func TestCMSRepeatedLinksShareCoverage(t *testing.T) {
	base := writeConfigTree(t, map[string]string{"bob/live/wp-config.php": ""})
	home := filepath.Join(base, "bob")
	alias := filepath.Join(base, "alice")
	wpDiscoverySymlink(t, "bob", alias)
	wpDiscoverySymlink(t, "live", filepath.Join(home, "public_html"))
	for _, name := range []string{"one", "two"} {
		wpDiscoverySymlink(t, name, filepath.Join(home, name))
	}
	withAccountHomeRoots(t, base)
	withMockOS(t, realOS{})
	d := lookupWPInstalls(t.Context(), "")
	if len(d.installs) != 2 || d.incomplete {
		t.Fatalf("found %d installs, incomplete=%t, want both account names", len(d.installs), d.incomplete)
	}
	slices.Sort(d.unread)
	want := []string{alias, alias + "/one", alias + "/two", home, home + "/one", home + "/two"}
	if !slices.Equal(d.unread, want) {
		t.Errorf("unread %v, want one gap for each of %v", d.unread, want)
	}
	for root, expected := range map[string][]string{
		home + "/live":  {alias + "/live", alias + "/public_html", home + "/public_html"},
		alias + "/live": {alias + "/public_html"},
	} {
		names := d.aliases[root]
		slices.Sort(names)
		if !slices.Equal(names, expected) {
			t.Errorf("aliases for %s = %v, want %v", root, names, expected)
		}
	}
}
