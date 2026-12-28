package checks

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

func TestReadCMSConfigRejectsSwitchedFolder(t *testing.T) {
	// A negative lookup can select a legacy configuration, so it needs
	// the same guarantee as a successful read.
	for _, name := range []string{"present", "missing", "moved"} {
		t.Run(name, func(t *testing.T) {
			root := writeConfigTree(t, map[string]string{
				"alice/old/present": "old",
				"alice/new/present": "new",
				"alice/new/missing": "new",
			})
			withAccountHomeRoots(t, root)
			current := filepath.Join(root, "alice/current")
			if err := os.Symlink("old", current); err != nil {
				t.Fatal(err)
			}
			old := filepath.Join(root, "alice/old")
			switched := false
			withMockOS(t, &mockOS{stat: os.Stat, open: func(path string) (*os.File, error) {
				if name == "moved" && path == old {
					if err := os.Rename(old, old+".previous"); err != nil {
						t.Fatal(err)
					}
					switched = true
				} else if path == filepath.Join(old, name) {
					if err := os.Remove(current); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink("new", current); err != nil {
						t.Fatal(err)
					}
					switched = true
				}
				return os.Open(path)
			}})
			data, err := readCMSConfig(t.Context(), filepath.Join(current, name))
			if !switched {
				t.Fatal("folder did not switch during the read")
			}
			if !errors.Is(err, errFileChanged) || data != nil {
				t.Errorf("switched folder returned %d bytes and %v, want a changed file error", len(data), err)
			}
		})
	}
}

func TestCMSConfigRefusalOnlyMarksLinkedSiteUnread(t *testing.T) {
	root := writeConfigTree(t, map[string]string{
		"alice/placeholder":                  "",
		"bob/site/configuration.php":         canonicalJConfigBody("jos_"),
		"bob/site/app/etc/local.xml":         canonicalM1XML(),
		"bob/site/config.php":                canonicalOpenCartConfig(),
		"bob/site/admin/config.php":          canonicalOpenCartConfig(),
		"bob/site/config/defines.inc.php":    prestashopDefinesPHP(),
		"bob/site/app/config/parameters.php": prestashopParametersPHP("ps_"),
		// If a marker probe reads these files it will report "not a CMS"
		// instead of preserving the unread site's findings.
		// Keep the target beyond normal discovery so only the link reaches it.
		"bob/site/deep/foreign/other/configuration.php":      "<?php",
		"bob/site/deep/foreign/other/config.php":             "<?php",
		"bob/site/deep/foreign/other/config/defines.inc.php": "<?php",
		"bob/site/deep/foreign/other/app/etc/local.xml":      canonicalM1XML(),
	})
	withAccountHomeRoots(t, root)
	site, linked := filepath.Join(root, "bob/site"), filepath.Join(root, "alice/site")
	if err := os.Symlink(filepath.Join(site, "deep/foreign/other"), linked); err != nil {
		t.Fatal(err)
	}
	for owner, check := range map[string]CheckFunc{
		"db_content_joomla":   CheckJoomlaContent,
		"db_content_magento":  CheckMagentoContent,
		"db_content_opencart": CheckOpenCartContent,
		prestashopOwner:       CheckPrestaShopContent,
	} {
		t.Run(owner, func(t *testing.T) {
			previous := runMySQLQuery
			t.Cleanup(func() { runMySQLQuery = previous })
			queried := map[string]bool{}
			runMySQLQuery = func(creds wpDBCreds, _ string) []string {
				dir, _ := creds.queryCtx.Value(scannedSiteKey{}).(string)
				queried[dir] = true
				return nil
			}
			ctx, whole := withIncompleteCheckCollector(t.Context())
			ctx, paths := withCoveragePathCollector(ctx)
			check(ctx, &config.Config{}, nil)
			if !maps.Equal(queried, map[string]bool{site: true}) {
				t.Errorf("queried sites = %v, want only %s", queried, site)
			}
			if got := paths.unreadSites(owner); whole.contains(owner) || !maps.Equal(got, map[string]bool{linked: true}) {
				t.Errorf("whole check incomplete = %t, unread sites = %v, want only %s", whole.contains(owner), got, linked)
			}
		})
	}
}

func TestWPMyISAMConfigRefusalAfterDiscovery(t *testing.T) {
	root := writeConfigTree(t, map[string]string{
		"alice/site/wp-config.php": wpConfigFor("alice_wp", "localhost", "wp_"),
		"bob/site/wp-config.php":   wpConfigFor("bob_wp", "localhost", "wp_"),
	})
	withAccountHomeRoots(t, root)
	ctx, whole := withIncompleteCheckCollector(withWPInstallCache(t.Context()))
	ctx, paths := withCoveragePathCollector(ctx)
	if got := len(wpInstalls(ctx, "")); got != 2 {
		t.Fatalf("found %d installs, want two", got)
	}
	site, linked := filepath.Join(root, "bob/site"), filepath.Join(root, "alice/site")
	if err := os.Rename(linked, linked+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(site, linked); err != nil {
		t.Fatal(err)
	}
	withMyISAMTables(t, "bob_wp\twp_posts\t8192")
	findings := CheckWPMyISAM(ctx, &config.Config{}, nil)
	if len(findings) != 1 || findings[0].CoverageScope != state.SiteScopes(site) {
		t.Error("expected a MyISAM finding for the readable site alone")
	}
	const owner = "perf_wp_myisam"
	if got := paths.unreadSites(owner); whole.contains(owner) || !maps.Equal(got, map[string]bool{linked: true}) {
		t.Errorf("whole check incomplete = %t, unread sites = %v, want only %s", whole.contains(owner), got, linked)
	}
}
