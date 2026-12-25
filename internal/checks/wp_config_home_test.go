package checks

import (
	"os"
	"path/filepath"
	"testing"
)

// The account can replace a folder with a link after CSM found the site. The
// configuration of another account would then hand over a working login.
func TestWPConfigStaysInsideTheAccount(t *testing.T) {
	base := t.TempDir()
	home, data := filepath.Join(base, "home"), filepath.Join(base, "data")
	withAccountHomeRoots(t, home)
	for dir, db := range map[string]string{
		filepath.Join(home, "bob", "public_html"):   "bob_wp",
		filepath.Join(home, "alice", "public_html"): "alice_wp",
		filepath.Join(data, "carol", "public_html"): "carol_wp",
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "wp-config.php"), []byte(ownerTestConfig(db, "user")), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		filepath.Join(home, "alice", "stolen"): filepath.Join(home, "bob", "public_html"),
		filepath.Join(home, "alice", "own"):    filepath.Join(home, "alice", "public_html"),
		filepath.Join(home, "carol"):           filepath.Join(data, "carol"),
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string]string{
		"bob/public_html":   "bob_wp",
		"alice/public_html": "alice_wp",
		"alice/own":         "alice_wp",
		"carol/public_html": "carol_wp",
		"alice/stolen":      "",
	} {
		creds, complete := parseWPConfigChecked(filepath.Join(home, path, "wp-config.php"))
		if creds.dbName != want || complete != (want != "") {
			t.Errorf("%s: database %q, complete %t, want %q", path, creds.dbName, complete, want)
		}
	}
}

func TestWPConfigFolderAppearsAfterBootstrapLookup(t *testing.T) {
	root := writeConfigTree(t, map[string]string{
		"alice/placeholder":      "",
		"bob/site/wp-config.php": databaseCoverageConfig("bob_wp"),
	})
	withAccountHomeRoots(t, root)
	site := filepath.Join(root, "alice", "site")
	o := &changingConfigOS{target: filepath.Join(site, "wp-settings.php"), change: func() {
		if err := os.Symlink(filepath.Join(root, "bob", "site"), site); err != nil {
			t.Fatal(err)
		}
	}}
	withMockOS(t, o)
	got, err := readWPConfigCreds(filepath.Join(site, "wp-config.php"))
	if o.change != nil {
		t.Fatal("bootstrap lookup did not run")
	}
	if err == nil || got != (wpDBCreds{}) {
		t.Error("accepted a configuration from a folder that was missing at the first lookup")
	}
}

func TestCMSConfigAccountBoundary(t *testing.T) {
	root := writeConfigTree(t, map[string]string{
		"first/alice/wp-config.php":                   databaseCoverageConfig("alice_wp"),
		"second/alice/site/wp-config.php":             databaseCoverageConfig("other_wp"),
		"second/alice/site/config.php":                "<?php define('DB_DATABASE','other_wp');",
		"second/alice/site/config/defines.inc.php":    "<?php define('_PS_ROOT_DIR_', '/');",
		"second/alice/site/app/config/parameters.php": "<?php return array('parameters' => array('database_name' => 'other_ps', 'database_user' => 'u', 'database_prefix' => 'ps_'));",
		"second/bob/site/wp-config.php":               databaseCoverageConfig("bob_wp"),
		"plain/site/wp-config.php":                    databaseCoverageConfig("plain_wp"),
	})
	withAccountHomeRoots(t, filepath.Join(root, "first"), filepath.Join(root, "second"))
	t.Chdir(root)
	for link, target := range map[string]string{
		"first/alice/current": ".",
		"first/alice/other":   "../../second/alice/site",
		"second/bob/current":  "site",
		"plain/current":       "site",
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	for folder, want := range map[string]string{
		"first/alice":         "alice_wp",
		"first/alice/current": "alice_wp",
		"second/bob/current":  "bob_wp",
		"plain/current":       "plain_wp",
	} {
		for _, path := range []string{folder, filepath.Join(root, folder)} {
			got, err := readWPConfigCreds(filepath.Join(path, "wp-config.php"))
			if err != nil || got.dbName != want {
				t.Errorf("%s: database %q, want %q, error %v", path, got.dbName, want, err)
			}
		}
	}
	if presta, _, err := readPrestaShopCreds(t.Context(), "second/alice/site"); err != nil || presta.dbName != "other_ps" {
		t.Errorf("PrestaShop in its own home: database %q, error %v", presta.dbName, err)
	}
	for _, site := range []string{"first/alice/other", filepath.Join(root, "first/alice/other")} {
		got, err := readWPConfigCreds(filepath.Join(site, "wp-config.php"))
		if err == nil || got != (wpDBCreds{}) || tenantReadFailed(err) {
			t.Errorf("%s: expected a site-local refusal for WordPress, got %v", site, err)
		}
		shop, err := parseOpenCartConfig(t.Context(), filepath.Join(site, "config.php"))
		if err == nil || shop.dbName != "" {
			t.Errorf("%s: accepted an OpenCart configuration from another home", site)
		}
		if presta, _, err := readPrestaShopCreds(t.Context(), site); err == nil || presta.dbName != "" {
			t.Errorf("%s: accepted a PrestaShop configuration from another home", site)
		}
	}
}
