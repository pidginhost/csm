package checks

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/phpshield"
)

// shieldPreludeSite lays out a WordPress site under a temporary account root
// and returns the site directory.
func shieldPreludeSite(t *testing.T, account string) (root, site string) {
	t.Helper()
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root = filepath.Join(tmp, "home")
	t.Cleanup(SetAccountHomeRootsForTest([]string{root}))
	site = filepath.Join(root, account, "public_html")
	if err := os.MkdirAll(filepath.Join(site, "wp-content", "plugins"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root, site
}

func writeShieldPreludeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("<?php\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestChainablePrelude(t *testing.T) {
	root, site := shieldPreludeSite(t, "alice")
	override := filepath.Join(site, ".user.ini")
	htaccess := filepath.Join(site, ".htaccess")
	other := filepath.Join(root, "bob", "public_html")

	wordfence := filepath.Join(site, "wordfence-waf.php")
	writeShieldPreludeFile(t, wordfence)
	writeShieldPreludeFile(t, filepath.Join(site, "wp-content", "plugins", "wordfence", "waf", "bootstrap.php"))

	bare := filepath.Join(site, "sub", "wordfence-waf.php")
	writeShieldPreludeFile(t, bare)

	foreign := filepath.Join(other, "wordfence-waf.php")
	writeShieldPreludeFile(t, foreign)
	writeShieldPreludeFile(t, filepath.Join(other, "wp-content", "plugins", "wordfence", "waf", "bootstrap.php"))

	malcare := filepath.Join(site, "malcare-waf.php")
	writeShieldPreludeFile(t, malcare)
	if err := os.MkdirAll(filepath.Join(site, "wp-content", "plugins", "malcare-security"), 0o755); err != nil {
		t.Fatal(err)
	}
	ninja := filepath.Join(site, "wp-content", "nfwlog", "ninjafirewall.php")
	writeShieldPreludeFile(t, ninja)
	if err := os.MkdirAll(filepath.Join(site, "wp-content", "plugins", "ninjafirewall"), 0o755); err != nil {
		t.Fatal(err)
	}
	rsssl := filepath.Join(site, "wp-content", "advanced-headers.php")
	writeShieldPreludeFile(t, rsssl)

	// A directory inside alice's site that links into bob's: the path reads
	// as alice's but the file is bob's.
	if err := os.Symlink(other, filepath.Join(site, "x")); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(site, "x", "wordfence-waf.php")

	_, bareSite := shieldPreludeSiteNoPlugins(t, root, "carol")
	bareMalcare := filepath.Join(bareSite, "malcare-waf.php")
	writeShieldPreludeFile(t, bareMalcare)
	bareNinja := filepath.Join(bareSite, "wp-content", "nfwlog", "ninjafirewall.php")
	writeShieldPreludeFile(t, bareNinja)

	cases := []struct {
		name, override, target string
		want                   bool
	}{
		{"wordfence installed", override, wordfence, true},
		{"wordfence quoted", override, "'" + wordfence + "'", true},
		{"wordfence name without plugin", override, bare, false},
		{"wordfence in another account", override, foreign, false},
		{"wordfence behind a symlinked directory", override, linked, false},
		{"relative target", override, "wordfence-waf.php", false},
		{"dot segments", override, site + "/sub/../wordfence-waf.php", false},
		{"none", override, "none", false},
		{"empty", override, "", false},
		{"shield itself", override, phpshield.ScriptPath, false},
		{"malcare installed", override, malcare, true},
		{"malcare name without plugin", filepath.Join(bareSite, ".user.ini"), bareMalcare, false},
		{"ninjafirewall installed", htaccess, ninja, true},
		{"ninjafirewall name without plugin", filepath.Join(bareSite, ".htaccess"), bareNinja, false},
		{"rsssl bound", htaccess, rsssl, true},
		{"rsssl bound to another site", filepath.Join(other, ".htaccess"), rsssl, false},
		{"sucuri is not chained", override, filepath.Join(site, "sucuri-firewall.php"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ChainablePrelude(tc.override, tc.target)
			if ok != tc.want {
				t.Fatalf("ChainablePrelude(%q, %q) ok = %v, want %v", tc.override, tc.target, ok, tc.want)
			}
			if ok && got != filepath.Clean(trimINIQuotes(tc.target)) {
				t.Fatalf("prelude = %q", got)
			}
		})
	}
}

func shieldPreludeSiteNoPlugins(t *testing.T, root, account string) (string, string) {
	t.Helper()
	site := filepath.Join(root, account, "public_html")
	if err := os.MkdirAll(filepath.Join(site, "wp-content", "plugins"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root, site
}

func trimINIQuotes(s string) string {
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}
