package checks

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
)

func TestFindShieldOverrides(t *testing.T) {
	cases := []struct {
		name, base, body string
		targets          []string
		cleared          []bool
	}{
		{"htaccess path", ".htaccess", "php_value auto_prepend_file /home/a/x.php\n", []string{"/home/a/x.php"}, []bool{false}},
		{"htaccess admin none", ".htaccess", "php_admin_value auto_prepend_file \"none\"\n", []string{"none"}, []bool{true}},
		{"htaccess empty", ".htaccess", "  php_value auto_prepend_file ''\n", []string{""}, []bool{true}},
		{"htaccess continuation", ".htaccess", "php_value auto_prepend_file \\\n none\n", []string{"none"}, []bool{true}},
		{"htaccess shield itself", ".htaccess", "php_value auto_prepend_file " + phpshield.ScriptPath + "\n", nil, nil},
		{"htaccess marked", ".htaccess", "# csm-shield-off: php_value auto_prepend_file none\n", nil, nil},
		{"htaccess append", ".htaccess", "php_value auto_append_file /home/a/x.php\n", nil, nil},
		{"ini quoted", ".user.ini", "auto_prepend_file = '/home/a/wordfence-waf.php'\n", []string{"/home/a/wordfence-waf.php"}, []bool{false}},
		{"ini empty", ".user.ini", "auto_prepend_file=\n", []string{""}, []bool{true}},
		{"ini none with comment", ".user.ini", "auto_prepend_file = none ; off\n", []string{"none"}, []bool{true}},
		{"ini upper case", ".user.ini", "AUTO_PREPEND_FILE = \"/x.php\"\n", []string{"/x.php"}, []bool{false}},
		{"ini commented", ".user.ini", "; auto_prepend_file = /x.php\n", nil, nil},
		{"ini marked", ".user.ini", "; csm-shield-off: auto_prepend_file = /x.php\n", nil, nil},
		{"other file", "php.ini", "auto_prepend_file = /x.php\n", nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := FindShieldOverrides(filepath.Join("/home/a/public_html", tc.base), []byte(tc.body))
			var targets []string
			var cleared []bool
			for _, o := range got {
				targets = append(targets, o.Target)
				cleared = append(cleared, o.Cleared)
			}
			if !slices.Equal(targets, tc.targets) || !slices.Equal(cleared, tc.cleared) {
				t.Fatalf("targets %q cleared %v, want %q %v", targets, cleared, tc.targets, tc.cleared)
			}
		})
	}
}

// shieldOverrideSite is a WordPress site with Wordfence installed, inside the
// roots the pinned rewrite and the account checks accept.
func shieldOverrideSite(t *testing.T) (site, wordfence string) {
	t.Helper()
	root, site := shieldPreludeSite(t, "alice")
	prevRoots, prevBackup := fixHtaccessAllowedRoots, htaccessBackupDirRoot
	t.Cleanup(func() { fixHtaccessAllowedRoots, htaccessBackupDirRoot = prevRoots, prevBackup })
	fixHtaccessAllowedRoots = []string{root}
	htaccessBackupDirRoot = filepath.Join(t.TempDir(), "pre_clean")
	wordfence = filepath.Join(site, "wordfence-waf.php")
	writeShieldPreludeFile(t, wordfence)
	writeShieldPreludeFile(t, filepath.Join(site, "wp-content", "plugins", "wordfence", "waf", "bootstrap.php"))
	return site, wordfence
}

func TestNeutralizeShieldOverrides(t *testing.T) {
	site, wordfence := shieldOverrideSite(t)
	ini := filepath.Join(site, ".user.ini")
	body := "; Wordfence WAF\nauto_prepend_file = '" + wordfence + "'\n; END Wordfence WAF\nmemory_limit = 256M\n"
	if err := os.WriteFile(ini, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
	var chained []phpshield.PreludeEntry
	res := NeutralizeShieldOverrides(ini, false, func(_ string, e []phpshield.PreludeEntry) error { chained = e; return nil })
	if !res.Success {
		t.Fatalf("neutralize: %+v", res)
	}
	want := strings.Replace(body, "auto_prepend_file", "; csm-shield-off: auto_prepend_file", 1)
	if got, _ := os.ReadFile(ini); string(got) != want {
		t.Fatalf("file = %q, want %q", got, want)
	}
	info, err := os.Stat(wordfence)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(chained, []phpshield.PreludeEntry{{FileID: phpshield.PreludeFileID(info), Dir: site, Prelude: wordfence, Kind: phpshield.PreludeKindUserINI}}) {
		t.Fatalf("chained = %+v", chained)
	}
	if info, err := os.Stat(ini); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %v, %v", info.Mode(), err)
	}

	// A second run finds nothing to change and writes nothing.
	called := false
	res = NeutralizeShieldOverrides(ini, false, func(string, []phpshield.PreludeEntry) error { called = true; return nil })
	if got, _ := os.ReadFile(ini); !res.Success || called || string(got) != want {
		t.Fatalf("second run changed the file or chained: %+v called=%v %q", res, called, got)
	}

	ht := filepath.Join(site, ".htaccess")
	htBody := "RewriteEngine On\nphp_value auto_prepend_file \\\n none\n"
	if err := os.WriteFile(ht, []byte(htBody), 0o644); err != nil {
		t.Fatal(err)
	}
	res = NeutralizeShieldOverrides(ht, false, func(_ string, e []phpshield.PreludeEntry) error {
		if len(e) != 0 {
			t.Errorf("cleared value chained %+v", e)
		}
		return nil
	})
	wantHT := "RewriteEngine On\n# csm-shield-off: php_value auto_prepend_file \\\n# csm-shield-off:  none\n"
	if got, _ := os.ReadFile(ht); !res.Success || string(got) != wantHT {
		t.Fatalf("htaccess = %q (%+v), want %q", got, res, wantHT)
	}
}

func TestNeutralizeShieldOverridesRefuses(t *testing.T) {
	site, _ := shieldOverrideSite(t)
	ini := filepath.Join(site, ".user.ini")
	body := "auto_prepend_file = none\n"
	if err := os.WriteFile(ini, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	res := NeutralizeShieldOverrides(ini, false, func(string, []phpshield.PreludeEntry) error { return os.ErrPermission })
	if got, _ := os.ReadFile(ini); res.Success || string(got) != body {
		t.Fatalf("failed chain write still rewrote the file: %+v %q", res, got)
	}

	other := filepath.Join(site, "elsewhere.ini")
	if err := os.WriteFile(other, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(site, "sub", ".user.ini")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	res = NeutralizeShieldOverrides(link, false, func(string, []phpshield.PreludeEntry) error { return nil })
	if got, _ := os.ReadFile(other); res.Success || string(got) != body {
		t.Fatalf("rewrote through a symlink: %+v %q", res, got)
	}
}

func TestShieldOverrideFindingsSeverity(t *testing.T) {
	site, wordfence := shieldOverrideSite(t)
	ini := filepath.Join(site, ".user.ini")
	cases := []struct {
		name, body string
		want       alert.Severity
	}{
		{"chained plugin", "auto_prepend_file = '" + wordfence + "'\n", alert.Warning},
		{"unknown target", "auto_prepend_file = " + filepath.Join(site, "x.php") + "\n", alert.High},
		{"cleared", "auto_prepend_file = none\n", alert.High},
		{"chained and cleared", "auto_prepend_file = '" + wordfence + "'\nauto_prepend_file = none\n", alert.High},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ShieldOverrideFindings(ini, []byte(tc.body))
			if len(got) != 1 || got[0].Check != "php_shield_override" || got[0].Severity != tc.want || got[0].FilePath != ini {
				t.Fatalf("findings = %+v", got)
			}
			if got[0].SourceIP != "" {
				t.Fatalf("override finding carries an address: %q", got[0].SourceIP)
			}
		})
	}
	if got := ShieldOverrideFindings(ini, []byte("memory_limit = 1G\n")); got != nil {
		t.Fatalf("finding without an override: %+v", got)
	}
}

func TestShieldOverrideFindingsAttributeByPath(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	findings := ShieldOverrideFindings("/home/alice/public_html/.user.ini", []byte("auto_prepend_file = none\n"))
	seen := expectAttributed(t, findings, "alice")
	requireChecks(t, seen, "php_shield_override")
}

func TestCheckPHPConfigChangesReportsShieldOverride(t *testing.T) {
	ctx := ContextWithAccountScope(context.Background(), "victim")
	withMockOS(t, phpIniFS(map[string]string{
		"/home/victim/public_html/.user.ini":    "auto_prepend_file = none\n",
		"/home/victim/public_html/blog/php.ini": "auto_prepend_file = none\n",
	}))
	if got := countByCheck(CheckPHPConfigChanges(ctx, &config.Config{}, newPHPConfigStore(t)), "php_shield_override"); got != 0 {
		t.Fatalf("php_shield_override without the Shield = %d, want 0", got)
	}
	cfg := &config.Config{}
	cfg.PHPShield.Enabled = true
	findings := CheckPHPConfigChanges(ctx, cfg, newPHPConfigStore(t))
	if got := countByCheck(findings, "php_shield_override"); got != 1 {
		t.Fatalf("php_shield_override = %d, want 1 (the .user.ini only): %+v", got, findings)
	}
}

// The scheduled .htaccess walk reports the override only while the Shield
// is on, and the cleaner never removes the line.
func TestScanHtaccessReportsShieldOverride(t *testing.T) {
	site, _ := shieldOverrideSite(t)
	if err := os.WriteFile(filepath.Join(site, ".htaccess"), []byte("php_value auto_prepend_file none\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		cfg := &config.Config{}
		cfg.PHPShield.Enabled = enabled
		var findings []alert.Finding
		scanHtaccess(context.Background(), site, 2, htaccessSuspiciousPatterns, htaccessSafePatterns, cfg, &findings)
		want := 0
		if enabled {
			want = 1
		}
		if got := countByCheck(findings, "php_shield_override"); got != want {
			t.Fatalf("Shield %v: php_shield_override = %d, want %d: %+v", enabled, got, want, findings)
		}
	}
	if findings, ranges := AuditHtaccessContent(filepath.Join(site, ".htaccess"), []byte("php_value auto_prepend_file none\n")); countByCheck(findings, "php_shield_override") != 0 || len(ranges) != 0 {
		t.Fatalf("shared audit reports or removes the override: %+v %+v", findings, ranges)
	}
}

func TestRestoreShieldOverrides(t *testing.T) {
	site, wordfence := shieldOverrideSite(t)
	ini := filepath.Join(site, ".user.ini")
	body := "; Wordfence WAF\nauto_prepend_file = '" + wordfence + "'\nmemory_limit = 256M\n"
	if err := os.WriteFile(ini, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
	var recorded string
	if res := NeutralizeShieldOverrides(ini, false, func(resolved string, _ []phpshield.PreludeEntry) error { recorded = resolved; return nil }); !res.Success {
		t.Fatalf("neutralize: %+v", res)
	}
	if recorded != ini {
		t.Fatalf("beforeWrite path = %q, want %q", recorded, ini)
	}
	// The customer edits another line while the Shield is on.
	neutral, _ := os.ReadFile(ini)
	edited := strings.Replace(string(neutral), "256M", "512M", 1)
	if err := os.WriteFile(ini, []byte(edited), 0o640); err != nil {
		t.Fatal(err)
	}

	n, err := RestoreShieldOverrides(ini)
	if err != nil || n != 1 {
		t.Fatalf("restore = %d, %v", n, err)
	}
	want := strings.Replace(body, "256M", "512M", 1)
	if got, _ := os.ReadFile(ini); string(got) != want {
		t.Fatalf("file = %q, want %q", got, want)
	}

	// Nothing left to restore: the file is left alone.
	info, _ := os.Stat(ini)
	if n, err := RestoreShieldOverrides(ini); err != nil || n != 0 {
		t.Fatalf("second restore = %d, %v", n, err)
	}
	if after, _ := os.Stat(ini); !after.ModTime().Equal(info.ModTime()) {
		t.Fatal("file without markers rewritten")
	}
}

// A multi-line .htaccess setting comes back line for line, and the marker of
// the other file kind is left alone.
func TestRestoreShieldOverridesHtaccess(t *testing.T) {
	site, _ := shieldOverrideSite(t)
	ht := filepath.Join(site, ".htaccess")
	body := "# csm-shield-off: php_value auto_prepend_file \\\n# csm-shield-off:   /tmp/x.php\n; csm-shield-off: kept\nRewriteEngine On\n"
	if err := os.WriteFile(ht, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := RestoreShieldOverrides(ht); err != nil || n != 2 {
		t.Fatalf("restore = %d, %v", n, err)
	}
	want := "php_value auto_prepend_file \\\n  /tmp/x.php\n; csm-shield-off: kept\nRewriteEngine On\n"
	if got, _ := os.ReadFile(ht); string(got) != want {
		t.Fatalf("file = %q, want %q", got, want)
	}
}

// A setting that loads anything but a recognised plugin is switched off for
// good: putting the Shield's lines back never re-arms it.
func TestNeutralizeBlocksUnknownPreludesForGood(t *testing.T) {
	site, wordfence := shieldOverrideSite(t)
	ht := filepath.Join(site, ".htaccess")
	body := "php_value auto_prepend_file '" + wordfence + "'\nphp_value auto_prepend_file /tmp/x.php\n"
	if err := os.WriteFile(ht, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := NeutralizeShieldOverrides(ht, false, func(string, []phpshield.PreludeEntry) error { return nil }); !res.Success {
		t.Fatalf("neutralize: %+v", res)
	}
	want := "# csm-shield-off: php_value auto_prepend_file '" + wordfence + "'\n# csm-shield-blocked: php_value auto_prepend_file /tmp/x.php\n"
	if got, _ := os.ReadFile(ht); string(got) != want {
		t.Fatalf("file = %q, want %q", got, want)
	}
	if n, err := RestoreShieldOverrides(ht); err != nil || n != 1 {
		t.Fatalf("restore = %d, %v", n, err)
	}
	want = "php_value auto_prepend_file '" + wordfence + "'\n# csm-shield-blocked: php_value auto_prepend_file /tmp/x.php\n"
	if got, _ := os.ReadFile(ht); string(got) != want {
		t.Fatalf("restored = %q, want %q", got, want)
	}
}

// keepChainable switches off only what the Shield cannot load in its place.
func TestNeutralizeKeepChainable(t *testing.T) {
	site, wordfence := shieldOverrideSite(t)
	ini := filepath.Join(site, ".user.ini")
	body := "auto_prepend_file = '" + wordfence + "'\nauto_prepend_file = /tmp/x.php\n"
	if err := os.WriteFile(ini, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	var chained []phpshield.PreludeEntry
	if res := NeutralizeShieldOverrides(ini, true, func(_ string, e []phpshield.PreludeEntry) error { chained = e; return nil }); !res.Success {
		t.Fatalf("neutralize: %+v", res)
	}
	want := "auto_prepend_file = '" + wordfence + "'\n; csm-shield-blocked: auto_prepend_file = /tmp/x.php\n"
	if got, _ := os.ReadFile(ini); string(got) != want || len(chained) != 0 {
		t.Fatalf("file = %q chained %+v, want %q", got, chained, want)
	}
}

// Apache with PHP-FPM passes a PHP_VALUE environment setting to PHP, which
// replaces the prepend value like php_value does.
func TestFindShieldOverridesPHPValueEnv(t *testing.T) {
	for body, want := range map[string]int{
		"SetEnv PHP_VALUE \"auto_prepend_file=none\"\n":                         1,
		"SetEnvIf Host . PHP_ADMIN_VALUE=auto_prepend_file=/tmp/x.php\n":        1,
		"RewriteRule .* - [E=PHP_VALUE:auto_prepend_file=/tmp/x.php]\n":         1,
		"SetEnv PHP_VALUE \"auto_prepend_file=" + phpshield.ScriptPath + "\"\n": 0,
		"SetEnv PHP_VALUE \"memory_limit=256M\"\n":                              0,
	} {
		got := FindShieldOverrides("/home/alice/public_html/.htaccess", []byte(body))
		if len(got) != want {
			t.Errorf("%q: overrides = %+v, want %d", body, got, want)
		}
		if want == 1 {
			if _, ok := ChainablePrelude("/home/alice/public_html/.htaccess", got[0].Target); ok || ShieldOverrideFindings("/home/alice/public_html/.htaccess", []byte(body))[0].Severity != alert.High {
				t.Errorf("%q: environment override not rated High", body)
			}
		}
	}
	if got := FindShieldOverrides("/home/alice/public_html/.user.ini", []byte("SetEnv PHP_VALUE auto_prepend_file=none\n")); len(got) != 0 {
		t.Errorf(".user.ini matched an Apache directive: %+v", got)
	}
}

func TestShieldPreservesApacheScopeAndOtherDirectives(t *testing.T) {
	site, plugin := shieldOverrideSite(t)
	ht := filepath.Join(site, ".htaccess")
	for _, tc := range []struct {
		body     string
		findings int
	}{
		{"SetEnv NOTE 'PHP_VALUE auto_prepend_file=none'\n", 0},
		{"RewriteRule .* /index.php [L,E=PHP_VALUE:auto_prepend_file=none]\n", 1},
		{"RewriteCond %{REQUEST_FILENAME} -f\nRewriteRule .* - [E=PHP_VALUE:auto_prepend_file=none]\nRewriteRule .* /index.php [L]\n", 1},
		{"<Files index.php>\nphp_value auto_prepend_file '" + plugin + "'\n</Files>\n", 1},
		{"<IfModule LiteSpeed>\n<Files index.php>\nphp_value auto_prepend_file '" + plugin + "'\n</Files>\n</IfModule>\n", 1},
	} {
		if got := ShieldOverrideFindings(ht, []byte(tc.body)); len(got) != tc.findings {
			t.Errorf("got %d findings for %q", len(got), tc.body)
		}
		if err := os.WriteFile(ht, []byte(tc.body), 0644); err != nil {
			t.Fatal(err)
		}
		res := NeutralizeShieldOverrides(ht, false, func(string, []phpshield.PreludeEntry) error { return nil })
		got, err := os.ReadFile(ht)
		if err != nil || !res.Success || string(got) != tc.body {
			t.Errorf("changed an unrelated or scoped directive: %q, %v, %+v", got, err, res)
		}
	}
}

func TestShieldScanRejectsAliasedConfig(t *testing.T) {
	site, _ := shieldOverrideSite(t)
	other := filepath.Join(t.TempDir(), "settings")
	if err := os.WriteFile(other, []byte("php_value auto_prepend_file none\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(site, ".htaccess")); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.PHPShield.Enabled = true
	var findings []alert.Finding
	scanHtaccess(context.Background(), site, 1, htaccessSuspiciousPatterns, htaccessSafePatterns, cfg, &findings)
	if got := countByCheck(findings, "php_shield_override"); got != 0 {
		t.Fatal("scheduled scan used aliased config")
	}
}

func TestShieldMultilineINI(t *testing.T) {
	site, _ := shieldOverrideSite(t)
	ini := filepath.Join(site, ".user.ini")
	prefix := "error_prepend_string = \"first line\nauto_prepend_file = none\nlast line\"\n"
	body := prefix + "auto_prepend_file = \"two\nlines\"\n"
	if got := FindShieldOverrides(ini, []byte(body)); len(got) != 1 || got[0].Line != 4 || got[0].Target != "two\nlines" {
		t.Errorf("settings = %+v", got)
	}
	if err := os.WriteFile(ini, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	res := NeutralizeShieldOverrides(ini, false, func(string, []phpshield.PreludeEntry) error { return nil })
	got, err := os.ReadFile(ini)
	want := prefix + shieldBlockedMarkerINI + "auto_prepend_file = \"two\n" + shieldBlockedMarkerINI + "lines\"\n"
	if err != nil || !res.Success || string(got) != want {
		t.Fatalf("rewrite = %q, %v, %+v", got, err, res)
	}
}

func TestShieldRefusesUnrestorableSize(t *testing.T) {
	site, _ := shieldOverrideSite(t)
	ini := filepath.Join(site, ".user.ini")
	body := "auto_prepend_file = none\n;"
	body += strings.Repeat("x", htaccessMaxFileBytes-len(body))
	if err := os.WriteFile(ini, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	res := NeutralizeShieldOverrides(ini, false, func(string, []phpshield.PreludeEntry) error { t.Error("published an unrestorable change"); return nil })
	if got, err := os.ReadFile(ini); err != nil || res.Success || string(got) != body {
		t.Fatal("rewrote a config past the restore limit")
	}
}

func useShieldLiteSpeed(t *testing.T) {
	t.Helper()
	server := platform.WSLiteSpeed
	platform.ResetForTest()
	platform.SetOverrides(platform.Overrides{WebServer: &server})
	t.Cleanup(platform.ResetForTest)
}

// Plugins can repeat the same setting for several alternative PHP handlers.
func TestShieldSwitchesPluginInsideIfModule(t *testing.T) {
	useShieldLiteSpeed(t)
	site, plugin := shieldOverrideSite(t)
	ht := filepath.Join(site, ".htaccess")
	body := "# Wordfence WAF\n<IfModule LiteSpeed>\nphp_value auto_prepend_file '" + plugin + "'\n</IfModule>\n" +
		"<IfModule lsapi_module>\nphp_value auto_prepend_file '" + plugin + "'\n</IfModule>\n" +
		"<Files \".user.ini\">\n<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n</Files>\n# END Wordfence WAF\n"
	if err := os.WriteFile(ht, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	if f := ShieldOverrideFindings(ht, []byte(body)); len(f) != 1 || f[0].Severity != alert.Warning {
		t.Fatalf("findings = %+v, want one Warning", f)
	}
	var chain []phpshield.PreludeEntry
	res := NeutralizeShieldOverrides(ht, false, func(_ string, c []phpshield.PreludeEntry) error { chain = c; return nil })
	got, _ := os.ReadFile(ht)
	if !res.Success || strings.Count(string(got), shieldOffMarkerHtaccess) != 2 || len(chain) != 1 || chain[0].Prelude != plugin {
		t.Fatalf("plugin not switched and chained: %+v %+v\n%s", res, chain, got)
	}
	if n, err := RestoreShieldOverrides(ht); err != nil || n != 2 {
		t.Fatalf("restore = %d, %v", n, err)
	}
	if got, _ := os.ReadFile(ht); string(got) != body {
		t.Fatalf("restore changed the file:\n%s", got)
	}
}

func TestShieldIfModuleScope(t *testing.T) {
	useShieldLiteSpeed(t)
	site, plugin := shieldOverrideSite(t)
	ht := filepath.Join(site, ".htaccess")
	line := "php_value auto_prepend_file '" + plugin + "'\n"
	const open, closeTag = "<IfModule LiteSpeed>\n", "</IfModule>\n"
	for name, body := range map[string]string{
		"negated":          "<IfModule !LiteSpeed>\n" + line + closeTag,
		"unknown":          "<IfModule mod_x.c>\n" + line + closeTag,
		"negated unknown":  "<IfModule !mod_x.c>\n" + line + closeTag,
		"unverified PHP":   "<IfModule lsapi_module>\n" + line + closeTag,
		"nested unknown":   "<IfModule mod_x.c>\n" + open + line + closeTag + closeTag,
		"missing argument": "<IfModule>\n" + line + closeTag,
		"extra argument":   "<IfModule LiteSpeed extra>\n" + line + closeTag,
		"missing bracket":  "<IfModule LiteSpeed\n" + line + closeTag,
		"trailing text":    "<IfModule LiteSpeed> junk\n" + line + closeTag,
		"bad tag name":     "< IfModule LiteSpeed>\n" + line + closeTag,
		"unclosed":         open + line,
		"stray close":      closeTag + open + line + closeTag,
		"mismatched close": "<Files index.php>\n" + closeTag + open + line + closeTag + "</Files>\n",
		"wrong end":        open + line + "</Files>\n",
		"files":            "<Files index.php>\n" + open + line + closeTag + "</Files>\n",
		"if":               "<If \"-f 'file'\">\n" + open + line + closeTag + "</If>\n",
		"directory":        "<Directory /site>\n" + open + line + closeTag + "</Directory>\n",
	} {
		t.Run(name, func(t *testing.T) {
			if got := FindShieldOverrides(ht, []byte(body)); len(got) != 1 || !got[0].scoped {
				t.Errorf("want one scoped finding, got %+v", got)
			}
			if err := os.WriteFile(ht, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			res := NeutralizeShieldOverrides(ht, false, func(string, []phpshield.PreludeEntry) error {
				t.Error("attempted to publish a scoped setting")
				return nil
			})
			if got, err := os.ReadFile(ht); err != nil || !res.Success || string(got) != body {
				t.Fatalf("changed scoped plugin: %+v, %v, %q", res, err, got)
			}
			marked := strings.Replace(body, line, shieldOffMarkerHtaccess+line, 1)
			if got := switchedOffPrelude(ht, []byte(marked)); len(got) != 0 {
				t.Errorf("rebuilt a directory-wide chain: %+v", got)
			}
		})
	}
}

func TestShieldIfModuleEffectivePlugin(t *testing.T) {
	useShieldLiteSpeed(t)
	site, plugin := shieldOverrideSite(t)
	ht := filepath.Join(site, ".htaccess")
	line := "php_value auto_prepend_file '" + plugin + "'\r\n"
	active := "<iFmOdUlE\tLiteSpeed>\r\n" + line + "</IFMODULE>\r\n"
	body := "<IfModule mod_php7.c>\r\n" + line + "</IfModule>\r\n" + active +
		"<IfModule php7_module>\r\n" + line + "</IfModule>\r\n"
	if got := FindShieldOverrides(ht, []byte(body)); len(got) != 3 || got[0].scoped || got[1].scoped || got[2].scoped {
		t.Fatalf("matching wrappers stayed scoped: %+v", got)
	}
	marked := strings.ReplaceAll(body, line, shieldOffMarkerHtaccess+line)
	if chain := switchedOffPrelude(ht, []byte(marked)); len(chain) != 1 || chain[0].Prelude != plugin {
		t.Fatalf("wrong chain after rebuild: %+v", chain)
	}

	other := filepath.Join(site, "wp-content", rssslPreludeName)
	writeShieldPreludeFile(t, other)
	conflict := strings.Replace(active, "\t", " ", 1) +
		"<IfModule lsapi_module>\nphp_value auto_prepend_file '" + other + "'\n</IfModule>\n"
	if got := shieldOverridesToSwitchOff(ht, FindShieldOverrides(ht, []byte(conflict)), false); len(got) != 0 {
		t.Errorf("conflicting handlers switched: %+v", got)
	}
	marked = strings.ReplaceAll(conflict, "php_value", shieldOffMarkerHtaccess+"php_value")
	if chain := switchedOffPrelude(ht, []byte(marked)); len(chain) != 0 {
		t.Errorf("unverified handler selected a plugin: %+v", chain)
	}
}

func TestShieldLiteSpeedModuleNames(t *testing.T) {
	useShieldLiteSpeed(t)
	for module, applied := range map[string]bool{
		"LiteSpeed": true, "mod_php.c": true, "mod_php5.c": true, "mod_php7.c": true,
		"php_module": true, "php7_module": true, "php8_module": true,
		"!mod_php7.c": false, "!php8_module": false, "lsapi_module": false,
		"mod_php7xc": false, "php8_module_extra": false,
	} {
		body := "<IfModule " + module + ">\nphp_value auto_prepend_file /site/wordfence-waf.php\n</IfModule>\n"
		got := FindShieldOverrides(".htaccess", []byte(body))
		if len(got) != 1 || got[0].scoped == applied || got[0].unverified == applied {
			t.Errorf("%s: applied = %v, got %+v", module, applied, got)
		}
	}
}

func TestShieldConflictingLiteSpeedPlugins(t *testing.T) {
	useShieldLiteSpeed(t)
	site, plugin := shieldOverrideSite(t)
	other := filepath.Join(site, "wp-content", rssslPreludeName)
	writeShieldPreludeFile(t, other)
	ht := filepath.Join(site, ".htaccess")
	block := func(module, path string) string {
		return "<IfModule " + module + ">\nphp_value auto_prepend_file '" + path + "'\n</IfModule>\n"
	}
	for _, body := range []string{
		block("LiteSpeed", plugin) + block("php7_module", other),
		block("mod_php7.c", other) + block("LiteSpeed", plugin),
		block("php8_module", plugin) + block("mod_php.c", other),
	} {
		if err := os.WriteFile(ht, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		res := NeutralizeShieldOverrides(ht, false, func(string, []phpshield.PreludeEntry) error {
			t.Error("attempted to publish conflicting plugins")
			return nil
		})
		if got, err := os.ReadFile(ht); err != nil || !res.Success || string(got) != body {
			t.Errorf("conflicting settings changed: %+v, %v, %q", res, err, got)
		}
		marked := strings.ReplaceAll(body, "php_value", shieldOffMarkerHtaccess+"php_value")
		if chain := switchedOffPrelude(ht, []byte(marked)); len(chain) != 0 {
			t.Errorf("chose a plugin on rebuild: %+v", chain)
		}
	}
}

func TestShieldLiteSpeedGuardOnApache(t *testing.T) {
	useCPanelPlatform(t)
	body := "<IfModule LiteSpeed>\nphp_value auto_prepend_file /site/wordfence-waf.php\n</IfModule>\n"
	if got := FindShieldOverrides(".htaccess", []byte(body)); len(got) != 1 || !got[0].scoped {
		t.Fatalf("trusted LiteSpeed on Apache: %+v", got)
	}
}

func TestShieldIfModulePreservesRequestException(t *testing.T) {
	useShieldLiteSpeed(t)
	site, plugin := shieldOverrideSite(t)
	ht := filepath.Join(site, ".htaccess")
	line := "php_value auto_prepend_file '" + plugin + "'\n"
	exception := "<Files index.php>\nphp_value auto_prepend_file " + phpshield.ScriptPath + "\n</Files>\n"
	for _, block := range []string{line + exception, exception + line} {
		body := "<IfModule LiteSpeed>\n" + block + "</IfModule>\n"
		got := FindShieldOverrides(ht, []byte(body))
		if len(got) != 1 || len(shieldOverridesToSwitchOff(ht, got, false)) != 0 {
			t.Errorf("lost the Shield exception in %q: %+v", body, got)
		}
		marked := strings.Replace(body, line, shieldOffMarkerHtaccess+line, 1)
		if chain := switchedOffPrelude(ht, []byte(marked)); len(chain) != 0 {
			t.Errorf("ignored the Shield exception in %q: %+v", body, chain)
		}
	}
}

func TestShieldIfModuleRequiresConfirmedMarker(t *testing.T) {
	useShieldLiteSpeed(t)
	site, plugin := shieldOverrideSite(t)
	line := "php_value auto_prepend_file '" + plugin + "'\n"
	body := "<IfModule LiteSpeed>\n" + shieldBlockedMarkerHtaccess + line + "</IfModule>\n" +
		"<IfModule mod_x.c>\n" + shieldOffMarkerHtaccess + line + "</IfModule>\n"
	if got := switchedOffPrelude(filepath.Join(site, ".htaccess"), []byte(body)); len(got) != 0 {
		t.Fatalf("unverified marker reactivated a blocked plugin: %+v", got)
	}
}

// Blocking a different handler's override must not make a later scan
// switch off a plugin that the saved settings cannot safely chain.
func TestShieldConflictingModuleRescan(t *testing.T) {
	useShieldLiteSpeed(t)
	site, plugin := shieldOverrideSite(t)
	ht := filepath.Join(site, ".htaccess")
	active := "<IfModule LiteSpeed>\nphp_value auto_prepend_file '" + plugin + "'\n</IfModule>\n"
	other := "php_value auto_prepend_file /site/other.php\n"
	body := active + "<IfModule mod_x.c>\n" + other + "</IfModule>\n"
	if err := os.WriteFile(ht, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(body, other, shieldBlockedMarkerHtaccess+other, 1)
	for pass := range 2 {
		res := NeutralizeShieldOverrides(ht, false, func(_ string, chain []phpshield.PreludeEntry) error {
			if len(chain) != 0 {
				t.Errorf("unexpected chain: %+v", chain)
			}
			return nil
		})
		if got, err := os.ReadFile(ht); err != nil || !res.Success || string(got) != want {
			t.Fatalf("pass %d: %+v, %v, %q", pass, res, err, got)
		}
	}
}

// LiteSpeed applies <IfModule> blocks for mod_php names, as measured on
// LiteSpeed Enterprise 6.3, so Really Simple Security's layout is live there.
// Apache has no such module when PHP runs through FPM or LSAPI.
func TestShieldSwitchesModPHPOnLiteSpeed(t *testing.T) {
	site, _ := shieldOverrideSite(t)
	rsssl := filepath.Join(site, "wp-content", rssslPreludeName)
	writeShieldPreludeFile(t, rsssl)
	ht := filepath.Join(site, ".htaccess")
	body := "# BEGIN Really Simple Auto Prepend File\n<IfModule mod_php7.c>\nphp_value auto_prepend_file " + rsssl + "\n</IfModule>\n" +
		"<IfModule mod_php.c>\nphp_value auto_prepend_file " + rsssl + "\n</IfModule>\n# END Really Simple Auto Prepend File\n"

	useCPanelPlatform(t)
	if got := FindShieldOverrides(ht, []byte(body)); len(got) != 2 || !got[0].scoped {
		t.Fatalf("trusted mod_php on Apache: %+v", got)
	}

	useShieldLiteSpeed(t)
	if err := os.WriteFile(ht, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	var chain []phpshield.PreludeEntry
	res := NeutralizeShieldOverrides(ht, false, func(_ string, c []phpshield.PreludeEntry) error { chain = c; return nil })
	got, _ := os.ReadFile(ht)
	if !res.Success || strings.Count(string(got), shieldOffMarkerHtaccess) != 2 || len(chain) != 1 || chain[0].Prelude != rsssl {
		t.Fatalf("plugin not switched and chained: %+v %+v\n%s", res, chain, got)
	}
}
