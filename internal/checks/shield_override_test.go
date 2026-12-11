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
	res := NeutralizeShieldOverrides(ini, func(e []phpshield.PreludeEntry) error { chained = e; return nil })
	if !res.Success {
		t.Fatalf("neutralize: %+v", res)
	}
	want := strings.Replace(body, "auto_prepend_file", "; csm-shield-off: auto_prepend_file", 1)
	if got, _ := os.ReadFile(ini); string(got) != want {
		t.Fatalf("file = %q, want %q", got, want)
	}
	if !slices.Equal(chained, []phpshield.PreludeEntry{{Dir: site, Prelude: wordfence, Kind: phpshield.PreludeKindUserINI}}) {
		t.Fatalf("chained = %+v", chained)
	}
	if info, err := os.Stat(ini); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %v, %v", info.Mode(), err)
	}

	// A second run finds nothing to change and writes nothing.
	called := false
	res = NeutralizeShieldOverrides(ini, func([]phpshield.PreludeEntry) error { called = true; return nil })
	if got, _ := os.ReadFile(ini); !res.Success || called || string(got) != want {
		t.Fatalf("second run changed the file or chained: %+v called=%v %q", res, called, got)
	}

	ht := filepath.Join(site, ".htaccess")
	htBody := "RewriteEngine On\nphp_value auto_prepend_file \\\n none\n"
	if err := os.WriteFile(ht, []byte(htBody), 0o644); err != nil {
		t.Fatal(err)
	}
	res = NeutralizeShieldOverrides(ht, func(e []phpshield.PreludeEntry) error {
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
	res := NeutralizeShieldOverrides(ini, func([]phpshield.PreludeEntry) error { return os.ErrPermission })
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
	res = NeutralizeShieldOverrides(link, func([]phpshield.PreludeEntry) error { return nil })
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
	findings := CheckPHPConfigChanges(ctx, &config.Config{}, newPHPConfigStore(t))
	if got := countByCheck(findings, "php_shield_override"); got != 1 {
		t.Fatalf("php_shield_override = %d, want 1 (the .user.ini only): %+v", got, findings)
	}
}

// The .htaccess audit reports the override in scans and in real time, and
// leaves the line to the Shield response rather than the cleaner.
func TestAuditHtaccessContentReportsShieldOverride(t *testing.T) {
	findings, ranges := AuditHtaccessContent("/home/alice/public_html/.htaccess", []byte("php_value auto_prepend_file none\n"))
	if got := countByCheck(findings, "php_shield_override"); got != 1 {
		t.Fatalf("php_shield_override = %d: %+v", got, findings)
	}
	if len(ranges) != 0 {
		t.Fatalf("cleaner would remove the override: %+v", ranges)
	}
}
