package checks

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/phpshield"
)

func TestShieldReportsPhysicalINIPositions(t *testing.T) {
	const set = "auto_prepend_file=none"
	body := "[PHP] " + set + "\x00" + set + "\r\na\t" + set + "\r" + set + "\n"
	var lines []int
	for _, o := range FindShieldOverrides(".user.ini", []byte(body)) {
		lines = append(lines, o.Line)
	}
	if !slices.Equal(lines, []int{1, 1, 2, 3}) {
		t.Fatalf("override lines = %v", lines)
	}
}

func TestShieldRestoresINIInEitherPHPReading(t *testing.T) {
	site, _ := shieldOverrideSite(t)
	ini := filepath.Join(site, ".user.ini")
	for _, prefix := range []string{"a=\"\\\\\" \r", "a=\"\\\\\" \"\r"} {
		body := prefix + "auto_prepend_file=none\r; \"\n"
		if err := os.WriteFile(ini, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
		result := NeutralizeShieldOverrides(ini, false, func(string, []phpshield.PreludeEntry) error { return nil })
		if !result.Success || result.Action == "" {
			t.Fatalf("neutralize = %+v", result)
		}
		if n, err := RestoreShieldOverrides(ini); err != nil || n != 1 {
			t.Errorf("%q: restored %d, %v", body, n, err)
		}
		if got, err := os.ReadFile(ini); err != nil || string(got) != body {
			t.Errorf("restored file = %q, %v, want %q", got, err, body)
		}
	}
}

func TestShieldSwitchesOffUnconfirmedINIPlugin(t *testing.T) {
	site, plugin := shieldOverrideSite(t)
	ini := filepath.Join(site, ".user.ini")
	body := "a=\"\\\\\" \rauto_prepend_file=" + plugin + "\r; \"\n"
	if got := newShieldParser(ini).prelude([]byte(body), ""); len(got) != 0 {
		t.Fatalf("unconfirmed plugin registered: %+v", got)
	}
	found := FindShieldOverrides(ini, []byte(body))
	if len(found) != 1 || found[0].Target != plugin {
		t.Fatalf("unconfirmed override missing: %+v", found)
	}
	if got := shieldOverridesToSwitchOff(ini, found, false); len(got) != 1 {
		t.Fatalf("left a site without the Shield: %+v", got)
	}
}

func TestShieldEnvironmentUsesLiteralDirective(t *testing.T) {
	const variant = "AUTO_PREPEND_FILE=none\r"
	for _, target := range []string{phpshield.ScriptPath, "/other.php"} {
		set := "auto_prepend_file=" + target + "\r"
		for _, value := range []string{variant + set, set + variant} {
			got, ok := apacheShieldSetting([]string{"SetEnv", "PHP_VALUE", value}, false)
			if !ok || got.Target != target {
				t.Errorf("%q: got %+v, %v, want %q", value, got, ok, target)
			}
		}
	}
	// A clear in just one reading must never make a file restorable.
	value := "auto_prepend_file=/other.php\ra=\"\\\\\" \rauto_prepend_file=none\r; \"\n"
	if got, ok := apacheShieldSetting([]string{"SetEnv", "PHP_VALUE", value}, false); !ok || got.Target != "/other.php" {
		t.Errorf("lost the file in the other reading: %+v, %v", got, ok)
	}
}

// PHP 7.4 and 8.3 both apply the last setting on this line. One comment
// covers both settings, including when rebuilding from the recorded file.
func TestShieldSharedINIMarker(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	plugin := filepath.Join(filepath.Dir(ini), "wordfence-waf.php")
	body := "auto_prepend_file=none\x00auto_prepend_file=" + plugin + "\n"
	if err := os.WriteFile(ini, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, ShieldOverrideFindings(ini, []byte(body))); len(fixed) != 1 {
		t.Fatal("did not switch off the shared line")
	}
	if got, err := os.ReadFile(ini); err != nil || string(got) != shieldOffMarkerINI+body {
		t.Fatalf("marked file = %q, %v", got, err)
	}
	for pass := range 2 {
		if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 1 || got[0].Prelude != plugin {
			t.Fatalf("pass %d: lost the effective plugin: %+v", pass, got)
		}
		if pass == 0 {
			if err := os.Remove(list); err != nil {
				t.Fatal(err)
			}
			if err := SyncPreludeList(cfg.StatePath); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n, err := RestoreShieldOverrides(ini); err != nil || n != 1 {
		t.Fatalf("restored %d, %v", n, err)
	}
	if got, err := os.ReadFile(ini); err != nil || string(got) != body {
		t.Fatalf("restored file = %q, %v", got, err)
	}
	if report, err := PrepareShieldPin(context.Background(), cfg); err != nil || !slices.Equal(report.Kept, []string{ini}) {
		t.Fatalf("prepare = %+v, %v", report, err)
	}
	if err := os.WriteFile(ini, []byte(shieldBlockedMarkerINI+body), 0644); err != nil {
		t.Fatal(err)
	}
	if err := SyncPreludeList(cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 0 {
		t.Fatalf("loaded a blocked plugin: %+v", got)
	}
}

// Keeping a plugin live must not keep the setting before it on the same line.
// Every byte is still there to restore.
func TestShieldSwitchesOffLineSharedWithPlugin(t *testing.T) {
	site, plugin := shieldOverrideSite(t)
	ini := filepath.Join(site, ".user.ini")
	for _, middle := range []string{"\x00", "\x00a=\"one\ntwo\"\x00"} {
		shared := "auto_prepend_file=none" + middle + "auto_prepend_file=" + plugin + "\n"
		const separate = "auto_prepend_file=none\n"
		want := shieldOffMarkerINI + strings.ReplaceAll(shared, "\ntwo", "\n"+shieldOffMarkerINI+"two") + shieldOffMarkerINI + separate
		if err := os.WriteFile(ini, []byte(shared+separate), 0644); err != nil {
			t.Fatal(err)
		}
		result, complete := neutralizeShieldOverrides(ini, nil, true, nil, func(_ string, chain []phpshield.PreludeEntry) error {
			if len(chain) != 0 {
				t.Errorf("unexpected chain: %+v", chain)
			}
			return nil
		})
		got, err := os.ReadFile(ini)
		if err != nil || !result.Success || complete || string(got) != want {
			t.Errorf("rewrite = %q, want %q, %+v, complete %v, %v", got, want, result, complete, err)
		}
		if _, err := RestoreShieldOverrides(ini); err != nil {
			t.Error(err)
		}
		if got, err := os.ReadFile(ini); err != nil || string(got) != shared+separate {
			t.Errorf("restored %q, %v", got, err)
		}
	}
}

// Both PHP 7.4 and 8.3 evaluate an unquoted ampersand and expand variables
// in double quotes. The text of the expression can name a different file.
func TestShieldSyncRequiresLiteralINIPath(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	if report, err := PrepareShieldPin(context.Background(), cfg); err != nil || len(report.Kept) != 1 {
		t.Fatalf("prepare = %+v, %v", report, err)
	}
	if err := recordShieldOverrideFile(cfg.StatePath, ini); err != nil {
		t.Fatal(err)
	}
	site := filepath.Dir(ini)
	for _, tc := range []struct{ dir, quote string }{
		{"sales&service", ""},
		{"site${CSM_UNSET_TEST}", "\""},
		{`site\\name`, "\""},
		{`site"demo"`, ""},
	} {
		dir := filepath.Join(site, tc.dir)
		plugin := filepath.Join(dir, "wordfence-waf.php")
		writeShieldPreludeFile(t, plugin)
		writeShieldPreludeFile(t, filepath.Join(dir, "wp-content", "plugins", "wordfence", "waf", "bootstrap.php"))
		for _, marker := range []string{"", shieldOffMarkerINI} {
			for _, quote := range []string{"'", tc.quote} {
				body := marker + "auto_prepend_file=" + filepath.Join(site, "wordfence-waf.php") + "\n" +
					marker + "auto_prepend_file=" + quote + plugin + quote + "\n"
				if err := os.WriteFile(ini, []byte(body), 0644); err != nil {
					t.Fatal(err)
				}
				if err := SyncPreludeList(cfg.StatePath); err != nil {
					t.Fatal(err)
				}
				got := phpshield.ReadPreludeList(list, os.Geteuid())
				if quote == "'" {
					if len(got) != 1 || got[0].Prelude != plugin {
						t.Errorf("lost literal path for %q: %+v", body, got)
					}
				} else if len(got) != 0 {
					t.Errorf("chained an expression for %q: %+v", body, got)
				}
			}
		}
	}
}

func TestShieldExhaustedPassesPreserveIndependentSettings(t *testing.T) {
	const prefix = "memory_limit=128M\n" + shieldOffMarkerINI + "auto_prepend_file=none\n"
	const suffix = "display_errors=0\n"
	const path = ".user.ini"
	body := []byte(prefix + "a=\"\\\\\" \"\r''\r" + strings.Repeat("\x00\rauto_prepend_file=/ea=\"\\\\\" \r[a]", 12) + "\n" + suffix)
	p := newShieldParser(path)
	got, clean := p.switchOff(body, p.overrides(body), false)
	if !clean || len(p.overrides(got)) != 0 || !bytes.HasPrefix(got, []byte(prefix)) || !bytes.HasSuffix(got, []byte(suffix)) {
		t.Fatalf("cleanup changed unrelated settings or left a live prepend: %q", got)
	}
}

func TestShieldSyncChecksWhatRestoreWouldLoad(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("initial response failed")
	}
	marked, err := os.ReadFile(ini)
	if err != nil {
		t.Fatal(err)
	}
	for _, later := range []string{"auto_prepend_file=none\n", "auto_prepend_file=" + phpshield.ScriptPath + "\n"} {
		body := string(marked) + shieldBlockedMarkerINI + "error_log=\"\n" + later + "; \"\n"
		if err := os.WriteFile(ini, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
		if err := SyncPreludeList(cfg.StatePath); err != nil {
			t.Fatal(err)
		}
		if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 0 {
			t.Errorf("a blocked line hid %q and enabled %+v", later, got)
		}
	}
}

func TestShieldDisagreementIsNotAChainablePlugin(t *testing.T) {
	site, plugin := shieldOverrideSite(t)
	ini := filepath.Join(site, ".user.ini")
	body := []byte("a=\"\\\\\" \rauto_prepend_file=" + plugin + "\r; \"\n")
	if got := ShieldOverrideFindings(ini, body); len(got) != 1 || got[0].Severity != alert.High {
		t.Fatalf("reported an unconfirmed plugin as chainable: %+v", got)
	}
}

// PHP 7.4 reads the prepend and the setting after the NUL. PHP 8.3 stops
// at the first line. Only the reader that saw the prepend can tell where
// the comment must end.
func TestShieldCommentsThroughTheReadingThatSawThePrepend(t *testing.T) {
	const prefix = "a=\"${CSM_UNSET_TEST}\\\\${\"\n"
	const prepend = "auto_prepend_file=/x.php\x00"
	const suffix = "display_errors=0\n"
	for name, tail := range map[string]string{
		"keep quoted text inactive": "b=\"\\\\\" \nmemory_limit=192M\n; \"\n",
		"keep next setting active":  "b=\"\\\\${\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := ".user.ini"
			body := []byte(prefix + prepend + tail + suffix)
			p := newShieldParser(path)
			found := p.overrides(body)
			if len(found) != 1 || found[0].Line != 2 || found[0].Target != "/x.php" || !found[0].unverified {
				t.Fatalf("expected one PHP 7.4 override, got %+v", found)
			}
			got, clean := p.switchOff(body, found, false)
			want := prefix + shieldBlockedMarkerINI + prepend +
				strings.ReplaceAll(strings.TrimSuffix(tail, "\n"), "\n", "\n"+shieldBlockedMarkerINI) + "\n" + suffix
			if !clean || string(got) != want {
				t.Fatalf("cleanup = %q, clean %v, want %q", got, clean, want)
			}
		})
	}
}

// PHP does not apply a conditional section of a .user.ini and stops at a
// syntax error, so a plugin cannot vouch for a setting earlier on its line.
func TestShieldPluginDoesNotProtectItsLine(t *testing.T) {
	for _, section := range []string{"[HOST=other.example]", "[PATH=/x]", "[PATH=/x][PHP]", "[hosting]", `["PATH=/x"]`, "'[y]", "'a(\x00", ""} {
		for _, target := range []string{"/x.php", "none"} {
			site, plugin := shieldOverrideSite(t)
			ini := filepath.Join(site, ".user.ini")
			body := "auto_prepend_file=" + target + "\x00" + section + " auto_prepend_file=" + plugin + "\n"
			if err := os.WriteFile(ini, []byte(body), 0644); err != nil {
				t.Fatal(err)
			}
			result := NeutralizeShieldOverrides(ini, false, func(string, []phpshield.PreludeEntry) error { return nil })
			got, err := os.ReadFile(ini)
			if err != nil {
				t.Fatal(err)
			}
			if !result.Success || !strings.HasPrefix(string(got), "; csm-shield-") {
				t.Errorf("%s left %q live: %q, %+v", section, target, got, result)
			}
		}
	}
}

// A later plugin must not be registered if PHP stops before reaching it.
func TestShieldPluginAfterINISyntaxError(t *testing.T) {
	site, plugin := shieldOverrideSite(t)
	ini := filepath.Join(site, ".user.ini")
	p := newShieldParser(ini)
	for _, invalid := range []string{"'[y]", "'a(\x00"} {
		body := []byte("auto_prepend_file=none\x00" + invalid + " auto_prepend_file=" + plugin + "\n")
		if got := p.prelude(body, ""); len(got) != 0 {
			t.Errorf("%q: registered unreachable plugin: %+v", invalid, got)
		}
		marked, clean := p.switchOff(body, shieldOverridesToSwitchOff(ini, p.overrides(body), true), true)
		if !clean || string(marked) != shieldOffMarkerINI+string(body) {
			t.Fatalf("%q: shared line was not switched off: %q", invalid, marked)
		}
		if got := switchedOffPrelude(ini, marked); len(got) != 0 {
			t.Errorf("%q: marked line enabled unreachable plugin: %+v", invalid, got)
		}
	}
}

// PHP stops at a syntax error and keeps what it read before, so a later value
// cannot make an earlier one safe.
func TestPHPConfigSyntaxErrorHidesNothing(t *testing.T) {
	for _, broken := range []string{"(", "=v", "a[k]", "a=(", "a=1|", "a=)", "a=!", "a=1=2", "[PHP] =v", "a=\"b\\\"\n\""} {
		for _, section := range []string{"", "[PATH=/x]\n", "[PATH=/x]\n[y]\n"} {
			body := section + "allow_url_include=1\n" + broken + "\n" + section + "allow_url_include=0\n"
			if got := PHPConfigSecurityBypasses(body); len(got) != 1 {
				t.Errorf("%q: got %v", body, got)
			}
		}
	}
}

// The broken statement may assign the setting itself.
func TestPHPConfigBrokenValueHidesNothing(t *testing.T) {
	for _, value := range []string{`"0`, "'0", "''", "\x00", "$", "${x", `"'"0'`, `"0\"x`, `0"`, "0'1", "(0", ";", " ; x"} {
		body := "allow_url_include=1\nallow_url_include=" + value
		if got := PHPConfigSecurityBypasses(body); len(got) != 1 {
			t.Errorf("%q: got %v", body, got)
		}
	}
	for _, value := range []string{"0", " Off ", `"0"`, "'0'", "0 ; it's off (default)", `"0" ; "off"`} {
		body := "allow_url_include=1\nallow_url_include=" + value + "\n"
		if got := PHPConfigSecurityBypasses(body); len(got) != 0 {
			t.Errorf("%q: got %v", body, got)
		}
	}
}

// Only the literal name counts, and an ordinary heading does not end a
// conditional section.
func TestPHPConfigReadsNamesAndSectionsLikePHP(t *testing.T) {
	for body, want := range map[string]int{
		"allow_url_include=1\nALLOW_URL_INCLUDE=0\n":                               1,
		"open_basedir=/\nOPEN_BASEDIR=/home/alice\n":                               1,
		"disable_functions=\nDisable_Functions=exec,system,passthru\n":             1,
		"allow_url_include=1\n[PATH=/x]\n[PHP]\nallow_url_include=0\n":             1,
		"[PATH=/x]\nallow_url_include=1\n[PATH=/x ]\nallow_url_include=0":          1,
		"[\"\" PATH=/x]\nallow_url_include=1\n[\"\" PATH=/x]\nallow_url_include=0": 1,
		"ALLOW_URL_INCLUDE=1\nOPEN_BASEDIR=/\nDISABLE_FUNCTIONS=\n":                0,
	} {
		if got := PHPConfigSecurityBypasses(body); len(got) != want {
			t.Errorf("%q: got %v, want %d", body, got, want)
		}
	}
}

func TestPHPConfigKeepsOrdinaryHeadingsInTheirSection(t *testing.T) {
	for _, heading := range []string{"[PHP]", `["PHP"]`, "['PHP']", "[${CSM_UNSET_TEST}PHP]"} {
		for _, first := range []string{"", "[PATH=/one]\n"} {
			body := first + heading + "\nallow_url_include=1\n[HOST=two.example]\n" + heading + "\nallow_url_include=0\n"
			if got := PHPConfigSecurityBypasses(body); len(got) != 1 || !strings.Contains(got[0], "allow_url_include") {
				t.Errorf("%q: earlier setting lost: %v", body, got)
			}
		}
	}
}

func TestPHPConfigLongSectionIsNotCopiedForEachHeading(t *testing.T) {
	body := "[PATH=/" + strings.Repeat("a", 64<<10) + "]\n" + strings.Repeat("[PHP]\n", 512) + "allow_url_include=1\n"
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got := PHPConfigSecurityBypasses(body)
	runtime.ReadMemStats(&after)
	if len(got) != 1 {
		t.Fatalf("lost setting after ordinary headings: %v", got)
	}
	// Allow both readers and runtime overhead, but not a copy per heading.
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 128*uint64(len(body)) {
		t.Fatalf("allocated %d bytes for %d bytes of INI", allocated, len(body))
	}
}
