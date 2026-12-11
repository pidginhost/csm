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

// shieldResponseFixture is a site with Wordfence installed whose .user.ini
// switches the Shield off, plus the config and chain list the response uses.
func shieldResponseFixture(t *testing.T, settings string) (cfg *config.Config, ini, list string, finding alert.Finding) {
	t.Helper()
	site, wordfence := shieldOverrideSite(t)
	state := filepath.Join(t.TempDir(), "state")
	var err error
	cfg, err = config.LoadBytes([]byte("state_path: " + state + "\nphp_shield:\n  enabled: true\nauto_response:\n  enabled: true\n" + settings))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.StatePath, 0o700); err != nil {
		t.Fatal(err)
	}
	list = filepath.Join(t.TempDir(), "shield", "preludes.php")
	prevPath, prevOwner := shieldPreludeListPath, shieldPreludeListOwner
	t.Cleanup(func() { shieldPreludeListPath, shieldPreludeListOwner = prevPath, prevOwner })
	shieldPreludeListPath, shieldPreludeListOwner = list, os.Geteuid()
	installShieldForResponse(t, true, true)

	ini = filepath.Join(site, ".user.ini")
	body := "auto_prepend_file = '" + wordfence + "'\n"
	if err := os.WriteFile(ini, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := ShieldOverrideFindings(ini, []byte(body))
	if len(findings) != 1 {
		t.Fatalf("fixture findings = %+v", findings)
	}
	return cfg, ini, list, findings[0]
}

func TestAutoNeutralizeShieldOverridesGate(t *testing.T) {
	for name, settings := range map[string]string{
		"auto response off": "",
		"shield off":        "",
		"observe mode":      "",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, ini, _, f := shieldResponseFixture(t, settings)
			switch name {
			case "auto response off":
				cfg.AutoResponse.Enabled = false
			case "shield off":
				cfg.PHPShield.Enabled = false
			case "observe mode":
				// Load refuses observe mode beside enabled responses; a
				// hot-reloaded or hand-built config can still carry both.
				cfg.Mode = config.ModeObserve
			}
			before, _ := os.ReadFile(ini)
			actions, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
			after, _ := os.ReadFile(ini)
			if actions != nil || fixed != nil || string(after) != string(before) {
				t.Fatalf("gated response acted: %+v %v %q", actions, fixed, after)
			}
		})
	}
}

func TestAutoNeutralizeShieldOverrides(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	actions, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
	if !slices.Equal(fixed, []string{f.Key()}) {
		t.Fatalf("fixed = %v, want the finding's key", fixed)
	}
	if len(actions) != 1 || actions[0].Check != "auto_response" || !strings.Contains(actions[0].Message, "PHP Shield restored") {
		t.Fatalf("actions = %+v", actions)
	}
	if got, _ := os.ReadFile(ini); !strings.HasPrefix(string(got), "; csm-shield-off: auto_prepend_file") {
		t.Fatalf("override still active: %q", got)
	}
	entries := phpshield.ReadPreludeList(list, os.Geteuid())
	if len(entries) != 1 || entries[0].Dir != filepath.Dir(ini) || entries[0].Kind != phpshield.PreludeKindUserINI {
		t.Fatalf("chain list = %+v", entries)
	}

	// The same finding seen again (realtime then scheduled) finds nothing
	// left to change and spends no response.
	actions, fixed = AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
	if actions != nil || fixed != nil {
		t.Fatalf("second pass acted: %+v %v", actions, fixed)
	}
}

// The chain entry is written before the file: when it cannot be written, the
// override stays and the failure is reported.
func TestAutoNeutralizeShieldOverridesKeepsFileWhenListFails(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	if err := os.MkdirAll(filepath.Dir(filepath.Dir(list)), 0o755); err != nil {
		t.Fatal(err)
	}
	// A regular file where the list directory belongs.
	if err := os.WriteFile(filepath.Dir(list), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(ini)
	actions, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
	if after, _ := os.ReadFile(ini); string(after) != string(before) {
		t.Fatalf("file rewritten without its chain entry: %q", after)
	}
	if fixed != nil || len(actions) != 1 || !strings.Contains(actions[0].Message, "failed") {
		t.Fatalf("failure not reported: %+v %v", actions, fixed)
	}
}

// installShieldForResponse installs a Shield script, new enough to chain
// preludes or not, and one PHP version that loads it or not.
func installShieldForResponse(t *testing.T, chains, loaded bool) {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "php_shield.php")
	body := "<?php // 2.2.0\n"
	if chains {
		body = "<?php define('CSM_SHIELD_PRELUDES', '" + phpshield.PreludeListPath + "');\n"
	}
	if err := os.WriteFile(script, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	iniDir := filepath.Join(dir, "ea-php84", "php.d")
	if err := os.MkdirAll(iniDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if loaded {
		if err := os.WriteFile(filepath.Join(iniDir, phpshield.IniName), []byte("auto_prepend_file = "+script+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	prevScript, prevGlobs := shieldScriptPath, shieldIniDirGlobs
	t.Cleanup(func() { shieldScriptPath, shieldIniDirGlobs = prevScript, prevGlobs })
	shieldScriptPath, shieldIniDirGlobs = script, []string{filepath.Join(dir, "*", "php.d")}
}

// A plugin's setting is switched off only when the Shield that replaces it
// loads the plugin after itself on every PHP version; a cleared value or an
// unknown file is switched off regardless.
func TestAutoNeutralizeKeepsPluginWhenShieldCannotChain(t *testing.T) {
	for name, setup := range map[string][2]bool{"old shield": {false, true}, "php version without the shield": {true, false}} {
		t.Run(name, func(t *testing.T) {
			cfg, ini, _, f := shieldResponseFixture(t, "")
			installShieldForResponse(t, setup[0], setup[1])
			before, _ := os.ReadFile(ini)
			actions, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
			if after, _ := os.ReadFile(ini); string(after) != string(before) || len(actions) != 0 || len(fixed) != 0 {
				t.Fatalf("plugin switched off: %q %+v %v", after, actions, fixed)
			}
			body := "auto_prepend_file = none\n"
			if err := os.WriteFile(ini, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			cleared := ShieldOverrideFindings(ini, []byte(body))
			if _, fixed := AutoNeutralizeShieldOverrides(cfg, cleared); len(fixed) != 1 {
				t.Fatal("cleared value left in place")
			}
		})
	}
}

// The chain list is rebuilt from the switched-off settings: an entry lost
// with the list comes back, one for a removed plugin goes, and an .htaccess
// and a .user.ini in the same directory keep one entry each.
func TestSyncPreludeList(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("fixture response did not apply")
	}
	ht := filepath.Join(filepath.Dir(ini), ".htaccess")
	wordfence := phpshield.ReadPreludeList(list, os.Geteuid())[0].Prelude
	body := "php_value auto_prepend_file '" + wordfence + "'\n"
	if err := os.WriteFile(ht, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, ShieldOverrideFindings(ht, []byte(body))); len(fixed) != 1 {
		t.Fatal(".htaccess response did not apply")
	}
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	if err := SyncPreludeList(cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 2 {
		t.Fatalf("rebuilt list = %+v, want the .htaccess and the .user.ini entry", got)
	}
	if err := os.Remove(wordfence); err != nil {
		t.Fatal(err)
	}
	if err := SyncPreludeList(cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 0 {
		t.Fatalf("entry for a deleted prelude kept: %+v", got)
	}
}

// The Shield response keeps its own hourly budget, so switching settings off
// never pauses malware quarantine.
func TestAutoNeutralizeUsesItsOwnBudget(t *testing.T) {
	cfg, _, _, f := shieldResponseFixture(t, "")
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("fixture response did not apply")
	}
	if _, err := os.Stat(filepath.Join(cfg.StatePath, fileResponseStateName)); !os.IsNotExist(err) {
		t.Fatalf("Shield response charged the file response budget: %v", err)
	}
}

// Uninstall puts back every setting CSM switched off, including files only
// the realtime monitor reached, then drops its own lists.
func TestRestoreAllShieldOverrides(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	before, _ := os.ReadFile(ini)
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("fixture response did not apply")
	}
	if !ShieldOverridesRecorded(cfg.StatePath) {
		t.Fatal("switched-off file not recorded")
	}
	n, err := RestoreAllShieldOverrides(context.Background(), cfg.StatePath)
	if err != nil || n != 1 {
		t.Fatalf("restore all = %d, %v", n, err)
	}
	if got, _ := os.ReadFile(ini); string(got) != string(before) {
		t.Fatalf("file = %q, want %q", got, before)
	}
	if ShieldOverridesRecorded(cfg.StatePath) {
		t.Fatal("record kept after a full restore")
	}
	if _, err := os.Lstat(list); !os.IsNotExist(err) {
		t.Fatalf("chain list kept: %v", err)
	}
}
