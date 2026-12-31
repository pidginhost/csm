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
	"github.com/pidginhost/csm/internal/safepath"
)

// shieldResponseFixture is a site with Wordfence installed whose .user.ini
// switches the Shield off, plus the config and chain list the response uses.
func shieldResponseFixture(t *testing.T, settings string) (cfg *config.Config, ini, list string, finding alert.Finding) {
	t.Helper()
	site, wordfence := shieldOverrideSite(t)
	state := filepath.Join(t.TempDir(), "state")
	var err error
	cfg, err = config.LoadBytes([]byte("state_path: " + state + "\nphp_shield:\n  enabled: true\nauto_response:\n  enabled: true\n  clean_htaccess: true\n  dry_run: false\n" + settings))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.StatePath, 0o700); err != nil {
		t.Fatal(err)
	}
	list = filepath.Join(t.TempDir(), "shield", "preludes.json")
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
func installShieldForResponse(t *testing.T, chains, loaded bool) (iniDir string) {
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
	iniDir = filepath.Join(dir, "ea-php84", "php.d")
	bin := filepath.Join(dir, "usr", "bin")
	for _, d := range []string{iniDir, bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "php"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if loaded {
		if err := os.WriteFile(filepath.Join(iniDir, phpshield.IniName), []byte("auto_prepend_file = "+script+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	prevScript, prevGlobs, prevProc := shieldScriptPath, shieldIniDirGlobs, shieldProcRoot
	t.Cleanup(func() { shieldScriptPath, shieldIniDirGlobs, shieldProcRoot = prevScript, prevGlobs, prevProc })
	shieldScriptPath, shieldIniDirGlobs, shieldProcRoot = script, []string{filepath.Join(dir, "*php[0-9]*", "php.d")}, t.TempDir()
	if err := os.WriteFile(filepath.Join(shieldProcRoot, "uptime"), []byte("1000.00 123.00\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return iniDir
}

// runStaleFPM gives iniDir a PHP-FPM master that started at boot, long
// before its Shield ini was written.
func runStaleFPM(t *testing.T, iniDir string) {
	t.Helper()
	proc := shieldProcRoot
	master := filepath.Join(proc, "42")
	for _, pid := range []string{"1", "42"} {
		dir := filepath.Join(proc, pid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/", filepath.Join(dir, "root")); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.Symlink("/usr/sbin/php-fpm", filepath.Join(master, "exe")); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join(master, "status"):  "Uid:\t0\t0\t0\t0\n",
		filepath.Join(master, "cmdline"): "php-fpm: master process (" + filepath.Join(filepath.Dir(iniDir), "php-fpm.conf") + ")",
		filepath.Join(master, "stat"):    "42 (php-fpm) S " + strings.Repeat("0 ", 18) + "0 0 0\n",
		filepath.Join(master, "cgroup"):  "0::/system.slice/ea-php84-php-fpm.service\n",
	}
	for path, body := range files {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestShieldChainsPreludesWithContainerFPM(t *testing.T) {
	dir := installShieldForResponse(t, true, true)
	runStaleFPM(t, dir)
	if shieldChainsPreludes() {
		t.Fatal("ignored a stale host service")
	}
	root := filepath.Join(shieldProcRoot, "42/root")
	if err := os.Remove(root); err != nil {
		t.Fatal(err)
	}
	if shieldChainsPreludes() {
		t.Fatal("trusted a master without a readable root")
	}
	if err := os.Symlink(t.TempDir(), root); err != nil {
		t.Fatal(err)
	}
	if !shieldChainsPreludes() {
		t.Fatal("a container with the same configuration path counted as a stale host service")
	}
}

// A plugin's setting is switched off only when the Shield that replaces it
// loads the plugin after itself on every PHP version; a cleared value or an
// unknown file is switched off regardless.
func TestAutoNeutralizeKeepsPluginWhenShieldCannotChain(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T){
		"workers cannot read script": func(t *testing.T) {
			if err := os.Chmod(shieldScriptPath, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"pool can read script alone": func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "etc/php/8.4/fpm/conf.d")
			shieldIniDirGlobs = append(slices.Clone(shieldIniDirGlobs), dir)
			for path, data := range map[string]string{
				filepath.Join(root, "usr/sbin/php-fpm8.4"):          "",
				filepath.Join(dir, phpshield.IniName):               phpshield.IniContent(shieldScriptPath, nil),
				filepath.Join(filepath.Dir(dir), "pool.d/www.conf"): "[www]\nphp_admin_value[open_basedir]=/srv:" + phpshield.ScriptPath + "\n",
			} {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(data), 0o755); err != nil {
					t.Fatal(err)
				}
			}
		},
		"proc unavailable": func(t *testing.T) { shieldProcRoot = filepath.Join(t.TempDir(), "missing") },
		"incomplete master title": func(t *testing.T) {
			runStaleFPM(t, installShieldForResponse(t, true, true))
			if err := os.WriteFile(filepath.Join(shieldProcRoot, "42", "cmdline"), []byte("php-fpm: master process (/incomplete"), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"missing credentials": func(t *testing.T) {
			runStaleFPM(t, installShieldForResponse(t, true, true))
			if err := os.Remove(filepath.Join(shieldProcRoot, "42", "status")); err != nil {
				t.Fatal(err)
			}
		},
		"missing executable": func(t *testing.T) {
			runStaleFPM(t, installShieldForResponse(t, true, true))
			if err := os.Remove(filepath.Join(shieldProcRoot, "42", "exe")); err != nil {
				t.Fatal(err)
			}
		},
		"unreadable start time": func(t *testing.T) {
			runStaleFPM(t, installShieldForResponse(t, true, true))
			if err := os.WriteFile(filepath.Join(shieldProcRoot, "42", "stat"), []byte("incomplete"), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"old shield":                     func(t *testing.T) { installShieldForResponse(t, false, true) },
		"php version without the shield": func(t *testing.T) { installShieldForResponse(t, true, false) },
		"only a removed php version": func(t *testing.T) {
			dir := installShieldForResponse(t, true, true)
			if err := os.RemoveAll(filepath.Join(filepath.Dir(filepath.Dir(dir)), "usr")); err != nil {
				t.Fatal(err)
			}
		},
		"removed php version still running": func(t *testing.T) {
			installShieldForResponse(t, true, true)
			runStaleFPM(t, removedPHPIniDir(t))
		},
		"deleted versioned fpm executable": func(t *testing.T) {
			runStaleFPM(t, removedPHPIniDir(t))
			exe := filepath.Join(shieldProcRoot, "42", "exe")
			if err := os.Remove(exe); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/usr/sbin/php74-fpm (deleted)", exe); err != nil {
				t.Fatal(err)
			}
		},
		"removed php version and ini tree still running": func(t *testing.T) {
			base := t.TempDir()
			shieldIniDirGlobs = append(shieldIniDirGlobs, filepath.Join(base, "ea-php*/root/etc/php.d"))
			runStaleFPM(t, filepath.Join(base, "ea-php74/root/etc/php.d"))
		},
		"master uses linked configuration directory": func(t *testing.T) {
			dir := removedPHPIniDir(t)
			target := filepath.Join(t.TempDir(), "etc")
			if err := os.Rename(filepath.Dir(dir), target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Dir(dir)); err != nil {
				t.Fatal(err)
			}
			runStaleFPM(t, filepath.Join(target, "php.d"))
		},
		"unreadable version directory": func(t *testing.T) {
			base := t.TempDir()
			if err := os.Symlink("alt", filepath.Join(base, "alt")); err != nil {
				t.Fatal(err)
			}
			shieldIniDirGlobs = append(shieldIniDirGlobs, filepath.Join(base, "alt/php*/etc/php.d"))
		},
		"php-fpm started before the shield ini": func(t *testing.T) {
			runStaleFPM(t, installShieldForResponse(t, true, true))
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, ini, _, f := shieldResponseFixture(t, "")
			setup(t)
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

// removedPHPIniDir adds the ini directory a removed PHP version left behind.
func removedPHPIniDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ea-php74", "root", "etc", "php.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	shieldIniDirGlobs = append(slices.Clone(shieldIniDirGlobs), dir)
	return dir
}

func TestAutoNeutralizeIgnoresRemovedPHP(t *testing.T) {
	cfg, ini, _, f := shieldResponseFixture(t, "")
	removedPHPIniDir(t)
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		body, _ := os.ReadFile(ini)
		t.Fatalf("plugin left on because of a removed PHP version: %q", body)
	}
}

func TestAutoNeutralizeHtaccessWithLinkedPHP(t *testing.T) {
	cfg, _, list, _ := shieldResponseFixture(t, "")
	site, plugin := shieldOverrideSite(t)
	ht := filepath.Join(site, ".htaccess")
	body := "php_value auto_prepend_file '" + plugin + "'\n"
	if err := os.WriteFile(ht, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := removedPHPIniDir(t)
	root := t.TempDir()
	bin := filepath.Join(root, "usr/bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	php := filepath.Join(bin, "lsphp")
	if err := os.WriteFile(php, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Dir(dir), filepath.Join(root, "etc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "etc"), filepath.Dir(dir)); err != nil {
		t.Fatal(err)
	}
	findings := ShieldOverrideFindings(ht, []byte(body))
	actions, fixed := AutoNeutralizeShieldOverrides(cfg, findings)
	if got, err := os.ReadFile(ht); err != nil || string(got) != body || len(actions)+len(fixed) != 0 {
		t.Fatalf("changed live plugin: %q, %v, %v, %v", got, err, actions, fixed)
	}
	if err := os.Remove(php); err != nil {
		t.Fatal(err)
	}
	_, fixed = AutoNeutralizeShieldOverrides(cfg, findings)
	entries := phpshield.ReadPreludeList(list, os.Geteuid())
	if len(fixed) != 1 || len(entries) != 1 || entries[0].Prelude != plugin {
		t.Fatalf("plugin not chained after PHP removal: %v, %+v", fixed, entries)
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

func TestShieldRestoreDeletedConfig(t *testing.T) {
	cfg, ini, _, f := shieldResponseFixture(t, "")
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("fixture not neutralized")
	}
	if err := os.Remove(ini); err != nil {
		t.Fatal(err)
	}
	n, err := RestoreAllShieldOverrides(context.Background(), cfg.StatePath)
	if err != nil || n != 0 || ShieldOverridesRecorded(cfg.StatePath) {
		t.Fatalf("restore = %d, %v, record retained = %v", n, err, ShieldOverridesRecorded(cfg.StatePath))
	}
}

func TestShieldSyncUsesEffectiveSetting(t *testing.T) {
	for _, last := range []string{"none", "/unknown.php", phpshield.ScriptPath} {
		t.Run(filepath.Base(last), func(t *testing.T) {
			cfg, ini, list, f := shieldResponseFixture(t, "")
			body, err := os.ReadFile(ini)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(ini, append(body, []byte("auto_prepend_file = "+last+"\n")...), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
				t.Fatal("fixture not neutralized")
			}
			for pass := 0; pass < 2; pass++ {
				if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 0 {
					t.Errorf("pass %d chained a superseded setting: %+v", pass, got)
				}
				if err := SyncPreludeList(cfg.StatePath); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestShieldSyncRefusesLinkedConfig(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("fixture not neutralized")
	}
	if err := os.Rename(ini, ini+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ini+".saved", ini); err != nil {
		t.Fatal(err)
	}
	if err := SyncPreludeList(cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 0 {
		t.Fatalf("accepted linked settings: %+v", got)
	}
}

func TestShieldMissingPHPInstallKeepsPlugin(t *testing.T) {
	cfg, _, _, f := shieldResponseFixture(t, "")
	shieldIniDirGlobs = []string{filepath.Join(t.TempDir(), "*")}
	if actions, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(actions)+len(fixed) != 0 {
		t.Fatalf("removed plugin without an installed Shield ini: %+v", actions)
	}
}

func TestShieldReplaceClearsStalePrelude(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("fixture not neutralized")
	}
	if err := os.WriteFile(ini, []byte("auto_prepend_file = none\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("second response failed")
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 0 {
		t.Fatalf("stale entries after replace: %+v", got)
	}
}

func TestShieldListFailureChargesFailureBudget(t *testing.T) {
	cfg, _, list, f := shieldResponseFixture(t, "")
	if err := os.WriteFile(filepath.Dir(list), nil, 0644); err != nil {
		t.Fatal(err)
	}
	AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
	state, err := readFileResponseState(filepath.Join(cfg.StatePath, shieldResponseBucket.state), fileResponseNow())
	if err != nil || len(state.Attempts) != 1 || !state.Attempts[0].Failed {
		t.Fatalf("failure accounting = %+v, %v", state, err)
	}
}

func TestShieldRewriteRetainsConcurrentEdit(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	const edited = "; saved by site owner\n"
	exchange := exchangeLoaderFile
	t.Cleanup(func() { exchangeLoaderFile = exchange })
	exchangeLoaderFile = func(from *safepath.Dir, name string, to *safepath.Dir, target string) error {
		if err := os.WriteFile(ini, []byte(edited), 0644); err != nil {
			return err
		}
		return exchange(from, name, to, target)
	}
	_, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
	got, err := os.ReadFile(ini)
	if err != nil || len(fixed) != 0 || string(got) != edited {
		t.Fatalf("concurrent edit lost: %q, fixed=%v, err=%v", got, fixed, err)
	}
	if entries := phpshield.ReadPreludeList(list, os.Geteuid()); len(entries) != 0 {
		t.Fatalf("failed rewrite left entries: %+v", entries)
	}
}

func TestShieldSyncRepairsUnreadableListWithoutMarkers(t *testing.T) {
	cfg, _, list, f := shieldResponseFixture(t, "")
	if err := os.Mkdir(filepath.Dir(list), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(list, []byte("[{"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := SyncPreludeList(cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("unreadable list still blocks the first plugin")
	}
}

// Rewriting a site's settings files is the .htaccess cleaning response:
// without its switch, the override is reported and left alone.
func TestAutoNeutralizeNeedsCleanHtaccess(t *testing.T) {
	cfg, ini, _, f := shieldResponseFixture(t, "")
	cfg.AutoResponse.CleanHtaccess = false
	before, _ := os.ReadFile(ini)
	actions, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
	if after, _ := os.ReadFile(ini); string(after) != string(before) || len(actions) != 0 || len(fixed) != 0 {
		t.Fatalf("switched off without clean_htaccess: %q %+v %v", after, actions, fixed)
	}
}

func TestShieldStaleFPMKeepsExistingChain(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("initial plugin response failed")
	}
	before := phpshield.ReadPreludeList(list, os.Geteuid())
	if len(before) != 1 {
		t.Fatalf("initial chain = %+v", before)
	}
	runStaleFPM(t, installShieldForResponse(t, true, true))
	marked, err := os.ReadFile(ini)
	if err != nil {
		t.Fatal(err)
	}
	body := append([]byte("auto_prepend_file = none\n"), marked...)
	if err := os.WriteFile(ini, body, 0644); err != nil {
		t.Fatal(err)
	}
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, ShieldOverrideFindings(ini, body)); len(fixed) != 1 {
		t.Fatal("cleared setting left active")
	}
	if after := phpshield.ReadPreludeList(list, os.Geteuid()); !slices.Equal(after, before) {
		t.Fatalf("existing chain changed: %+v", after)
	}
}

// cPanel runs its own PHP-FPM for WHM from a directory the Shield does not
// manage. That master says nothing about site coverage, so it does not hold
// back the response.
func TestAutoNeutralizeIgnoresFPMOutsideShieldDirs(t *testing.T) {
	cfg, ini, _, f := shieldResponseFixture(t, "")
	installShieldForResponse(t, true, true)
	runStaleFPM(t, filepath.Join(t.TempDir(), "usr", "local", "cpanel", "etc", "php.d"))
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		body, _ := os.ReadFile(ini)
		t.Fatalf("plugin left on because of an unrelated PHP-FPM: %q", body)
	}
}

// Covered distribution PHP says nothing about the panel's own PHP. A site there
// would lose its plugin and still run without the Shield.
func TestAutoNeutralizeKeepsPluginBesidePanelPHP(t *testing.T) {
	defaults := shieldIniDirGlobs
	for name, panel := range map[string]struct{ program, dir string }{
		"plesk":       {"opt/plesk/php/8.3/bin/php", "opt/plesk/php/8.3/etc/php.d"},
		"directadmin": {"usr/local/php83/bin/php", "usr/local/php83/lib/php.conf.d"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, ini, _, f := shieldResponseFixture(t, "")
			root := t.TempDir()
			shieldIniDirGlobs = nil
			for _, pattern := range defaults {
				shieldIniDirGlobs = append(shieldIniDirGlobs, filepath.Join(root, pattern))
			}
			debian := filepath.Join(root, "etc/php/8.4/fpm/conf.d")
			for _, path := range []string{"usr/sbin/php-fpm8.4", panel.program} {
				path = filepath.Join(root, path)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, nil, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			load := func(dir string) {
				t.Helper()
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, phpshield.IniName), []byte(phpshield.IniContent(shieldScriptPath, nil)), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			load(debian)
			before, _ := os.ReadFile(ini)
			actions, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
			if after, _ := os.ReadFile(ini); string(after) != string(before) || len(actions) != 0 || len(fixed) != 0 {
				t.Fatalf("plugin switched off: %q %+v %v", after, actions, fixed)
			}
			load(filepath.Join(root, panel.dir))
			pool := filepath.Join(root, filepath.Dir(filepath.Dir(panel.program)), "etc/php-fpm.d/site.conf")
			if err := os.MkdirAll(filepath.Dir(pool), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pool, []byte("[site]\nphp_admin_value[auto_prepend_file] = none\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			actions, fixed = AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f})
			if after, _ := os.ReadFile(ini); string(after) != string(before) || len(actions) != 0 || len(fixed) != 0 {
				t.Fatalf("plugin switched off despite pool override: %q %+v %v", after, actions, fixed)
			}
			if err := os.Remove(pool); err != nil {
				t.Fatal(err)
			}
			if _, fixed = AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
				t.Fatal("plugin setting left in place although every PHP loads the Shield")
			}
		})
	}
}
