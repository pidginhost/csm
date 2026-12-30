package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/health"
	"github.com/pidginhost/csm/internal/integration/webserver"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
)

func TestApacheShieldLifecycleLock(t *testing.T) {
	inst, _, _, events := shieldUninstallFixture(t)
	inst.operations.getuid = func() int { return 0 }
	inst.operations.daemonLive = func() bool { return false }
	lock, err := modsec.LockPHPShield()
	if err != nil {
		t.Fatal(err)
	}
	for action, fn := range map[string]func() error{
		"enable":    inst.EnablePHPShield,
		"install":   inst.InstallPHPShield,
		"upgrade":   inst.RedeployPHPShield,
		"disable":   inst.DisablePHPShield,
		"restore":   inst.RestorePHPShieldOverrides,
		"uninstall": func() error { return inst.Uninstall(false) },
		"package":   inst.RevertForPackage,
	} {
		if err := fn(); !errors.Is(err, modsec.ErrPHPShieldBusy) {
			t.Errorf("%s while busy returned %v", action, err)
		}
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(phpShieldPath); err != nil || len(*events) != 0 {
		t.Fatalf("concurrent change reached the host, script error %v, events %v", err, *events)
	}
	if err := inst.Uninstall(false); err != nil {
		t.Fatalf("retry after release failed: %v", err)
	}
}

func TestApacheShieldUnlockStillRestartsLiteSpeed(t *testing.T) {
	marker := shieldRestartMarker(t, platform.WSApache)
	inst, _ := setupShieldInstall(t, "web_server:\n  type: litespeed\n"+shieldPinIntegrity)
	unlocks := 0
	inst.operations = &installerOperations{apacheShield: func(dirs []string) (webserver.ApacheShieldStatus, error) {
		if len(dirs) != 0 {
			t.Fatal("unexpected install")
		}
		unlocks++
		return webserver.ApacheShieldStatus{Reloaded: true}, nil
	}}
	if err := inst.InstallPHPShield(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil || unlocks != 1 {
		t.Errorf("LiteSpeed restart marker %v after %d Apache unlocks", err, unlocks)
	}
}

func TestApacheShieldPluginLimitGivesOperatorAction(t *testing.T) {
	got := shieldPinSummary(checks.ShieldPinReport{
		Kept:     []string{"/home/alice/public_html/.user.ini"},
		Deferred: []string{"/home/alice/public_html/.htaccess"},
	})
	if !strings.Contains(got, "Registered") || !strings.Contains(got, "max_file_actions_per_account_per_hour") || !strings.Contains(got, "csm enable --php-shield") || strings.Contains(got, "a few per hour") {
		t.Fatalf("no actionable plugin registration warning for Apache: %q", got)
	}
}

func TestApacheShieldRegistersPluginsBeforeLocking(t *testing.T) {
	shieldRestartMarker(t, platform.WSApache)
	inst, _ := setupShieldInstall(t, "auto_response:\n  enabled: true\n  clean_htaccess: true\n"+shieldPinIntegrity)
	phpShieldIniDirGlobs = nil
	var events []string
	dirs := []string{"/home", "/home2"}
	withShieldPin(t, dirs, func(context.Context, *config.Config) (checks.ShieldPinReport, error) {
		events = append(events, "register")
		return checks.ShieldPinReport{}, nil
	})
	inst.operations = &installerOperations{
		getuid: func() int { return 0 },
		apacheShield: func(got []string) (webserver.ApacheShieldStatus, error) {
			if lock, err := modsec.LockPHPShield(); !errors.Is(err, modsec.ErrPHPShieldBusy) {
				if lock != nil {
					_ = lock.Close()
				}
				t.Fatalf("PHP Shield lifecycle lock released before Apache changes, error %v", err)
			}
			if len(got) == 0 {
				events = append(events, "remove")
				return webserver.ApacheShieldStatus{}, nil
			}
			if !slices.Equal(got, dirs) {
				t.Fatalf("Apache roots %v, want %v", got, dirs)
			}
			events = append(events, "lock")
			return webserver.ApacheShieldStatus{Loaded: true, Installed: true, Running: true, Reloaded: true, Module: "php_module"}, nil
		},
	}
	if err := inst.InstallPHPShield(); err != nil {
		t.Fatal(err)
	}
	if err := inst.RedeployPHPShield(); err != nil {
		t.Fatal(err)
	}
	if err := inst.DisablePHPShield(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"register", "lock", "remove"}; !slices.Equal(events, want) {
		t.Errorf("got %v, want %v", events, want)
	}
}

func TestApacheShieldKeepsPriorLockWhenRegistrationFails(t *testing.T) {
	inst, _ := setupShieldInstall(t, shieldPinIntegrity)
	phpShieldIniDirGlobs = nil
	shieldRestartMarker(t, platform.WSApache)
	fail := errors.New("cannot publish plugins")
	withShieldPin(t, []string{"/home"}, func(context.Context, *config.Config) (checks.ShieldPinReport, error) {
		return checks.ShieldPinReport{}, fail
	})
	var calls int
	inst.operations = &installerOperations{apacheShield: func(dirs []string) (webserver.ApacheShieldStatus, error) {
		calls++
		if len(dirs) != 0 {
			t.Errorf("locked while policy prohibited it %v", dirs)
		}
		return webserver.ApacheShieldStatus{}, nil
	}}
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanHtaccess = true, true
	cfg.AutoResponse.DryRun = new(false)
	if _, err := inst.configureShieldPHP(cfg); !errors.Is(err, fail) {
		t.Fatalf("plugin failure = %v", err)
	}
	if _, err := inst.configureShieldPHP(nil); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("changed the Apache lock %d times without a usable policy or registration", calls)
	}
	cfg.Mode = config.ModeObserve
	if _, err := inst.configureShieldPHP(cfg); err != nil || calls != 1 {
		t.Errorf("observe mode left the lock in place, calls %d, error %v", calls, err)
	}
}

func TestApacheShieldRemovalFailureKeepsScriptAndSettings(t *testing.T) {
	for _, action := range []string{"disable", "uninstall", "package"} {
		t.Run(action, func(t *testing.T) {
			inst, dir, _, _ := shieldUninstallFixture(t)
			inst.operations.restoreShieldOverrides = func(string) (int, error) {
				t.Fatal("removed plugin registrations before the Apache unlock succeeded")
				return 0, nil
			}
			fail := errors.New("cannot remove Apache lock")
			inst.operations.apacheShield = func(dirs []string) (webserver.ApacheShieldStatus, error) {
				if len(dirs) > 0 {
					t.Errorf("install requested during removal %v", dirs)
				}
				return webserver.ApacheShieldStatus{}, fail
			}
			var err error
			switch action {
			case "disable":
				err = inst.DisablePHPShield()
			case "uninstall":
				err = inst.Uninstall(false)
			case "package":
				err = inst.RevertForPackage()
			}
			if !errors.Is(err, fail) {
				t.Fatalf("removal error = %v", err)
			}
			for _, file := range []string{phpShieldPath, filepath.Join(dir, phpshield.IniName)} {
				if _, err := os.Stat(file); err != nil {
					t.Errorf("removed %s despite Apache error: %v", file, err)
				}
			}
		})
	}
}

func TestApacheShieldRemovalRetryRestoresPluginsAfterUnlock(t *testing.T) {
	inst, _, _, _ := shieldUninstallFixture(t)
	var events []string
	inst.operations.apacheShield = func([]string) (webserver.ApacheShieldStatus, error) {
		events = append(events, "unlock")
		if len(events) == 1 {
			return webserver.ApacheShieldStatus{Installed: true}, errors.New("stop Apache manually")
		}
		return webserver.ApacheShieldStatus{}, nil
	}
	inst.operations.restoreShieldOverrides = func(string) (int, error) {
		events = append(events, "restore")
		return 1, nil
	}
	if err := inst.Uninstall(false); err == nil {
		t.Fatal("uninstalled with manually started workers")
	}
	if _, err := os.Stat(phpShieldPath); err != nil {
		t.Fatalf("script removed before manual stop: %v", err)
	}
	if err := inst.Uninstall(false); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(events, []string{"unlock", "unlock", "restore"}) {
		t.Fatalf("unexpected order %v", events)
	}
	if _, err := os.Stat(phpShieldPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("script left after success: %v", err)
	}
}

func TestApacheShieldDoctorWarnsWhenMonitoringIsDisabled(t *testing.T) {
	cfg, _ := setupShieldCoverageDoctor(t, shieldContent, true)
	cfg.PHPShield.Enabled = false
	apacheShieldPresent = func(platform.Info) bool { return true }
	checks := phpShieldCoverageDoctorChecks(cfg, nil)
	if len(checks) != 1 || checks[0].Name != "php shield: Apache module" || checks[0].Status != "warn" || !strings.Contains(checks[0].Fix, "disable --php-shield") {
		t.Fatalf("omitted stale lock while monitoring was off: %+v", checks)
	}
}

func TestPackageRemovalWithApacheShieldNeedsWorker(t *testing.T) {
	root := packageRoot(t)
	if err := os.Remove(filepath.Join(root, "opt/csm/csm")); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "etc/apache2/conf-enabled")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "csm-php-shield.conf"), []byte("# csm-managed-version: 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, calls, err := packageScript(t, root, "preremove.sh", "remove")
	if err == nil || !strings.Contains(out, "Apache") || len(calls) != 0 {
		t.Errorf("package did not refuse removal with the Apache lock in place, error %v, calls %v", err, calls)
	}
}

func TestApacheShieldDoctorReportsOnlyVerifiedSettings(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  webserver.ApacheShieldStatus
		err     error
		allowed bool
		want    string
		phrase  string
	}{
		{"module absent", webserver.ApacheShieldStatus{}, nil, true, "", ""},
		{"unlocked", webserver.ApacheShieldStatus{Module: "php_module", Running: true}, nil, true, "warn", "replace"},
		{"not loaded", webserver.ApacheShieldStatus{Module: "php_module", Running: true, Installed: true}, nil, true, "warn", "replace"},
		{"stopped", webserver.ApacheShieldStatus{Module: "php_module", Loaded: true, Installed: true}, nil, true, "warn", "running"},
		{"cannot check", webserver.ApacheShieldStatus{}, os.ErrPermission, true, "warn", "verify"},
		{"stale", webserver.ApacheShieldStatus{Installed: true}, nil, false, "warn", "cleaning"},
		{"active", webserver.ApacheShieldStatus{Module: "php_module", Running: true, Installed: true, Loaded: true}, nil, true, "ok", "/home2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := setupShieldCoverageDoctor(t, shieldContent, true)
			phpShieldIniDirGlobs = nil
			cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanHtaccess = tc.allowed, tc.allowed
			cfg.AutoResponse.DryRun = new(false)
			dirs := []string{"/home", "/home2"}
			withShieldPin(t, dirs, nil)
			inspectApacheShield = func(_ platform.Info, roots []string) (webserver.ApacheShieldStatus, error) {
				if !slices.Equal(roots, dirs) {
					t.Errorf("doctor checked roots %v, want %v", roots, dirs)
				}
				return tc.status, tc.err
			}
			checks := phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
			var found []DoctorCheck
			for _, check := range checks {
				if check.Name == "php shield: Apache module" {
					found = append(found, check)
				}
				if tc.want == "ok" && check.Status != "ok" {
					t.Errorf("Apache-only installation flagged as missing PHP: %+v", check)
				}
			}
			if tc.want == "" {
				if len(found) != 0 {
					t.Fatalf("unexpected checks %+v", found)
				}
			} else if len(found) != 1 || found[0].Status != tc.want || !strings.Contains(found[0].Message, tc.phrase) {
				t.Errorf("Apache check = %+v, want %s and %q", found, tc.want, tc.phrase)
			}
		})
	}
}
