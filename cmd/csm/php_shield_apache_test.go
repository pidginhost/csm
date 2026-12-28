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
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
)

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
