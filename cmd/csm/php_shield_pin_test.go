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
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
)

const shieldPinIntegrity = "integrity:\n  binary_hash: ''\n  config_hash: ''\n  confd_hash: ''\n"

func withShieldPin(t *testing.T, dirs []string, prepare func(context.Context, *config.Config) (checks.ShieldPinReport, error)) {
	t.Helper()
	prevDirs, prevPrepare := shieldPinDirs, prepareShieldPin
	t.Cleanup(func() { shieldPinDirs, prepareShieldPin = prevDirs, prevPrepare })
	shieldPinDirs = func(*config.Config) []string { return dirs }
	prepareShieldPin = prepare
}

func TestShieldInstallPinsOnlyWithCleanup(t *testing.T) {
	for _, tc := range []struct {
		name, settings string
		pinned         bool
	}{
		{"cleanup on", "auto_response:\n  enabled: true\n  clean_htaccess: true\n", true},
		{"cleanup off", "auto_response:\n  enabled: true\n", false},
		{"responses off", "auto_response:\n  clean_htaccess: true\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shieldRestartMarker(t, platform.WSLiteSpeed)
			inst, ini := setupShieldInstall(t, tc.settings+shieldPinIntegrity)
			inst.operations = &installerOperations{reloadApache: func() (bool, error) { return false, nil }}
			prepared := false
			withShieldPin(t, []string{"/home", "/home2"}, func(context.Context, *config.Config) (checks.ShieldPinReport, error) {
				if _, err := os.Lstat(ini); !errors.Is(err, os.ErrNotExist) {
					t.Error("PHP pinned before the plugins were registered")
				}
				if _, err := os.Stat(phpShieldPath); err != nil {
					t.Errorf("plugins registered for a Shield not installed yet: %v", err)
				}
				prepared = true
				return checks.ShieldPinReport{}, nil
			})
			if err := inst.InstallPHPShield(); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(ini)
			if err != nil {
				t.Fatal(err)
			}
			want := []string(nil)
			if tc.pinned {
				want = []string{"/home", "/home2"}
			}
			if got := phpshield.PinnedDirs(data, phpShieldPath); !slices.Equal(got, want) || prepared != tc.pinned {
				t.Fatalf("pinned %v, prepared %v; want %v", got, prepared, want)
			}
		})
	}
}

// Without the plugins registered a pin would stop them, so the Shield is
// installed the way it was before pinning and the command fails.
func TestShieldInstallDoesNotPinWhenPluginsAreUnknown(t *testing.T) {
	shieldRestartMarker(t, platform.WSLiteSpeed)
	inst, ini := setupShieldInstall(t, "auto_response:\n  enabled: true\n  clean_htaccess: true\n"+shieldPinIntegrity)
	inst.operations = &installerOperations{reloadApache: func() (bool, error) { return false, nil }}
	failed := errors.New("state directory busy")
	withShieldPin(t, []string{"/home"}, func(context.Context, *config.Config) (checks.ShieldPinReport, error) {
		return checks.ShieldPinReport{}, failed
	})
	if err := inst.InstallPHPShield(); !errors.Is(err, failed) {
		t.Fatalf("err = %v", err)
	}
	data, err := os.ReadFile(ini)
	if err != nil || len(phpshield.PinnedDirs(data, phpShieldPath)) != 0 {
		t.Fatalf("ini = %q, %v; want the Shield loaded and nothing pinned", data, err)
	}
}

func TestShieldPinReportNamesAffectedFiles(t *testing.T) {
	var many []string
	for range shieldPinListMax + 5 {
		many = append(many, "/home/a/x\n/.user.ini")
	}
	got := shieldPinSummary(checks.ShieldPinReport{Kept: []string{"/home/w/.user.ini"}, Deferred: []string{"/home/d/.user.ini"}, Stopped: many, Incomplete: true})
	for _, want := range []string{"1 site setting", "/home/d/.user.ini", "and 5 more", "could not read"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "x\n/") {
		t.Error("site-controlled newline printed as is")
	}
}

func TestPHPShieldPinDoctor(t *testing.T) {
	for _, tc := range []struct {
		name            string
		cleanup         bool
		pinned          []string
		status, message string
	}{
		{"pinned", true, []string{"/home", "/home2"}, "ok", "accounts cannot replace it"},
		{"never pinned", true, nil, "warn", "/home, /home2"},
		{"new home volume", true, []string{"/home"}, "warn", "/home2"},
		{"cleanup turned off", false, []string{"/home", "/home2"}, "warn", "automatic .htaccess cleaning is off"},
		{"not wanted", false, nil, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := setupShieldCoverageDoctor(t, shieldContent, true)
			cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanHtaccess = tc.cleanup, tc.cleanup
			cfg.AutoResponse.DryRun = new(false)
			withShieldPin(t, []string{"/home", "/home2"}, nil)
			if _, _, err := writePHPShieldIniFiles(tc.pinned); err != nil {
				t.Fatal(err)
			}
			got := phpShieldPinDoctorChecks(cfg)
			if tc.status == "" {
				if len(got) != 0 {
					t.Fatalf("checks = %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Status != tc.status || !strings.Contains(got[0].Message, tc.message) {
				t.Fatalf("checks = %+v, want %s containing %q", got, tc.status, tc.message)
			}
			if tc.status == "warn" && !strings.Contains(got[0].Fix, "csm enable --php-shield") {
				t.Errorf("fix = %q", got[0].Fix)
			}
		})
	}
}

func TestShieldFailedPreparationKeepsExistingPins(t *testing.T) {
	shieldRestartMarker(t, platform.WSLiteSpeed)
	inst, ini := setupShieldInstall(t, "auto_response:\n  enabled: true\n  clean_htaccess: true\n"+shieldPinIntegrity)
	inst.operations = &installerOperations{reloadApache: func() (bool, error) { return false, nil }}
	before := phpshield.IniContent(phpShieldPath, []string{"/home"})
	if err := os.WriteFile(ini, []byte(before), 0644); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("state directory busy")
	withShieldPin(t, []string{"/home", "/home2"}, func(context.Context, *config.Config) (checks.ShieldPinReport, error) {
		return checks.ShieldPinReport{}, failed
	})
	if err := inst.InstallPHPShield(); !errors.Is(err, failed) {
		t.Fatalf("err = %v", err)
	}
	if data, err := os.ReadFile(ini); err != nil || string(data) != before {
		t.Fatalf("lost existing pin: %q, %v", data, err)
	}
}

func TestShieldUpgradeDoesNotPin(t *testing.T) {
	inst, ini := setupShieldInstall(t, "auto_response:\n  enabled: true\n  clean_htaccess: true\n"+shieldPinIntegrity)
	before := phpshield.IniContent(phpShieldPath, nil)
	if err := os.WriteFile(ini, []byte(before), 0644); err != nil {
		t.Fatal(err)
	}
	withShieldPin(t, []string{"/home"}, func(context.Context, *config.Config) (checks.ShieldPinReport, error) {
		t.Fatal("upgrade prepared a pin")
		return checks.ShieldPinReport{}, nil
	})
	if err := inst.RedeployPHPShield(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(ini); err != nil || string(data) != before {
		t.Fatalf("upgrade changed the ini: %q, %v", data, err)
	}
}

func TestPHPShieldPinDoctorMissingVersion(t *testing.T) {
	cfg, dir := setupShieldCoverageDoctor(t, shieldContent, true)
	cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanHtaccess = true, true
	cfg.AutoResponse.DryRun = new(false)
	withShieldPin(t, []string{"/home"}, nil)
	if _, _, err := writePHPShieldIniFiles([]string{"/home"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, phpshield.IniName)); err != nil {
		t.Fatal(err)
	}
	if got := phpShieldPinDoctorChecks(cfg); len(got) != 1 || got[0].Status != "warn" {
		t.Fatalf("missing version counted as pinned: %+v", got)
	}
}

// Only a config that loads and disallows it may unlock the setting.
func TestShieldInstallKeepsPinWhenItCannotDecide(t *testing.T) {
	const allowed = "auto_response:\n  enabled: true\n  clean_htaccess: true\n" + shieldPinIntegrity
	for _, tc := range []struct {
		name, config string
		prepareErr   error
		want         []string
	}{
		{"config does not load", "unfinished: [", nil, []string{"/home"}},
		{"plugins not registered", allowed, errors.New("busy"), []string{"/home"}},
		{"operator turned it off", shieldPinIntegrity, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shieldRestartMarker(t, platform.WSLiteSpeed)
			inst, ini := setupShieldInstall(t, tc.config)
			inst.operations = &installerOperations{reloadApache: func() (bool, error) { return false, nil }}
			withShieldPin(t, []string{"/home"}, func(context.Context, *config.Config) (checks.ShieldPinReport, error) {
				return checks.ShieldPinReport{}, tc.prepareErr
			})
			if err := os.WriteFile(ini, []byte(phpshield.IniContent(phpShieldPath, []string{"/home"})), 0o644); err != nil {
				t.Fatal(err)
			}
			added := t.TempDir()
			phpShieldIniDirGlobs = append(phpShieldIniDirGlobs, added)
			if err := inst.InstallPHPShield(); !errors.Is(err, tc.prepareErr) {
				t.Fatalf("err = %v", err)
			}
			data, err := os.ReadFile(ini)
			if err != nil {
				t.Fatal(err)
			}
			fresh, err := os.ReadFile(filepath.Join(added, phpshield.IniName))
			if err != nil || !slices.Equal(phpshield.PinnedDirs(fresh, phpShieldPath), tc.want) {
				t.Errorf("PHP version added since: %q, %v; want pinned %v", fresh, err, tc.want)
			}
			if got := phpshield.PinnedDirs(data, phpShieldPath); !slices.Equal(got, tc.want) {
				t.Fatalf("pinned = %v, want %v", got, tc.want)
			}
		})
	}
}
