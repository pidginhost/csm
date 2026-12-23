package main

import (
	"context"
	"errors"
	"os"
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
