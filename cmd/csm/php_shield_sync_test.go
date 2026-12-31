package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/integration/webserver"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/phpshield"
)

const shieldSyncPinned = "auto_response:\n  enabled: true\n  clean_htaccess: true\n"

// The other version's file is the operator's to edit. Rewriting it would also
// restart a PHP-FPM nobody touched.
func TestSyncPHPShieldAddsOnlyTheNewVersion(t *testing.T) {
	for _, tc := range []struct {
		name, settings string
		pins           []string
	}{
		{"pins allowed", shieldSyncPinned, []string{"/home"}},
		{"cleaning off", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inst, root, commands := setupShieldDebian(t, tc.settings)
			edited := phpshield.IniContent(phpShieldPath, []string{"/home"}) + "; kept by the operator\n"
			if err := os.WriteFile(shieldFPMIni(root, "8.3"), []byte(edited), 0o644); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(inst.ConfigPath)
			if err != nil {
				t.Fatal(err)
			}
			if err = inst.SyncPHPShield(); err != nil {
				t.Fatal(err)
			}
			if got, _ := os.ReadFile(shieldFPMIni(root, "8.4")); string(got) != phpshield.IniContent(phpShieldPath, tc.pins) {
				t.Errorf("new version's setting = %q, want pins %v", got, tc.pins)
			}
			if got, _ := os.ReadFile(shieldFPMIni(root, "8.3")); string(got) != edited {
				t.Errorf("other version's setting changed: %q", got)
			}
			if after, _ := os.ReadFile(inst.ConfigPath); string(after) != string(before) {
				t.Error("csm.yaml changed")
			}
			if !slices.Equal(*commands, []string{"systemctl restart php8.4-fpm.service"}) {
				t.Errorf("commands = %v", *commands)
			}
		})
	}
}

// A setting CSM cannot read hides its own pins. It must not keep the Shield
// from every later version.
func TestSyncPHPShieldWithLinkedSetting(t *testing.T) {
	inst, root, _ := setupShieldDebian(t, shieldSyncPinned)
	if err := os.Symlink("/dev/null", shieldFPMIni(root, "8.3")); err != nil {
		t.Fatal(err)
	}
	if err := inst.SyncPHPShield(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(shieldFPMIni(root, "8.4")); err != nil {
		t.Error(err)
	}
}

// A package or operator can create the setting between discovery and the
// write. The CSM lock does not serialize those writers.
func TestSyncPHPShieldKeepsLateSetting(t *testing.T) {
	_, root, _ := setupShieldDebian(t, "")
	dirs := phpshield.UnconfiguredIniDirs(phpShieldIniDirGlobs)
	first, second := shieldFPMIni(root, "8.3"), shieldFPMIni(root, "8.4")
	if len(dirs) != 2 {
		t.Fatal(dirs)
	}
	const edited = "auto_prepend_file = none\n"
	if err := os.WriteFile(first, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("operator.ini", second); err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		if added, err := addPHPShieldIni(dir, phpshield.IniContent(phpShieldPath, nil)); err != nil || added {
			t.Errorf("%s: added %v, error %v", dir, added, err)
		}
	}
	if got, err := os.ReadFile(first); err != nil || string(got) != edited {
		t.Errorf("late edit lost: %q, %v", got, err)
	}
	if got, err := os.Readlink(second); err != nil || got != "operator.ini" {
		t.Errorf("late link lost: %q, %v", got, err)
	}
}

func TestSyncPHPShieldSharedDirectory(t *testing.T) {
	inst, root, commands := setupShieldDebian(t, "")
	inst.operations.remove = os.Remove
	inst.operations.apacheShield = func([]string) (webserver.ApacheShieldStatus, error) { return webserver.ApacheShieldStatus{}, nil }
	first, other := filepath.Dir(shieldFPMIni(root, "8.3")), filepath.Dir(shieldFPMIni(root, "8.4"))
	if err := os.Rename(other, other+".orig"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(first, other); err != nil {
		t.Fatal(err)
	}
	want := []string{"systemctl restart php8.3-fpm.service", "systemctl restart php8.4-fpm.service"}
	if err := inst.SyncPHPShield(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*commands, want) {
		t.Errorf("sync restarted %v, want %v", *commands, want)
	}
	*commands = nil
	if err := inst.SyncPHPShield(); err != nil || len(*commands) != 0 {
		t.Errorf("second sync restarted %v, err %v", *commands, err)
	}
	if err := inst.DisablePHPShield(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*commands, want) {
		t.Errorf("disable restarted %v, want %v", *commands, want)
	}
	*commands = nil
	if err := inst.SyncPHPShield(); err != nil || len(*commands) != 0 {
		t.Errorf("sync after disable restarted %v, err %v", *commands, err)
	}
	if _, err := os.Lstat(shieldFPMIni(root, "8.4")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("shared setting after disable: %v", err)
	}
}

// Packages can be removed before their FPM masters stop. Both names still
// refer to the same settings even when neither is the link target.
func TestSyncPHPShieldSharedDirectoryWithRemovedPHP(t *testing.T) {
	inst, root, commands := setupShieldDebian(t, "")
	shared := t.TempDir()
	for _, version := range []string{"8.3", "8.4"} {
		dir := filepath.Dir(shieldFPMIni(root, version))
		if err := os.Rename(dir, dir+".orig"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(shared, dir); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(root, "usr/sbin/php-fpm8.3")); err != nil {
		t.Fatal(err)
	}
	restrictShieldPool(t, root, "8.3")
	if err := inst.SyncPHPShield(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(shared, phpshield.IniName)); !errors.Is(err, os.ErrNotExist) || len(*commands) != 0 {
		t.Fatalf("shared setting for a restricted version: %v, restarts %v", err, *commands)
	}
}

func TestSyncPHPShieldStaysOut(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, inst *Installer, root string)
		want  string
	}{
		// The running daemon does not know yet that the Shield was disabled.
		{"disabled on disk", func(t *testing.T, inst *Installer, _ string) {
			if err := os.WriteFile(inst.ConfigPath, []byte("php_shield:\n  enabled: false\n"+shieldPinIntegrity), 0o600); err != nil {
				t.Fatal(err)
			}
		}, ""},
		// Such a config does not load.
		{"observe mode", func(t *testing.T, inst *Installer, _ string) {
			if err := os.WriteFile(inst.ConfigPath, []byte("mode: observe\nphp_shield:\n  enabled: true\n"+shieldPinIntegrity), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "mode: observe"},
		// PHP fails every request when the prepended file is missing.
		{"missing script", func(t *testing.T, _ *Installer, _ string) {
			if err := os.Remove(phpShieldPath); err != nil {
				t.Fatal(err)
			}
		}, "csm install --php-shield-only"},
		{"old script", func(t *testing.T, _ *Installer, _ string) {
			if err := os.WriteFile(phpShieldPath, []byte("<?php // 2.2.0"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "csm install --php-shield-only"},
		{"script unreadable to workers", func(t *testing.T, _ *Installer, _ string) {
			if err := os.Chmod(phpShieldPath, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "csm install --php-shield-only"},
		{"inaccessible script directory", func(t *testing.T, _ *Installer, _ string) {
			if err := os.Chmod(filepath.Dir(phpShieldPath), 0o700); err != nil {
				t.Fatal(err)
			}
		}, "directory"},
		{"restricted pools", func(t *testing.T, _ *Installer, root string) {
			for _, version := range []string{"8.3", "8.4"} {
				restrictShieldPool(t, root, version)
			}
		}, ""},
		{"another command holds the lock", func(t *testing.T, _ *Installer, _ string) {
			lock, err := modsec.LockPHPShield()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = lock.Close() })
		}, modsec.ErrPHPShieldBusy.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inst, root, commands := setupShieldDebian(t, shieldSyncPinned)
			tc.setup(t, inst, root)
			err := inst.SyncPHPShield()
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
			for _, version := range []string{"8.3", "8.4"} {
				if _, statErr := os.Lstat(shieldFPMIni(root, version)); !errors.Is(statErr, os.ErrNotExist) {
					t.Errorf("PHP %s got the setting: %v", version, statErr)
				}
			}
			if len(*commands) != 0 {
				t.Errorf("commands = %v", *commands)
			}
		})
	}
}
