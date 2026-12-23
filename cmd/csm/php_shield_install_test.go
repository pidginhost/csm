package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
)

func setupShieldInstall(t *testing.T, main string) (*Installer, string) {
	t.Helper()
	inst, _, _ := setupShieldExemptMigration(t, main)
	withPHPShieldRuntimePaths(t)
	withCageFSMountPoints(t, "")
	prevConf, prevGlobs, prevProc := phpShieldConfPath, phpShieldIniDirGlobs, phpShieldProcRoot
	t.Cleanup(func() {
		phpShieldConfPath, phpShieldIniDirGlobs, phpShieldProcRoot = prevConf, prevGlobs, prevProc
	})
	phpShieldConfPath = filepath.Join(t.TempDir(), "shield.conf.php")
	phpShieldProcRoot = t.TempDir()
	if err := os.WriteFile(filepath.Join(phpShieldProcRoot, "uptime"), []byte("1000.00 123.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	phpShieldIniDirGlobs = []string{dir}
	return inst, filepath.Join(dir, phpshield.IniName)
}

func TestShieldInstallUsesConfiguredServer(t *testing.T) {
	marker := shieldRestartMarker(t, platform.WSLiteSpeed)
	inst, _ := setupShieldInstall(t, "web_server:\n  type: nginx\nintegrity:\n  binary_hash: ''\n  config_hash: ''\n  confd_hash: ''\n")
	// nginx may pass PHP to an Apache, so the installer asks for its reload.
	asked := false
	inst.operations = &installerOperations{reloadApache: func() (bool, error) {
		asked = true
		return false, nil
	}}
	if err := inst.InstallPHPShield(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) || !asked {
		t.Errorf("ignored configured nginx: asked for an Apache reload %v, LiteSpeed marker %v", asked, err)
	}
	cfg, err := config.Load(inst.ConfigPath)
	if err != nil || !cfg.PHPShield.Enabled {
		t.Errorf("monitoring not enabled: %v", err)
	}
}

func TestShieldInstallFallbackReportsRestartFailure(t *testing.T) {
	marker := shieldRestartMarker(t, platform.WSLiteSpeed)
	if err := os.Mkdir(marker, 0o700); err != nil {
		t.Fatal(err)
	}
	inst, _ := setupShieldInstall(t, "unfinished: [")
	if err := inst.InstallPHPShield(); err == nil || !strings.Contains(err.Error(), "restart LiteSpeed PHP manually") {
		t.Fatalf("want manual restart instructions, got %v", err)
	}
}

func TestShieldInstallFallsBackToDetection(t *testing.T) {
	for _, tc := range []struct {
		name, main, fragment string
	}{
		{"old config", "web_server:\n  type: nginx\nobsolete_option: true\n", ""},
		{"unfinished config", "web_server: [", ""},
		{"bad drop-in", "web_server:\n  type: nginx\n", "unfinished: ["},
		{"invalid directory", "web_server:\n  type: nginx\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			marker := shieldRestartMarker(t, platform.WSLiteSpeed)
			inst, ini := setupShieldInstall(t, tc.main)
			if tc.fragment != "" {
				if err := os.WriteFile(filepath.Join(os.Getenv("CSM_CONFIG_DIR"), "server.yaml"), []byte(tc.fragment), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "invalid directory" {
				t.Setenv("CSM_CONFIG_DIR", "relative")
			}
			if err := phpshield.WriteExemptList(phpShieldExemptListPath, []string{"/home/alice"}); err != nil {
				t.Fatal(err)
			}

			var err error
			warning := captureStderr(t, func() { err = inst.InstallPHPShield() })
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(warning, "monitoring") {
				t.Errorf("missing warning about unchanged monitoring: %q", warning)
			}
			for path, want := range map[string]string{
				inst.ConfigPath:         tc.main,
				phpShieldExemptListPath: "/home/alice\n",
				phpShieldPath:           shieldContent,
				ini:                     phpshield.IniContent(phpShieldPath, nil),
			} {
				if got, err := os.ReadFile(path); err != nil || string(got) != want {
					t.Errorf("unexpected contents of %s: %v", path, err)
				}
			}
			if _, err := os.Lstat(phpShieldConfPath); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("generated Shield policy without a usable config: %v", err)
			}
			if info, err := os.Lstat(marker); err != nil || !info.Mode().IsRegular() {
				t.Errorf("missing LiteSpeed restart request: %v", err)
			}
		})
	}
}

func TestShieldRedeployWithBadConfig(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		name := "ignore new marker"
		if legacy {
			name = "defer legacy opt-outs"
		}
		t.Run(name, func(t *testing.T) {
			inst, home, list := setupShieldExemptMigration(t, "obsolete_option: true\n")
			withPHPShieldRuntimePaths(t)
			withCageFSMountPoints(t, "")
			if !legacy {
				if err := os.WriteFile(phpShieldPath, []byte("previous script"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(phpShieldPath)
			if err != nil {
				t.Fatal(err)
			}
			marker := plantShieldMarker(t, home, "alice")
			warning := captureStderr(t, func() { err = inst.RedeployPHPShield() })
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(warning, "--php-shield-only") {
				t.Errorf("missing retry instructions: %q", warning)
			}
			want := shieldContent
			if legacy {
				want = string(before)
			}
			if got, err := os.ReadFile(phpShieldPath); err != nil || string(got) != want {
				t.Errorf("unexpected installed Shield: %v", err)
			}
			if _, err := os.Stat(marker); err != nil {
				t.Errorf("removed opt-out: %v", err)
			}
			if _, err := os.Stat(list); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("published exemptions without a usable config: %v", err)
			}
		})
	}
}
