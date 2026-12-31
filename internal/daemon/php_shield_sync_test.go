package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/systemdrun"
)

func setupShieldSyncDaemon(t *testing.T, dirs []string, installed bool) *config.Config {
	t.Helper()
	prevDirs, prevStat := phpShieldSyncDirs, phpShieldStat
	t.Cleanup(func() { phpShieldSyncDirs, phpShieldStat = prevDirs, prevStat })
	phpShieldSyncDirs = func() []string { return dirs }
	phpShieldStat = func(string) (os.FileInfo, error) {
		if installed {
			return nil, nil
		}
		return nil, os.ErrNotExist
	}
	cfg := &config.Config{ConfigFile: "/etc/csm/csm.yaml", ConfigDir: "/etc/csm/conf.d"}
	cfg.PHPShield.Enabled = true
	return cfg
}

// The daemon's sandbox cannot write PHP configuration, so the setting goes
// through csm php-shield-sync in a transient unit.
func TestSyncNewPHPShieldRunsOutsideTheSandbox(t *testing.T) {
	cfg := setupShieldSyncDaemon(t, []string{t.TempDir()}, true)
	abs, err := filepath.Abs("local.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		file, dir string
		want      []string
	}{
		{cfg.ConfigFile, cfg.ConfigDir, []string{"--", "/opt/csm/csm", phpshield.SyncCommand, "--config", "/etc/csm/csm.yaml", "--config-dir", "/etc/csm/conf.d"}},
		{"local.yaml", "", []string{"--", "/opt/csm/csm", phpshield.SyncCommand, "--config", abs}},
		{"", "", []string{"--", "/opt/csm/csm", phpshield.SyncCommand}},
	} {
		cfg.ConfigFile, cfg.ConfigDir = tc.file, tc.dir
		var calls []helperCall
		if err := syncNewPHPShield(context.Background(), cfg, "/opt/csm/csm", systemdRunFound, fakeHelper(&calls, nil)); err != nil {
			t.Fatal(err)
		}
		last := calls[len(calls)-1]
		if at := slices.Index(last.args, "--"); last.name != "/usr/bin/systemd-run" || at < 0 || !slices.Equal(last.args[at:], tc.want) {
			t.Fatalf("helper run = %+v, want %v through systemd-run", last, tc.want)
		}
	}
}

func TestSyncNewPHPShieldStaysIdle(t *testing.T) {
	pending := []string{"/etc/php.d"}
	for name, setup := range map[string]func() *config.Config{
		"disabled": func() *config.Config {
			cfg := setupShieldSyncDaemon(t, pending, true)
			cfg.PHPShield.Enabled = false
			return cfg
		},
		"observe mode": func() *config.Config {
			cfg := setupShieldSyncDaemon(t, pending, true)
			cfg.Mode = config.ModeObserve
			return cfg
		},
		"no script":       func() *config.Config { return setupShieldSyncDaemon(t, pending, false) },
		"nothing pending": func() *config.Config { return setupShieldSyncDaemon(t, nil, true) },
	} {
		var calls []helperCall
		if err := syncNewPHPShield(context.Background(), setup(), "/opt/csm/csm", systemdRunFound, fakeHelper(&calls, nil)); err != nil || len(calls) != 0 {
			t.Errorf("%s: err %v, calls %+v", name, err, calls)
		}
	}
}

func TestSyncNewPHPShieldReportsHelperFailure(t *testing.T) {
	cfg := setupShieldSyncDaemon(t, []string{"/etc/php.d"}, true)
	want := errors.New("exit status 1")
	run := func(_ context.Context, _ []byte, _ string, args ...string) ([]byte, error) {
		if slices.Contains(args, phpshield.SyncCommand) {
			return nil, want
		}
		return nil, nil
	}
	err := syncNewPHPShield(context.Background(), cfg, "/opt/csm/csm", systemdRunFound, run)
	if !errors.Is(err, want) || !strings.Contains(err.Error(), "/etc/php.d") {
		t.Fatalf("err = %v, want the helper's failure with the directory", err)
	}
}

// A local opt-out can also take a directory off the pending list.
func TestSyncNewPHPShieldLogsOnlyEffectiveSettings(t *testing.T) {
	added, edited := t.TempDir(), t.TempDir()
	cfg := setupShieldSyncDaemon(t, []string{added, edited}, true)
	run := func(_ context.Context, _ []byte, _ string, args ...string) ([]byte, error) {
		if slices.Contains(args, phpshield.SyncCommand) {
			phpShieldSyncDirs = func() []string { return nil }
			for dir, script := range map[string]string{added: phpShieldScriptPath, edited: "none"} {
				if err := os.WriteFile(filepath.Join(dir, phpshield.IniName), []byte(phpshield.IniContent(script, nil)), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
		return nil, nil
	}
	log := captureCSMLog(t)
	defer log()
	if err := syncNewPHPShield(context.Background(), cfg, "/opt/csm/csm", systemdRunFound, run); err != nil {
		t.Fatal(err)
	}
	if got := log(); !strings.Contains(got, added) || strings.Contains(got, edited) {
		t.Fatalf("want only the configured version, got %q", got)
	}
}

func TestSyncNewPHPShieldRequiresTransientUnit(t *testing.T) {
	cfg := setupShieldSyncDaemon(t, []string{"/etc/php.d"}, true)
	missing := func(string) (string, error) { return "", os.ErrNotExist }
	for _, lookup := range []systemdrun.LookPathFunc{missing, systemdRunFound} {
		var calls []helperCall
		err := syncNewPHPShield(context.Background(), cfg, "/opt/csm/csm", lookup, fakeHelper(&calls, os.ErrPermission))
		if !errors.Is(err, systemdrun.ErrUnavailable) || !strings.Contains(err.Error(), "/etc/php.d") {
			t.Errorf("error = %v, want unavailable with directory", err)
		}
		for _, call := range calls {
			if slices.Contains(call.args, phpshield.SyncCommand) {
				t.Errorf("ran sync in the daemon sandbox: %v", call)
			}
		}
	}
}
