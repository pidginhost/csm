package daemon

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phpshield"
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
	cfg := setupShieldSyncDaemon(t, []string{"/etc/php/8.4/fpm/conf.d"}, true)
	for _, tc := range []struct {
		file, dir string
		want      []string
	}{
		{cfg.ConfigFile, cfg.ConfigDir, []string{"--", "/opt/csm/csm", phpshield.SyncCommand, "--config", "/etc/csm/csm.yaml", "--config-dir", "/etc/csm/conf.d"}},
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
	lookPath := func(string) (string, error) { return "", errors.New("not found") }
	err := syncNewPHPShield(context.Background(), cfg, "/opt/csm/csm", lookPath, fakeHelper(new([]helperCall), want))
	if !errors.Is(err, want) || !strings.Contains(err.Error(), "/etc/php.d") {
		t.Fatalf("err = %v, want the helper's failure with the directory", err)
	}
}
