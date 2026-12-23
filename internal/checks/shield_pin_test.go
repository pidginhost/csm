package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phpshield"
)

func TestShieldPinAllowed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*config.Config)
		want   bool
	}{
		{"cleanup on", func(*config.Config) {}, true},
		{"responses off", func(c *config.Config) { c.AutoResponse.Enabled = false }, false},
		{"cleanup off", func(c *config.Config) { c.AutoResponse.CleanHtaccess = false }, false},
		{"observe mode", func(c *config.Config) { c.Mode = config.ModeObserve }, false},
	} {
		cfg := &config.Config{}
		cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanHtaccess = true, true
		tc.change(cfg)
		if got := ShieldPinAllowed(cfg); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if ShieldPinAllowed(nil) {
		t.Error("allowed without a config")
	}
}

// Pinning makes PHP ignore the plugin's own setting, so the Shield has to
// know the plugin before that, and the daemon's rebuild must not lose it.
func TestPrepareShieldPinKeepsActivePlugins(t *testing.T) {
	cfg, ini, list, f := shieldResponseFixture(t, "")
	before, _ := os.ReadFile(ini)
	report, err := PrepareShieldPin(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(report.Kept, []string{ini}) || len(report.Stopped)+len(report.Deferred) != 0 {
		t.Fatalf("report = %+v", report)
	}
	if after, _ := os.ReadFile(ini); string(after) != string(before) {
		t.Errorf("customer file changed: %q", after)
	}
	for pass := range 2 {
		entries := phpshield.ReadPreludeList(list, os.Geteuid())
		if len(entries) != 1 || entries[0].Dir != filepath.Dir(ini) {
			t.Fatalf("pass %d: list = %+v", pass, entries)
		}
		if err := SyncPreludeList(cfg.StatePath); err != nil {
			t.Fatal(err)
		}
	}
	// The daemon still switches the setting off and keeps the plugin.
	if _, fixed := AutoNeutralizeShieldOverrides(cfg, []alert.Finding{f}); len(fixed) != 1 {
		t.Fatal("response did not apply after preparing")
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 1 {
		t.Fatalf("list after the response = %+v", got)
	}
}

func TestPrepareShieldPinDropsPluginNoLongerSet(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	if _, err := PrepareShieldPin(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ini, []byte("memory_limit = 256M\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := SyncPreludeList(cfg.StatePath); err != nil {
		t.Fatal(err)
	}
	if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 0 {
		t.Fatalf("plugin the customer removed still loads: %+v", got)
	}
}

// The operator has to see which files lose their effect.
func TestPrepareShieldPinReportsSettingsThatStop(t *testing.T) {
	cfg, ini, _, _ := shieldResponseFixture(t, "")
	site := filepath.Dir(ini)
	plugin, _ := os.ReadFile(ini)
	target := string(plugin[len("auto_prepend_file = '") : len(plugin)-2])
	write := func(dir, name, body string) string {
		t.Helper()
		path := filepath.Join(site, dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	custom := write("app", ".user.ini", "auto_prepend_file = /home/alice/own.php\n")
	scoped := write("scoped", ".htaccess", "<Files login.php>\nphp_value auto_prepend_file '"+target+"'\n</Files>\n")
	write("cleared", ".user.ini", "auto_prepend_file = none\n")
	report, err := PrepareShieldPin(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{custom, scoped}
	if !slices.Equal(report.Stopped, want) || !slices.Equal(report.Kept, []string{ini}) {
		t.Fatalf("report = %+v, want stopped %v", report, want)
	}
}

// Every PHP request reads the list, so one account must not be able to fill
// it, nor use up the room of the others.
func TestPrepareShieldPinCapsEachAccount(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	cfg.AutoResponse.MaxFileActionsPerAccountPerHour = 3
	body, _ := os.ReadFile(ini)
	for i := range 6 {
		dir := filepath.Join(filepath.Dir(ini), fmt.Sprintf("d%d", i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".user.ini"), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	report, err := PrepareShieldPin(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Kept) != 3 || len(report.Deferred) != 4 || len(phpshield.ReadPreludeList(list, os.Geteuid())) != 3 {
		t.Fatalf("report = %+v", report)
	}
	if !slices.Contains(report.Kept, ini) {
		t.Errorf("the site's own root lost its place to deeper files: %v", report.Kept)
	}
	// Running it again keeps the same files instead of adding more.
	again, err := PrepareShieldPin(context.Background(), cfg)
	if err != nil || !slices.Equal(again.Kept, report.Kept) {
		t.Fatalf("second run = %+v, %v", again, err)
	}
}

func TestShieldOverrideLockIsSharedBetweenProcesses(t *testing.T) {
	dir := t.TempDir()
	release, err := lockShieldOverrides(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Another process opens its own descriptor.
	if err := tryShieldOverrideFileLock(dir); err == nil {
		t.Error("lock not held against another process")
	}
	release()
	if err := tryShieldOverrideFileLock(dir); err != nil {
		t.Errorf("lock kept after release: %v", err)
	}
}

// tryShieldOverrideFileLock reports whether the file lock is free right now.
func tryShieldOverrideFileLock(statePath string) error {
	lock, err := os.OpenFile(filepath.Join(statePath, shieldOverrideLockName), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer lock.Close()
	return unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}
