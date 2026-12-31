package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func withWPCronSpoolDirs(t *testing.T, dirs ...string) {
	t.Helper()
	prev := wpCronSpoolDirs
	wpCronSpoolDirs = dirs
	t.Cleanup(func() { wpCronSpoolDirs = prev })
}

// migrateCrontabMock serves `crontab -u <user> -l` from a per-user map and
// records installs per user.
type migrateCrontabMock struct {
	crontabs map[string]string
	installs map[string]string
}

func (m *migrateCrontabMock) mock() *mockCmd {
	return &mockCmd{
		runContextStdout: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "crontab" && containsArg(args, "-l") && len(args) >= 2 {
				return []byte(m.crontabs[args[1]]), nil
			}
			return nil, nil
		},
		run: func(name string, args ...string) ([]byte, error) {
			if name == "crontab" && !containsArg(args, "-l") && len(args) >= 3 {
				if b, err := os.ReadFile(args[len(args)-1]); err == nil {
					installed := string(b)
					m.installs[args[1]] = installed
					m.crontabs[args[1]] = installed
				}
			}
			return nil, nil
		},
	}
}

func wpCronMigrateConfig() *config.Config {
	cfg := &config.Config{}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.FixWPCron = true
	cfg.AutoResponse.DryRun = new(false)
	cfg.Performance.WPCronFix.IntervalMinutes = 15
	cfg.Performance.WPCronFix.PHPBin = "/usr/local/bin/php"
	return cfg
}

func mustMigrateWPCronCrontabs(t *testing.T, cfg *config.Config) int {
	t.Helper()
	n, paused := MigrateWPCronCrontabs(cfg)
	if paused != nil {
		t.Fatalf("unexpected pause: %+v", paused)
	}
	return n
}

func TestMigrateWPCronCrontabsUpgradesLegacyManagedEntries(t *testing.T) {
	spool := t.TempDir()
	withWPCronSpoolDirs(t, spool)

	opts := WPCronFixOptions{IntervalMinutes: 15, PHPBin: "/usr/local/bin/php"}
	legacyAlice := "# CSM WP-Cron /home/alice/public_html\n" +
		"*/5 * * * * cd '/home/alice/public_html' && '/usr/local/bin/php' -d max_execution_time=300 wp-cron.php >/dev/null 2>&1\n"
	currentBob := "# CSM WP-Cron /home/bob/public_html\n" +
		wpCronJobLine("bob", "/home/bob/public_html", opts) + "\n"
	unmanagedCarol := "*/10 * * * * cd '/home/carol/public_html' && /usr/local/bin/php wp-cron.php\n"

	files := map[string]string{
		"alice": legacyAlice,
		"bob":   currentBob,
		"carol": unmanagedCarol,
	}
	for user, body := range files {
		if err := os.WriteFile(filepath.Join(spool, user), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Invalid account names never reach `crontab -u`, marker or not.
	if err := os.WriteFile(filepath.Join(spool, "Bad User"), []byte(legacyAlice), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := &migrateCrontabMock{crontabs: files, installs: map[string]string{}}
	withMockCmd(t, rec.mock())

	upgraded := mustMigrateWPCronCrontabs(t, wpCronMigrateConfig())
	if upgraded != 1 {
		t.Fatalf("MigrateWPCronCrontabs = %d, want 1", upgraded)
	}
	if len(rec.installs) != 1 {
		t.Fatalf("expected exactly one crontab install, got %v", rec.installs)
	}
	got, ok := rec.installs["alice"]
	if !ok {
		t.Fatalf("expected alice's crontab to be upgraded, got installs for %v", rec.installs)
	}
	want := wpCronJobLine("alice", "/home/alice/public_html", opts)
	if !strings.Contains(got, "# CSM WP-Cron /home/alice/public_html\n"+want+"\n") {
		t.Errorf("upgraded crontab missing staggered job line:\n%s", got)
	}
	if strings.Contains(got, "*/5 * * * *") {
		t.Errorf("legacy schedule must be gone:\n%s", got)
	}
}

func TestMigrateWPCronCrontabsRespectsOptIn(t *testing.T) {
	spool := t.TempDir()
	withWPCronSpoolDirs(t, spool)
	legacy := "# CSM WP-Cron /home/alice/public_html\n" +
		"*/5 * * * * cd '/home/alice/public_html' && '/usr/local/bin/php' -d max_execution_time=300 wp-cron.php >/dev/null 2>&1\n"
	if err := os.WriteFile(filepath.Join(spool, "alice"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := &migrateCrontabMock{crontabs: map[string]string{"alice": legacy}, installs: map[string]string{}}
	withMockCmd(t, rec.mock())

	for _, cfg := range []*config.Config{
		func() *config.Config { c := wpCronMigrateConfig(); c.AutoResponse.Enabled = false; return c }(),
		func() *config.Config { c := wpCronMigrateConfig(); c.AutoResponse.FixWPCron = false; return c }(),
	} {
		if got := mustMigrateWPCronCrontabs(t, cfg); got != 0 {
			t.Errorf("migration must be gated on the fix_wp_cron opt-in, got %d upgrades", got)
		}
	}
	if len(rec.installs) != 0 {
		t.Errorf("no crontab installs expected when opted out, got %v", rec.installs)
	}
}

func TestMigrateWPCronCrontabsSkipsUnsafeDocroots(t *testing.T) {
	spool := t.TempDir()
	withWPCronSpoolDirs(t, spool)
	// A tampered marker must not drive a crontab rewrite for a relative or
	// dot-dot docroot.
	tampered := "# CSM WP-Cron ../../../etc\n" +
		"*/5 * * * * cd '../../../etc' && '/usr/local/bin/php' -d max_execution_time=300 wp-cron.php >/dev/null 2>&1\n" +
		"# CSM WP-Cron relative/path\n" +
		"*/5 * * * * cd 'relative/path' && '/usr/local/bin/php' -d max_execution_time=300 wp-cron.php >/dev/null 2>&1\n" +
		"# CSM WP-Cron /home/alice/public%html\n" +
		"*/5 * * * * cd '/home/alice/public%html' && '/usr/local/bin/php' -d max_execution_time=300 wp-cron.php >/dev/null 2>&1\n" +
		"# CSM WP-Cron /home/alice/public\rhtml\n" +
		"*/5 * * * * cd '/home/alice/public\rhtml' && '/usr/local/bin/php' -d max_execution_time=300 wp-cron.php >/dev/null 2>&1\n"
	if err := os.WriteFile(filepath.Join(spool, "alice"), []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := &migrateCrontabMock{crontabs: map[string]string{"alice": tampered}, installs: map[string]string{}}
	withMockCmd(t, rec.mock())

	if got := mustMigrateWPCronCrontabs(t, wpCronMigrateConfig()); got != 0 {
		t.Errorf("unsafe docroots must be skipped, got %d upgrades", got)
	}
	if len(rec.installs) != 0 {
		t.Errorf("no installs expected for unsafe docroots, got %v", rec.installs)
	}
}

func TestMigrateWPCronCrontabsContinuesAfterStaleEmptySpool(t *testing.T) {
	first := filepath.Join(t.TempDir(), "cronie")
	second := filepath.Join(t.TempDir(), "debian")
	if err := os.Mkdir(first, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(second, 0o755); err != nil {
		t.Fatal(err)
	}
	withWPCronSpoolDirs(t, first, second)

	legacy := "# CSM WP-Cron /home/alice/public_html\n" +
		"*/5 * * * * cd '/home/alice/public_html' && '/usr/local/bin/php' -d max_execution_time=300 wp-cron.php >/dev/null 2>&1\n"
	if err := os.WriteFile(filepath.Join(first, "alice"), []byte("MAILTO=ops@example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(second, "alice"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := &migrateCrontabMock{crontabs: map[string]string{"alice": legacy}, installs: map[string]string{}}
	withMockCmd(t, rec.mock())

	if got := mustMigrateWPCronCrontabs(t, wpCronMigrateConfig()); got != 1 {
		t.Fatalf("stale first spool must not hide managed second spool, got %d upgrades", got)
	}
	if _, ok := rec.installs["alice"]; !ok {
		t.Fatalf("expected alice's active crontab to be upgraded, got installs for %v", rec.installs)
	}
}

func TestMigrateWPCronCrontabsSkipsUnsafeOwnersBeforeCrontab(t *testing.T) {
	spool := t.TempDir()
	withWPCronSpoolDirs(t, spool)
	legacy := "# CSM WP-Cron /home/alice/public_html\n" +
		"*/5 * * * * cd '/home/alice/public_html' && '/usr/local/bin/php' -d max_execution_time=300 wp-cron.php >/dev/null 2>&1\n"
	for _, owner := range []string{"root", "_alice", "Bad User"} {
		if err := os.WriteFile(filepath.Join(spool, owner), []byte(legacy), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	called := false
	withMockCmd(t, &mockCmd{
		runContextStdout: func(context.Context, string, ...string) ([]byte, error) {
			called = true
			return nil, nil
		},
		run: func(string, ...string) ([]byte, error) {
			called = true
			return nil, nil
		},
	})

	if got := mustMigrateWPCronCrontabs(t, wpCronMigrateConfig()); got != 0 {
		t.Errorf("unsafe owners must be skipped, got %d upgrades", got)
	}
	if called {
		t.Fatal("unsafe owner names must be rejected before invoking crontab")
	}
}

func TestMigrateWPCronCrontabsPreservesManagedPHPWhenMapUnavailable(t *testing.T) {
	spool := t.TempDir()
	withWPCronSpoolDirs(t, spool)
	docroot := "/home/alice/public_html"
	managed := wpCronJobMarker + docroot + "\n" +
		wpCronJobLine("alice", docroot, WPCronFixOptions{
			IntervalMinutes: 15,
			PHPBin:          "/opt/cpanel/ea-php74/root/usr/bin/php",
		}) + "\n"
	if err := os.WriteFile(filepath.Join(spool, "alice"), []byte(managed), 0o600); err != nil {
		t.Fatal(err)
	}

	withMockOS(t, &mockOS{
		readDir: os.ReadDir,
		readFile: func(name string) ([]byte, error) {
			if name == userdataDomainsPath {
				return nil, os.ErrPermission
			}
			return os.ReadFile(name)
		},
	})
	rec := &migrateCrontabMock{
		crontabs: map[string]string{"alice": managed},
		installs: map[string]string{},
	}
	withMockCmd(t, rec.mock())
	cfg := wpCronMigrateConfig()
	cfg.Performance.WPCronFix.PHPBin = ""

	for pass := 1; pass <= 2; pass++ {
		if got := mustMigrateWPCronCrontabs(t, cfg); got != 0 {
			t.Errorf("pass %d rewrote %d crontabs with no authoritative PHP mapping", pass, got)
		}
	}
	if len(rec.installs) != 0 {
		t.Errorf("managed PHP path was replaced by fallback detection: %v", rec.installs)
	}
}

func TestMigrateWPCronCrontabsUpdatesScheduleWithoutPHPMapping(t *testing.T) {
	spool := t.TempDir()
	withWPCronSpoolDirs(t, spool)
	docroot := "/home/alice/public_html"
	managed := wpCronJobMarker + docroot + "\n" +
		wpCronJobLine("alice", docroot, WPCronFixOptions{
			IntervalMinutes: 5,
			PHPBin:          "/opt/cpanel/ea-php74/root/usr/bin/php",
		}) + "\n"
	if err := os.WriteFile(filepath.Join(spool, "alice"), []byte(managed), 0o600); err != nil {
		t.Fatal(err)
	}

	withMockOS(t, &mockOS{
		readDir: os.ReadDir,
		readFile: func(name string) ([]byte, error) {
			if name == userdataDomainsPath {
				return nil, os.ErrPermission
			}
			return os.ReadFile(name)
		},
	})
	rec := &migrateCrontabMock{
		crontabs: map[string]string{"alice": managed},
		installs: map[string]string{},
	}
	withMockCmd(t, rec.mock())
	cfg := wpCronMigrateConfig()
	cfg.Performance.WPCronFix.PHPBin = ""

	if got := mustMigrateWPCronCrontabs(t, cfg); got != 1 {
		t.Fatalf("schedule migration = %d, want 1", got)
	}
	installed := rec.installs["alice"]
	if !strings.Contains(installed, "'/opt/cpanel/ea-php74/root/usr/bin/php'") {
		t.Fatalf("schedule migration replaced the managed PHP path:\n%s", installed)
	}
	wantJob := wpCronJobLine("alice", docroot, WPCronFixOptions{
		IntervalMinutes: 15,
		PHPBin:          "/opt/cpanel/ea-php74/root/usr/bin/php",
	})
	if !strings.Contains(installed, wantJob) {
		t.Fatalf("schedule migration did not install the configured interval:\n%s", installed)
	}
	if got := mustMigrateWPCronCrontabs(t, cfg); got != 0 {
		t.Errorf("second schedule migration = %d, want 0", got)
	}
}

func TestMigrateWPCronCrontabsUsesVhostPHPOnce(t *testing.T) {
	spool := t.TempDir()
	withWPCronSpoolDirs(t, spool)
	docroot := "/home/alice/public_html"
	managed := wpCronJobMarker + docroot + "\n" +
		wpCronJobLine("alice", docroot, WPCronFixOptions{
			IntervalMinutes: 15,
			PHPBin:          "/usr/local/bin/php",
		}) + "\n"
	if err := os.WriteFile(filepath.Join(spool, "alice"), []byte(managed), 0o600); err != nil {
		t.Fatal(err)
	}

	userdata := "example.com: alice==root==main==example.com==/home/alice/public_html==192.0.2.10:80==192.0.2.10:443====0==ea-php74\n"
	withMockOS(t, &mockOS{
		readDir: os.ReadDir,
		readFile: func(name string) ([]byte, error) {
			if name == userdataDomainsPath {
				return []byte(userdata), nil
			}
			return os.ReadFile(name)
		},
	})
	rec := &migrateCrontabMock{
		crontabs: map[string]string{"alice": managed},
		installs: map[string]string{},
	}
	withMockCmd(t, rec.mock())
	cfg := wpCronMigrateConfig()
	cfg.Performance.WPCronFix.PHPBin = ""

	if got := mustMigrateWPCronCrontabs(t, cfg); got != 1 {
		t.Fatalf("first migration pass = %d, want 1", got)
	}
	if got := rec.installs["alice"]; !strings.Contains(got, "'/opt/cpanel/ea-php74/root/usr/bin/php'") {
		t.Fatalf("migration did not install the vhost PHP path:\n%s", got)
	}
	if got := mustMigrateWPCronCrontabs(t, cfg); got != 0 {
		t.Errorf("second migration pass = %d, want 0", got)
	}
}
