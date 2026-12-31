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

// setupShieldDebian has the Shield enabled on a Debian host with running PHP-FPM
// 8.3 and 8.4. root is the host's file system.
func setupShieldDebian(t *testing.T, settings string) (inst *Installer, root string, commands *[]string) {
	t.Helper()
	shieldRestartMarker(t, platform.WSNginx)
	inst, _ = setupShieldInstall(t, "php_shield:\n  enabled: true\n"+settings+shieldPinIntegrity)
	if err := os.WriteFile(phpShieldPath, []byte(shieldContent), 0o644); err != nil {
		t.Fatal(err)
	}
	root = t.TempDir()
	linkFPMRoots(t, "/", "1", "83", "84")
	phpShieldIniDirGlobs = nil
	for _, pattern := range phpshield.IniDirGlobs {
		phpShieldIniDirGlobs = append(phpShieldIniDirGlobs, filepath.Join(root, pattern))
	}
	for pid, version := range map[string]string{"83": "8.3", "84": "8.4"} {
		etc := filepath.Join(root, "etc/php", version, "fpm")
		for path, body := range map[string]string{
			filepath.Join(root, "usr/sbin/php-fpm"+version):  "",
			filepath.Join(etc, "conf.d/10-opcache.ini"):      "zend_extension=opcache.so\n",
			filepath.Join(etc, "pool.d/www.conf"):            "[www]\nuser = www-data\n",
			filepath.Join(phpShieldProcRoot, pid, "status"):  "Uid:\t0\t0\t0\t0\n",
			filepath.Join(phpShieldProcRoot, pid, "cmdline"): "php-fpm: master process (" + filepath.Join(etc, "php-fpm.conf") + ")",
			filepath.Join(phpShieldProcRoot, pid, "stat"):    pid + " (php-fpm) S " + strings.Repeat("0 ", 18) + "0 0 0\n",
			filepath.Join(phpShieldProcRoot, pid, "cgroup"):  "0::/system.slice/php" + version + "-fpm.service\n",
		} {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink("/usr/sbin/php-fpm"+version, filepath.Join(phpShieldProcRoot, pid, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	commands = new([]string)
	inst.operations = &installerOperations{
		getuid:       func() int { return 0 },
		reloadApache: func() (bool, error) { return false, nil },
		runCommand: func(name string, args ...string) error {
			*commands = append(*commands, strings.Join(append([]string{name}, args...), " "))
			return nil
		},
	}
	return inst, root, commands
}

func TestShieldRestartsOnlyVerifiedHostServices(t *testing.T) {
	inst, root, commands := setupShieldDebian(t, "")
	dir := filepath.Dir(shieldFPMIni(root, "8.3"))
	if err := os.Remove(filepath.Join(phpShieldProcRoot, "83/root")); err != nil {
		t.Fatal(err)
	}
	if err := inst.restartShieldFPM([]string{dir}); err == nil || len(*commands) != 0 {
		t.Fatalf("unverified root: commands = %v, err = %v", *commands, err)
	}
	linkFPMRoots(t, t.TempDir(), "83")
	if err := inst.restartShieldFPM([]string{dir, filepath.Dir(shieldFPMIni(root, "8.4"))}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*commands, []string{"systemctl restart php8.4-fpm.service"}) {
		t.Fatalf("restarted %v", *commands)
	}
}

func shieldFPMIni(root, version string) string {
	return filepath.Join(root, "etc/php", version, "fpm/conf.d", phpshield.IniName)
}

func restrictShieldPool(t *testing.T, root, version string) string {
	t.Helper()
	pool := filepath.Join(root, "etc/php", version, "fpm/pool.d/www.conf")
	if err := os.WriteFile(pool, []byte("[www]\nphp_admin_value[open_basedir] = /var/www\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return pool
}

func TestEnablePHPShieldSkipsRestrictedPool(t *testing.T) {
	inst, root, commands := setupShieldDebian(t, "")
	pool := restrictShieldPool(t, root, "8.3")
	err := inst.EnablePHPShield()
	if err == nil || !strings.Contains(err.Error(), pool) || !strings.Contains(err.Error(), "/opt/csm/") {
		t.Fatalf("err = %v, want the pool file and the entry to add", err)
	}
	if _, statErr := os.Lstat(shieldFPMIni(root, "8.3")); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("restricted PHP got the setting: %v", statErr)
	}
	if _, statErr := os.Stat(shieldFPMIni(root, "8.4")); statErr != nil {
		t.Error(statErr)
	}
	if !slices.Equal(*commands, []string{"systemctl restart php8.4-fpm.service"}) {
		t.Errorf("commands = %v", *commands)
	}

	// A version that already loads the Shield is updated as before.
	if err := os.WriteFile(shieldFPMIni(root, "8.3"), []byte("auto_prepend_file = "+phpShieldPath+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := inst.EnablePHPShield(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(shieldFPMIni(root, "8.3")); string(got) != phpshield.IniContent(phpShieldPath, nil) {
		t.Errorf("existing setting not updated: %q", got)
	}
}

// A file at the managed name does not mean that PHP loads the Shield.
func TestEnablePHPShieldKeepsInactiveRestrictedSetting(t *testing.T) {
	for _, body := range []string{"; old\n", "auto_prepend_file = none\n"} {
		inst, root, commands := setupShieldDebian(t, "")
		pool := restrictShieldPool(t, root, "8.3")
		ini := shieldFPMIni(root, "8.3")
		if err := os.WriteFile(ini, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := inst.EnablePHPShield(); err == nil || !strings.Contains(err.Error(), pool) {
			t.Errorf("err = %v, want the restriction in %s", err, pool)
		}
		if got, err := os.ReadFile(ini); err != nil || string(got) != body {
			t.Errorf("restricted PHP setting changed: %q, %v", got, err)
		}
		if !slices.Equal(*commands, []string{"systemctl restart php8.4-fpm.service"}) {
			t.Errorf("restarted %v", *commands)
		}
	}
}

func TestEnablePHPShieldRequiresWorkerAccess(t *testing.T) {
	for _, directory := range []bool{false, true} {
		inst, root, commands := setupShieldDebian(t, "")
		path, mode := phpShieldPath, os.FileMode(0o600)
		if directory {
			path, mode = filepath.Dir(path), 0o700
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if err := inst.EnablePHPShield(); err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("error %v, want the inaccessible path %s", err, path)
		}
		if _, err := os.Lstat(shieldFPMIni(root, "8.3")); !errors.Is(err, os.ErrNotExist) || len(*commands) != 0 {
			t.Errorf("activated an inaccessible script: ini error %v, restarts %v", err, *commands)
		}
	}
}

// PHP-FPM settings say nothing about Apache's own PHP. Its accounts must not
// stay free to replace the Shield because of them.
func TestEnablePHPShieldLocksApacheBesideRestrictedPool(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, root string)
		locks int
	}{
		{"restricted PHP-FPM", func(t *testing.T, root string) { restrictShieldPool(t, root, "8.3") }, 1},
		{"module without a scan directory", func(t *testing.T, root string) {
			for path, body := range map[string]string{
				"usr/lib/apache2/modules/libphp8.4.so": "",
				"etc/php/8.4/apache2/php.ini":          "open_basedir = /srv\n",
			} {
				path = filepath.Join(root, path)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}, 0},
		{"restricted Apache site", func(t *testing.T, root string) {
			restrictShieldPool(t, root, "8.3")
			for path, body := range map[string]string{
				"usr/lib/apache2/modules/libphp8.4.so":    "",
				"etc/php/8.4/apache2/conf.d/10-a.ini":     "",
				"etc/apache2/sites-enabled/000-site.conf": "php_admin_value open_basedir /var/www\n",
			} {
				path = filepath.Join(root, path)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}, 0},
		{"failed write", func(t *testing.T, root string) {
			if err := os.Mkdir(shieldFPMIni(root, "8.3"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inst, root, _ := setupShieldDebian(t, shieldSyncPinned)
			withShieldPin(t, []string{"/home"}, func(context.Context, *config.Config) (checks.ShieldPinReport, error) {
				return checks.ShieldPinReport{}, nil
			})
			tc.setup(t, root)
			locks := 0
			inst.operations.apacheShield = func([]string) (webserver.ApacheShieldStatus, error) {
				locks++
				return webserver.ApacheShieldStatus{}, nil
			}
			if err := inst.EnablePHPShield(); err == nil {
				t.Error("the skipped version is not reported")
			}
			if locks != tc.locks {
				t.Errorf("Apache lock applied %d times, want %d", locks, tc.locks)
			}
		})
	}
}

// Only csm.yaml is edited, so a conf.d file can keep the Shield enabled. The
// daemon would then add it back without a word.
func TestDisablePHPShieldReportsDropinThatKeepsIt(t *testing.T) {
	inst, root, _ := setupShieldDebian(t, "")
	inst.operations.remove = os.Remove
	inst.operations.apacheShield = func([]string) (webserver.ApacheShieldStatus, error) { return webserver.ApacheShieldStatus{}, nil }
	if err := os.WriteFile(shieldFPMIni(root, "8.4"), []byte(phpshield.IniContent(phpShieldPath, nil)), 0o644); err != nil {
		t.Fatal(err)
	}
	confDir := filepath.Join(t.TempDir(), "conf.d")
	if err := os.Mkdir(confDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "50-shield.yaml"), []byte("php_shield:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := os.Args
	t.Cleanup(func() { os.Args = prev })
	os.Args = []string{"csm", "disable", "--config-dir", confDir}
	if err := inst.DisablePHPShield(); err == nil || !strings.Contains(err.Error(), confDir) {
		t.Fatalf("err = %v, want the conf.d directory", err)
	}
	if _, err := os.Lstat(shieldFPMIni(root, "8.4")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("setting still there: %v", err)
	}
	// A simultaneous failure must not hide that the daemon will undo disable.
	if err := os.WriteFile(shieldFPMIni(root, "8.4"), []byte(phpshield.IniContent(phpShieldPath, nil)), 0o644); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("restart failed")
	inst.operations.runCommand = func(string, ...string) error { return failed }
	if err := inst.DisablePHPShield(); !errors.Is(err, failed) || !strings.Contains(err.Error(), confDir) {
		t.Fatalf("err = %v, want the restart failure and the conf.d directory", err)
	}
}

func TestDisablePHPShieldReportsIncompleteDiscovery(t *testing.T) {
	inst, root, commands := setupShieldDebian(t, "")
	if err := inst.SyncPHPShield(); err != nil {
		t.Fatal(err)
	}
	*commands = nil
	loop := filepath.Join(root, "etc/php/8.3-link")
	if err := os.Symlink(filepath.Base(loop), loop); err != nil {
		t.Fatal(err)
	}
	if err := inst.DisablePHPShield(); err == nil || !strings.Contains(err.Error(), loop) {
		t.Fatalf("error %v, want the unreadable PHP installation", err)
	}
	for _, version := range []string{"8.3", "8.4"} {
		if _, err := os.Lstat(shieldFPMIni(root, version)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("PHP %s still configured: %v", version, err)
		}
	}
	if !slices.Equal(*commands, []string{"systemctl restart php8.3-fpm.service", "systemctl restart php8.4-fpm.service"}) {
		t.Errorf("restarted %v, want both accessible versions", *commands)
	}
	if cfg, err := inst.loadPHPShieldConfig(); err != nil || cfg.PHPShield.Enabled {
		t.Fatalf("sync remains enabled after partial disable, load error %v", err)
	}
}

func TestDisablePHPShieldReportsInvalidDropin(t *testing.T) {
	inst, _, _ := setupShieldDebian(t, "")
	if err := os.WriteFile(filepath.Join(os.Getenv("CSM_CONFIG_DIR"), "50-shield.yaml"), []byte("php_shield: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := inst.DisablePHPShield(); err == nil || !strings.Contains(err.Error(), "50-shield.yaml") {
		t.Fatalf("error %v, want the drop-in that prevented verification", err)
	}
}

// The package manager can keep the pool of a removed version. It serves
// nobody, so it must not fail the command.
func TestEnablePHPShieldIgnoresRestrictedRemovedPHP(t *testing.T) {
	inst, root, _ := setupShieldDebian(t, "")
	restrictShieldPool(t, root, "8.3")
	if err := os.Remove(filepath.Join(root, "usr/sbin/php-fpm8.3")); err != nil {
		t.Fatal(err)
	}
	if err := inst.EnablePHPShield(); err != nil {
		t.Fatal(err)
	}
	// Installing it again must not find a setting that stops its sites.
	if _, err := os.Lstat(shieldFPMIni(root, "8.3")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("setting left for the removed version: %v", err)
	}
}

func TestPHPShieldCoverageDoctorDistributionPHP(t *testing.T) {
	inst, root, _ := setupShieldDebian(t, "")
	cfg, _ := setupShieldCoverageDoctor(t, shieldContent, true)
	phpShieldIniDirGlobs = nil
	for _, pattern := range phpshield.IniDirGlobs {
		phpShieldIniDirGlobs = append(phpShieldIniDirGlobs, filepath.Join(root, pattern))
	}
	check := func() DoctorCheck {
		t.Helper()
		got := phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
		if len(got) != 1 {
			t.Fatalf("checks = %+v", got)
		}
		return got[0]
	}
	pool := restrictShieldPool(t, root, "8.3")
	if err := os.WriteFile(shieldFPMIni(root, "8.4"), []byte(phpshield.IniContent(phpShieldPath, nil)), 0o644); err != nil {
		t.Fatal(err)
	}
	got := check()
	if got.Status != "warn" || !strings.Contains(got.Message, filepath.Dir(shieldFPMIni(root, "8.3"))) || !strings.Contains(got.Message, pool) ||
		strings.Contains(got.Message, "8.4") || !strings.Contains(got.Fix, "/opt/csm/") || !strings.Contains(got.Fix, "csm enable --php-shield") {
		t.Fatalf("restricted pool: %+v", got)
	}
	if err := os.WriteFile(pool, []byte("[www]\nphp_admin_value[open_basedir] = /var/www:/opt/csm/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got = check()
	if got.Status != "warn" || !strings.Contains(got.Message, "/8.3/") || strings.Contains(got.Message, pool) {
		t.Fatalf("missing version: %+v", got)
	}
	inst.ConfigPath = shieldRestartConfig(t)
	if err := inst.EnablePHPShield(); err != nil {
		t.Fatal(err)
	}
	if got = check(); got.Status != "ok" {
		t.Fatalf("after enable: %+v", got)
	}
	if err := os.Chmod(phpShieldPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if got = check(); got.Status != "warn" || !strings.Contains(got.Fix, "permission") {
		t.Errorf("inaccessible script: %+v", got)
	}
	if err := os.Chmod(phpShieldPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pool, []byte("[www]\nphp_admin_value[auto_prepend_file] = none\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got = check(); got.Status != "warn" || !strings.Contains(got.Fix, "auto_prepend_file") || !strings.Contains(got.Message, "/8.3/") {
		t.Fatalf("pool replaces Shield: %+v", got)
	}
	if err := os.WriteFile(pool, []byte("[www]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Plesk's own PHP needs the operator, also beside covered PHP.
	prev := phpShieldManualIniDirGlobs
	t.Cleanup(func() { phpShieldManualIniDirGlobs = prev })
	phpShieldManualIniDirGlobs = []string{filepath.Join(root, "opt/plesk/php/*/etc/php.d")}
	plesk := filepath.Join(root, "opt/plesk/php/8.2/etc/php.d")
	bin := filepath.Join(root, "opt/plesk/php/8.2/bin")
	for _, dir := range []string{plesk, bin} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "php"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, managed := range [][]string{phpShieldIniDirGlobs, nil} {
		phpShieldIniDirGlobs = managed
		if got = check(); got.Status != "warn" || !strings.Contains(got.Message, plesk) || strings.Contains(got.Message, "no supported PHP") ||
			!strings.Contains(got.Fix, phpshield.IniName) {
			t.Fatalf("Plesk PHP without the Shield: %+v", got)
		}
	}
	if err := os.WriteFile(filepath.Join(plesk, phpshield.IniName), []byte("auto_prepend_file = "+phpShieldPath+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got = check(); got.Status != "ok" {
		t.Fatalf("Plesk PHP set up by hand: %+v", got)
	}
}

// A restart cannot help a version CSM left without the setting on purpose.
func TestFPMCoverageWarningLeavesOutRefusedVersions(t *testing.T) {
	_, root, _ := setupShieldDebian(t, "")
	dir := func(version string) string { return filepath.Dir(shieldFPMIni(root, version)) }
	masters, err := phpshield.FPMMasters(phpShieldProcRoot)
	warning, _ := fpmCoverageWarning(masters, err, nil, []string{dir("8.3")})
	if strings.Contains(warning, dir("8.3")) || !strings.Contains(warning, dir("8.4")) {
		t.Fatalf("warning = %q", warning)
	}
}
