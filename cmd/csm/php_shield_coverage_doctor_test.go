package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/health"
	"github.com/pidginhost/csm/internal/integration/webserver"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
)

// setupShieldCoverageDoctor installs shield as the Shield script and makes
// two installed PHP versions, the first with the Shield's ini file.
func setupShieldCoverageDoctor(t *testing.T, shield string, bothLoad bool) (cfg *config.Config, unloaded string) {
	t.Helper()
	prevInspect := inspectApacheShield
	prevPresent := apacheShieldPresent
	t.Cleanup(func() { apacheShieldPresent = prevPresent })
	apacheShieldPresent = func(platform.Info) bool { return false }
	prevDirs := shieldPinDirs
	t.Cleanup(func() { inspectApacheShield, shieldPinDirs = prevInspect, prevDirs })
	shieldPinDirs = func(*config.Config) []string { return []string{"/home"} }
	inspectApacheShield = func(platform.Info, []string) (webserver.ApacheShieldStatus, error) {
		return webserver.ApacheShieldStatus{}, nil
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "php_shield.php")
	if err := os.WriteFile(script, []byte(shield), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded := filepath.Join(dir, "ea-php84", "php.d")
	unloaded = filepath.Join(dir, "alt-php83", "php.d")
	for _, d := range []string{loaded, unloaded, filepath.Join(dir, "usr", "bin")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Both ini directories belong to the installation in dir.
	if err := os.WriteFile(filepath.Join(dir, "usr", "bin", "php"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{loaded, unloaded}[:map[bool]int{false: 1, true: 2}[bothLoad]] {
		if err := os.WriteFile(filepath.Join(d, "zzz_csm_shield.ini"), []byte("auto_prepend_file = "+script+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	prevScript, prevGlobs, prevProc := phpShieldPath, phpShieldIniDirGlobs, phpShieldProcRoot
	t.Cleanup(func() { phpShieldPath, phpShieldIniDirGlobs, phpShieldProcRoot = prevScript, prevGlobs, prevProc })
	prevManual := phpShieldManualIniDirGlobs
	t.Cleanup(func() { phpShieldManualIniDirGlobs = prevManual })
	phpShieldManualIniDirGlobs = nil
	phpShieldPath, phpShieldProcRoot = script, t.TempDir()
	if err := os.WriteFile(filepath.Join(phpShieldProcRoot, "uptime"), []byte("1000.00 123.00\n"), 0600); err != nil {
		t.Fatal(err)
	}
	phpShieldIniDirGlobs = []string{filepath.Join(dir, "*php[0-9]*", "php.d")}
	cfg = &config.Config{}
	cfg.PHPShield.Enabled = true
	return cfg, unloaded
}

func TestPHPShieldCoverageDoctor(t *testing.T) {
	const override = "/home/alice/public_html/.user.ini"
	for _, tc := range []struct {
		name, shield    string
		bothLoad        bool
		shieldOff       []string
		status, message string
	}{
		{"covered", shieldContent, true, nil, "ok", "every detected PHP version"},
		{"php version without the shield", shieldContent, false, nil, "warn", "alt-php83"},
		{"open override", shieldContent, true, []string{override}, "warn", override},
		{"old shield cannot load plugin preludes", "<?php // 2.2.0 '/opt/csm/shield/exempt'", true, nil, "warn", "older than this CSM"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := setupShieldCoverageDoctor(t, tc.shield, tc.bothLoad)
			checks := phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{PHPShieldOff: tc.shieldOff})
			if len(checks) != 1 || checks[0].Name != "php shield: coverage" {
				t.Fatalf("checks = %+v", checks)
			}
			if checks[0].Status != tc.status || !strings.Contains(checks[0].Message, tc.message) {
				t.Fatalf("check = %+v, want %s containing %q", checks[0], tc.status, tc.message)
			}
			if tc.status == "warn" && checks[0].Fix == "" {
				t.Fatal("warning without a fix")
			}
		})
	}
}

func TestPHPShieldCoverageDoctorSkipsWhenOff(t *testing.T) {
	cfg, _ := setupShieldCoverageDoctor(t, shieldContent, false)
	cfg.PHPShield.Enabled = false
	if checks := phpShieldCoverageDoctorChecks(cfg, nil); len(checks) != 0 {
		t.Fatalf("checks with the Shield off = %+v", checks)
	}
}

// An enabled Shield whose script is gone, or a PHP version whose Shield ini
// no longer loads it, protects nothing there; doctor says so.
func TestPHPShieldCoverageDoctorUnprotected(t *testing.T) {
	cfg, _ := setupShieldCoverageDoctor(t, shieldContent, true)
	if err := os.Remove(phpShieldPath); err != nil {
		t.Fatal(err)
	}
	checks := phpShieldCoverageDoctorChecks(cfg, nil)
	if len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, "missing") {
		t.Fatalf("missing script: %+v", checks)
	}

	cfg, unloaded := setupShieldCoverageDoctor(t, shieldContent, true)
	if err := os.WriteFile(filepath.Join(unloaded, "zzz_csm_shield.ini"), []byte("; emptied\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	checks = phpShieldCoverageDoctorChecks(cfg, nil)
	if len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, unloaded) {
		t.Fatalf("emptied ini: %+v", checks)
	}
}

// A removed PHP version leaves its ini directory behind. It serves no request,
// so doctor reports it only while a PHP-FPM started before the removal runs.
func TestPHPShieldCoverageDoctorRemovedPHP(t *testing.T) {
	cfg, installed := setupShieldCoverageDoctor(t, shieldContent, true)
	leftover := filepath.Join(t.TempDir(), "ea-php74", "root", "etc", "php.d")
	if err := os.MkdirAll(leftover, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../php.ini", filepath.Join(leftover, "default.ini")); err != nil {
		t.Fatal(err)
	}
	phpShieldIniDirGlobs = append(slices.Clone(phpShieldIniDirGlobs), leftover)
	checks := phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
	if len(checks) != 1 || checks[0].Status != "ok" {
		t.Fatalf("removed PHP version: %+v", checks)
	}

	setupShieldAltFPM(t, leftover)
	checks = phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
	if len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, leftover) {
		t.Fatalf("removed PHP version still running: %+v", checks)
	}

	if err := os.Remove(filepath.Join(installed, phpshield.IniName)); err != nil {
		t.Fatal(err)
	}
	checks = phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
	if len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, installed) || !strings.Contains(checks[0].Message, leftover) {
		t.Fatalf("missing concurrent PHP-FPM warning: %+v", checks)
	}

	phpShieldIniDirGlobs = []string{leftover}
	checks = phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
	if len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, "no supported PHP") || !strings.Contains(checks[0].Message, leftover) {
		t.Fatalf("only a removed PHP version: %+v", checks)
	}
}

func TestPHPShieldPinDoctorRemovedPHP(t *testing.T) {
	cfg, _ := setupShieldCoverageDoctor(t, shieldContent, true)
	cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanHtaccess = true, true
	cfg.AutoResponse.DryRun = new(false)
	withShieldPin(t, []string{"/home"}, nil)
	if _, _, err := writePHPShieldIniFiles([]string{"/home"}); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "php74", "etc", "php.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	phpShieldIniDirGlobs = append(phpShieldIniDirGlobs, dir)
	if got := phpShieldPinDoctorChecks(cfg); len(got) != 1 || got[0].Status != "ok" {
		t.Fatalf("removed version reported as unpinned: %+v", got)
	}
	setupShieldAltFPM(t, dir)
	if got := phpShieldPinDoctorChecks(cfg); len(got) != 1 || got[0].Status != "warn" || !strings.Contains(got[0].Message, "/home") {
		t.Fatalf("missed running unpinned version: %+v", got)
	}
}

// Install keeps writing to the directory of a removed PHP version, and
// disable has to take that setting out again.
func TestShieldSettingsInRemovedPHPDirAreCleanedUp(t *testing.T) {
	shieldRestartMarker(t, platform.WSApache)
	configPath := shieldRestartConfig(t)
	_, dir := setupShieldCoverageDoctor(t, shieldContent, true)
	if err := os.RemoveAll(filepath.Join(filepath.Dir(filepath.Dir(dir)), "usr")); err != nil {
		t.Fatal(err)
	}
	if _, _, installed := phpshield.IniCoverage(phpShieldIniDirGlobs, phpShieldPath); installed {
		t.Fatal("fixture still has PHP installed")
	}
	if deployed, _, err := writePHPShieldIniFiles([]string{"/home"}); err != nil || deployed != 2 {
		t.Fatalf("deployed = %d, %v", deployed, err)
	}
	ini := filepath.Join(dir, "zzz_csm_shield.ini")
	if body, err := os.ReadFile(ini); err != nil || !slices.Equal(phpshield.PinnedDirs(body, phpShieldPath), []string{"/home"}) {
		t.Fatalf("pins not updated: %q, %v", body, err)
	}
	inst := &Installer{ConfigPath: configPath, operations: &installerOperations{
		getuid:     func() int { return 0 },
		runCommand: func(string, ...string) error { return nil },
	}}
	if err := inst.DisablePHPShield(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(ini); !os.IsNotExist(err) {
		t.Fatalf("setting left behind: %v", err)
	}
}

func TestShieldDoctorOfflineSiteCoverage(t *testing.T) {
	cfg, _ := setupShieldCoverageDoctor(t, shieldContent, true)
	checks := phpShieldCoverageDoctorChecks(cfg, nil)
	if len(checks) != 1 || strings.Contains(checks[0].Message, "no site setting") {
		t.Fatalf("reported site coverage without a snapshot: %+v", checks)
	}
}

// A PHP-FPM master that started before its Shield ini was written has not
// loaded the Shield; doctor names the service to restart.
func TestPHPShieldCoverageDoctorStaleFPM(t *testing.T) {
	cfg, unloaded := setupShieldCoverageDoctor(t, shieldContent, true)
	setupShieldAltFPM(t, unloaded)
	checks := phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
	if len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, unloaded) || !strings.Contains(checks[0].Fix, "systemctl restart alt-php83-fpm.service") {
		t.Fatalf("stale PHP-FPM: %+v", checks)
	}
	const override = "/home/alice/public_html/.user.ini"
	checks = phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{PHPShieldOff: []string{override}})
	if len(checks) != 1 || !strings.Contains(checks[0].Message, override) || !strings.Contains(checks[0].Message, unloaded) {
		t.Fatalf("missing concurrent site or PHP-FPM warning: %+v", checks)
	}
}

func TestShieldDoctorIncompleteFPMScan(t *testing.T) {
	cfg, _ := setupShieldCoverageDoctor(t, shieldContent, true)
	phpShieldProcRoot = filepath.Join(t.TempDir(), "missing")
	checks := phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
	if len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, "PHP-FPM") || checks[0].Fix == "" {
		t.Fatalf("incomplete process scan: %+v", checks)
	}
}

func setupShieldAltFPM(t *testing.T, iniDir string) {
	t.Helper()
	linkFPMRoots(t, "/", "1")
	setupShieldFPMInRoot(t, "/", "42", filepath.Join(filepath.Dir(iniDir), "php-fpm.conf"), "0")
}

func setupShieldFPMInRoot(t *testing.T, root, pid, conf, startTicks string) {
	t.Helper()
	linkFPMRoots(t, root, pid)
	master := filepath.Join(phpShieldProcRoot, pid)
	if err := os.Symlink("/usr/sbin/php-fpm", filepath.Join(master, "exe")); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		filepath.Join(master, "status"):  "Uid:\t0\t0\t0\t0\n",
		filepath.Join(master, "cmdline"): "php-fpm: master process (" + conf + ")",
		filepath.Join(master, "stat"):    pid + " (php-fpm) S " + strings.Repeat("0 ", 18) + startTicks + " 0 0\n",
		filepath.Join(master, "cgroup"):  "0::/system.slice/alt-php83-fpm.service\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func linkFPMRoots(t *testing.T, root string, pids ...string) {
	t.Helper()
	for _, pid := range pids {
		dir := filepath.Join(phpShieldProcRoot, pid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(root, filepath.Join(dir, "root")); err != nil {
			t.Fatal(err)
		}
	}
}

// Open findings can include inactive guards and rules that also route requests.
func TestShieldDoctorKeptOverrideFix(t *testing.T) {
	cfg, _ := setupShieldCoverageDoctor(t, shieldContent, true)
	for _, enabled := range []bool{false, true} {
		cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanHtaccess = true, enabled
		cfg.AutoResponse.DryRun = new(false)
		checks := phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{PHPShieldOff: []string{"/home/alice/public_html/.htaccess"}})
		if len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, "may") ||
			!strings.Contains(checks[0].Fix, "review") || strings.Contains(checks[0].Fix, "remove") ||
			strings.Contains(checks[0].Fix, "enable auto_response") == enabled {
			t.Fatalf("clean_htaccess=%v: checks = %+v", enabled, checks)
		}
	}
}

// A host can run only a PHP-FPM of its own, whose pools load the Shield. That
// PHP is covered although CSM knows none of its ini directories.
func TestPHPShieldCoverageDoctorCountsPoolsThatLoadTheShield(t *testing.T) {
	setup := func(prepend string) (*config.Config, string, string) {
		cfg, _ := setupShieldCoverageDoctor(t, shieldContent, true)
		if prepend == "" {
			prepend = phpShieldPath
		}
		phpShieldIniDirGlobs = nil
		ini := filepath.Join(t.TempDir(), "etc", "php.d")
		root := setupShieldPool(t, ini, "[www]\nphp_admin_value[auto_prepend_file] = "+prepend+"\n")
		return cfg, ini, root
	}

	cfg, _, _ := setup("/srv/waf.php")
	if checks := phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{}); len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, "no supported PHP installation") {
		t.Fatalf("pool without the Shield: %+v", checks)
	}
	cfg, ini, root := setup("")
	checks := phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
	if len(checks) != 1 || checks[0].Status != "ok" || !strings.Contains(checks[0].Message, "pool") {
		t.Fatalf("pool that loads the Shield: %+v", checks)
	}
	// Those pools say nothing about another PHP-FPM on the host, but one in a
	// container is not this host's to cover.
	const other = "/srv/other/php-fpm.conf"
	for _, tc := range []struct{ root, status string }{{t.TempDir(), "ok"}, {root, "warn"}} {
		setupShieldFPMInRoot(t, tc.root, "44", other, "100000")
		checks = phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
		if len(checks) != 1 || checks[0].Status != tc.status || (tc.status == "warn") != strings.Contains(checks[0].Message, other) {
			t.Errorf("another PHP-FPM, want %s: %+v", tc.status, checks)
		} else if tc.status == "warn" && (!strings.Contains(checks[0].Fix, "open_basedir") || !strings.Contains(checks[0].Fix, phpShieldPath)) {
			t.Errorf("missing access check before configuring the pool: %q", checks[0].Fix)
		}
		if err := os.RemoveAll(filepath.Join(phpShieldProcRoot, "44")); err != nil {
			t.Fatal(err)
		}
	}
	// A directory set up by hand is covered by the pools of the PHP that reads it.
	phpShieldManualIniDirGlobs = []string{ini}
	if err := os.MkdirAll(ini, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(filepath.Dir(filepath.Dir(ini)), "sbin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "php-fpm"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	checks = phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
	if len(checks) != 1 || checks[0].Status != "ok" {
		t.Fatalf("directory of a pool that loads the Shield: %+v", checks)
	}

	// Another master can share the scan directory without sharing the pool settings.
	second := filepath.Join(filepath.Dir(ini), "second.conf")
	if err := os.WriteFile(filepath.Join(root, second), []byte("[second]\nuser = web\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setupShieldFPMInRoot(t, root, "43", second, "100000")
	checks = phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
	if len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, "does not manage the PHP that reads "+ini) {
		t.Fatalf("one covered master hid another master's missing setting: %+v", checks)
	}
}

// On hosts with site PHP, a private service such as WHM's PHP-FPM is
// outside the installations doctor checks.
func TestShieldDoctorPoolWarningWithDetectedPHP(t *testing.T) {
	cfg, _ := setupShieldCoverageDoctor(t, shieldContent, true)
	root := setupShieldPool(t, filepath.Join(t.TempDir(), "php.d"), "[www]\nphp_value[auto_prepend_file] = "+phpShieldPath+"\n")
	const service = "/usr/local/cpanel/etc/php-fpm.conf"
	setupShieldFPMInRoot(t, root, "43", service, "100000")
	check := func(name string, count int) {
		t.Helper()
		got := phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
		if len(got) != count || got[count-1].Name != "php shield: coverage" || got[count-1].Status != "ok" || strings.Contains(got[count-1].Message, service) {
			t.Errorf("%s: unexpected coverage for a private service: %+v", name, got)
		}
	}
	check("managed ini", 1)
	phpShieldIniDirGlobs, phpShieldManualIniDirGlobs = nil, phpShieldIniDirGlobs
	check("manual ini", 1)
	phpShieldManualIniDirGlobs = nil
	module := webserver.ApacheShieldStatus{Module: "php_module", Running: true}
	inspectApacheShield = func(platform.Info, []string) (webserver.ApacheShieldStatus, error) {
		return module, nil
	}
	check("Apache module without a lock", 2)
	cfg.AutoResponse.Enabled, cfg.AutoResponse.CleanHtaccess, cfg.AutoResponse.DryRun = true, true, new(false)
	module.Installed, module.Loaded = true, true
	check("Apache module with a lock", 2)
}

func TestShieldDoctorPoolWarningNamesUnknownConfigsOnce(t *testing.T) {
	cfg, _ := setupShieldCoverageDoctor(t, shieldContent, true)
	phpShieldIniDirGlobs = nil
	// A stale Apache lock does not establish that the host runs mod_php.
	inspectApacheShield = func(platform.Info, []string) (webserver.ApacheShieldStatus, error) {
		return webserver.ApacheShieldStatus{Installed: true}, nil
	}
	root := setupShieldPool(t, filepath.Join(t.TempDir(), "php.d"), "[www]\nphp_value[auto_prepend_file] = "+phpShieldPath+"\n")
	const conf = "/srv/other\tphp/php-fpm.conf"
	for _, pid := range []string{"43", "44"} {
		setupShieldFPMInRoot(t, root, pid, conf, "100000")
	}
	got := phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
	if len(got) != 2 || got[0].Name != "php shield: Apache module" || got[0].Status != "warn" ||
		got[1].Name != "php shield: coverage" || got[1].Status != "warn" ||
		strings.Contains(got[1].Message, conf) || strings.Count(got[1].Message, `/srv/other\tphp/php-fpm.conf`) != 1 {
		t.Errorf("want one escaped configuration path alongside the stale lock warning: %+v", got)
	}
}

// A master can still be running with a valid Shield ini after its package
// was removed. Its configuration is known even without a PHP binary on disk.
func TestShieldDoctorPoolWarningRespectsRunningIni(t *testing.T) {
	cfg, dir := setupShieldCoverageDoctor(t, shieldContent, true)
	if err := os.Remove(filepath.Join(filepath.Dir(filepath.Dir(dir)), "usr/bin/php")); err != nil {
		t.Fatal(err)
	}
	root := setupShieldPool(t, filepath.Join(t.TempDir(), "php.d"), "[www]\nphp_value[auto_prepend_file] = "+phpShieldPath+"\n")
	conf := filepath.Join(filepath.Dir(dir), "php-fpm.conf")
	setupShieldFPMInRoot(t, root, "43", conf, "100000")
	got := phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
	if len(got) != 1 || got[0].Status != "ok" {
		t.Errorf("master started after its Shield ini: %+v", got)
	}
	setupShieldFPMInRoot(t, root, "44", conf, "0")
	got = phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
	if len(got) != 1 || got[0].Status != "warn" || !strings.Contains(got[0].Message, dir) ||
		!strings.Contains(got[0].Fix, "systemctl restart") || strings.Contains(got[0].Fix, "php_admin_value") {
		t.Errorf("stale master should need only a restart: %+v", got)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	got = phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
	if len(got) != 1 || got[0].Status != "warn" || strings.Count(got[0].Message, dir) != 1 || strings.Contains(got[0].Message, conf) {
		t.Errorf("missing ini directory should be reported once: %+v", got)
	}
}

// Mirror the script and configuration below a proc root so workers can
// traverse their paths without access to the test runner's private directory.
func setupShieldPool(t *testing.T, ini, body string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "root")
	conf := filepath.Join(filepath.Dir(ini), "php-fpm.conf")
	if err := os.MkdirAll(filepath.Dir(conf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{phpShieldPath, conf} {
		dst := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(path, dst); err != nil {
			t.Fatal(err)
		}
	}
	// Discovery rounds uptime up by a centisecond. The configuration's
	// status change time must predate even that lower bound on startup.
	time.Sleep(20 * time.Millisecond)
	linkFPMRoots(t, root, "1")
	setupShieldFPMInRoot(t, root, "42", conf, "100000")
	return root
}

// A pool's setting covers only that PHP-FPM. A web server can replace it
// and other PHP handlers may share the same scan directory.
func TestShieldPoolDoesNotHideOtherCoverageWarnings(t *testing.T) {
	for _, tc := range []struct {
		name, ini, program, other string
		manual                    bool
	}{
		{"Debian", "etc/php/8.4/fpm/conf.d", "usr/sbin/php-fpm8.4", "", false},
		{"Plesk", "opt/plesk/php/8.4/etc/php.d", "opt/plesk/php/8.4/sbin/php-fpm", "opt/plesk/php/8.4/bin/php-cgi", true},
		{"EasyApache", "opt/cpanel/ea-php84/root/etc/php.d", "opt/cpanel/ea-php84/root/usr/sbin/php-fpm", "opt/cpanel/ea-php84/root/usr/bin/php", false},
		{"Remi", "etc/opt/remi/php84/php.d", "opt/remi/php84/root/usr/sbin/php-fpm", "opt/remi/php84/root/usr/lib64/httpd/modules/libphp.so", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := setupShieldCoverageDoctor(t, shieldContent, true)
			root := t.TempDir()
			ini := filepath.Join(root, tc.ini)
			if err := os.MkdirAll(ini, 0o755); err != nil {
				t.Fatal(err)
			}
			put := func(path, body string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			put(filepath.Join(root, tc.program), "")
			if tc.name == "Remi" {
				put(filepath.Join(root, "opt/remi/php84/root/usr/bin/php"), "")
			}
			phpShieldIniDirGlobs, phpShieldManualIniDirGlobs = []string{ini}, nil
			if tc.manual {
				phpShieldIniDirGlobs, phpShieldManualIniDirGlobs = nil, []string{ini}
			}
			setupShieldPool(t, ini, "[www]\nphp_value[auto_prepend_file] = "+phpShieldPath+"\n")
			check := func(want string) {
				t.Helper()
				got := phpShieldCoverageDoctorChecks(cfg, &health.Snapshot{})
				if len(got) != 1 || got[0].Status != want || want == "warn" && !strings.Contains(got[0].Message, ini) {
					t.Fatalf("want %s for %s, got %+v", want, ini, got)
				}
			}
			check("ok")
			if tc.other != "" {
				put(filepath.Join(root, tc.other), "")
				check("warn")
				if err := os.Remove(filepath.Join(root, tc.other)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name != "EasyApache" {
				put(filepath.Join(root, "etc/nginx/fastcgi_params"), "fastcgi_param PHP_ADMIN_VALUE auto_prepend_file=none;\n")
				check("warn")
			}
		})
	}
}
