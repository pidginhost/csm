package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Writing the Shield setting restarts the PHP-FPM services that read their
// ini before it, once each; an unchanged setting restarts nothing.
func TestShieldIniWriteRestartsStaleFPM(t *testing.T) {
	dir := t.TempDir()
	proc := t.TempDir()
	prevGlobs, prevProc, prevPath := phpShieldIniDirGlobs, phpShieldProcRoot, phpShieldPath
	t.Cleanup(func() { phpShieldIniDirGlobs, phpShieldProcRoot, phpShieldPath = prevGlobs, prevProc, prevPath })
	phpShieldIniDirGlobs, phpShieldProcRoot, phpShieldPath = []string{filepath.Join(dir, "*", "php.d")}, proc, filepath.Join(dir, "php_shield.php")
	files := map[string]string{filepath.Join(proc, "uptime"): "1000.00 123.00\n"}
	for pid, version := range map[string]string{"10": "ea-php82", "11": "ea-php83", "12": "ea-php82"} {
		if err := os.MkdirAll(filepath.Join(dir, version, "php.d"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(proc, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/usr/sbin/php-fpm", filepath.Join(proc, pid, "exe")); err != nil {
			t.Fatal(err)
		}
		files[filepath.Join(proc, pid, "status")] = "Uid:\t0\t0\t0\t0\n"
		files[filepath.Join(proc, pid, "cmdline")] = "php-fpm: master process (" + filepath.Join(dir, version, "php-fpm.conf") + ")"
		files[filepath.Join(proc, pid, "stat")] = pid + " (php-fpm) S " + strings.Repeat("0 ", 18) + "0 0 0\n"
		files[filepath.Join(proc, pid, "cgroup")] = "0::/system.slice/" + version + "-php-fpm.service\n"
	}
	for path, body := range files {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// ea-php83 already loads the current setting.
	if err := os.WriteFile(filepath.Join(dir, "ea-php83", "php.d", "zzz_csm_shield.ini"), []byte(phpShieldIniContent()), 0o644); err != nil {
		t.Fatal(err)
	}
	var restarted []string
	fail := false
	inst := &Installer{operations: &installerOperations{runCommand: func(name string, args ...string) error {
		restarted = append(restarted, name+" "+strings.Join(args, " "))
		if fail {
			return os.ErrPermission
		}
		return nil
	}}}

	deployed, changed, err := writePHPShieldIniFiles()
	if err != nil {
		t.Fatal(err)
	}
	if deployed != 2 || !slices.Equal(changed, []string{filepath.Join(dir, "ea-php82", "php.d")}) {
		t.Fatalf("deployed %d, changed %v", deployed, changed)
	}
	if err := inst.restartPHPFPM(changed); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(restarted, []string{"systemctl restart ea-php82-php-fpm.service"}) {
		t.Fatalf("restarted %v", restarted)
	}
	fail = true
	restarted = nil
	if err := inst.restartPHPFPM(changed); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("restart error = %v", err)
	}
	if !slices.Equal(restarted, []string{"systemctl restart ea-php82-php-fpm.service"}) {
		t.Errorf("failed restart attempted more than once: %v", restarted)
	}
	if _, changed, err := writePHPShieldIniFiles(); err != nil || len(changed) != 0 {
		t.Fatalf("unchanged setting rewritten: %v", changed)
	}
}

func TestShieldDisableRemovesAllDiscoveredSettings(t *testing.T) {
	t.Setenv("CSM_CONFIG_DIR", t.TempDir())
	_, dir := setupShieldCoverageDoctor(t, shieldContent, true)
	setupShieldAltFPM(t, dir)
	var restarted []string
	inst := &Installer{ConfigPath: filepath.Join(t.TempDir(), "csm.yaml"), operations: &installerOperations{
		getuid: func() int { return 0 },
		runCommand: func(name string, args ...string) error {
			if _, err := os.Lstat(filepath.Join(dir, "zzz_csm_shield.ini")); !os.IsNotExist(err) {
				t.Fatal("restarted before removing the ini")
			}
			restarted = append(restarted, name+" "+strings.Join(args, " "))
			return nil
		},
	}}
	if err := os.WriteFile(inst.ConfigPath, []byte("php_shield:\n  enabled: true\nintegrity:\n  binary_hash: ''\n  config_hash: ''\n  confd_hash: ''\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := inst.DisablePHPShield(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(restarted, []string{"systemctl restart alt-php83-fpm.service"}) {
		t.Fatalf("restarted %v", restarted)
	}
	for _, d := range []string{dir, filepath.Join(filepath.Dir(filepath.Dir(dir)), "ea-php84", "php.d")} {
		if _, err := os.Lstat(filepath.Join(d, "zzz_csm_shield.ini")); !os.IsNotExist(err) {
			t.Errorf("setting left in %s: %v", d, err)
		}
	}
}

func TestShieldIniWriteDoesNotFollowLinks(t *testing.T) {
	_, dir := setupShieldCoverageDoctor(t, shieldContent, false)
	target := filepath.Join(t.TempDir(), "other.ini")
	if err := os.WriteFile(target, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "zzz_csm_shield.ini")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := writePHPShieldIniFiles(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "preserve" {
		t.Errorf("modified link target: %v", err)
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		t.Errorf("missing regular Shield ini: %v", err)
	}
}

// LiteSpeed keeps detached PHP processes running; touching its restart file
// makes them read the new setting. Without LiteSpeed nothing is created.
func TestShieldIniChangeRestartsLiteSpeedPHP(t *testing.T) {
	prevProc, prevFile := phpShieldProcRoot, phpShieldLSPHPRestartFile
	t.Cleanup(func() { phpShieldProcRoot, phpShieldLSPHPRestartFile = prevProc, prevFile })
	phpShieldProcRoot = t.TempDir()
	if err := os.WriteFile(filepath.Join(phpShieldProcRoot, "uptime"), []byte("1000.00 123.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inst := &Installer{operations: &installerOperations{runCommand: func(string, ...string) error { return nil }}}

	phpShieldLSPHPRestartFile = filepath.Join(t.TempDir(), "missing", ".lsphp_restart.txt")
	if err := inst.restartPHPFPM([]string{"/opt/alt/php83/etc/php.d"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(phpShieldLSPHPRestartFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created a restart file without LiteSpeed: %v", err)
	}

	phpShieldLSPHPRestartFile = filepath.Join(t.TempDir(), ".lsphp_restart.txt")
	if err := os.WriteFile(phpShieldLSPHPRestartFile, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(phpShieldLSPHPRestartFile, old, old); err != nil {
		t.Fatal(err)
	}
	if err := inst.restartPHPFPM(nil); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(phpShieldLSPHPRestartFile); info.ModTime().After(old.Add(time.Minute)) {
		t.Fatal("unchanged setting restarted LiteSpeed PHP")
	}
	if err := inst.restartPHPFPM([]string{"/opt/alt/php83/etc/php.d"}); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(phpShieldLSPHPRestartFile); !info.ModTime().After(old.Add(time.Minute)) {
		t.Fatal("LiteSpeed PHP not restarted")
	}
}
