package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
)

func shieldRestartMarker(t *testing.T, server platform.WebServer) string {
	t.Helper()
	platform.ResetForTest()
	platform.SetOverrides(platform.Overrides{WebServer: &server})
	t.Cleanup(platform.ResetForTest)
	prev := phpShieldLSPHPRestartFile
	t.Cleanup(func() { phpShieldLSPHPRestartFile = prev })
	phpShieldLSPHPRestartFile = filepath.Join(t.TempDir(), ".lsphp_restart.txt")
	return phpShieldLSPHPRestartFile
}

func shieldRestartConfig(t *testing.T) string {
	t.Helper()
	t.Setenv("CSM_CONFIG_DIR", t.TempDir())
	path := filepath.Join(t.TempDir(), "csm.yaml")
	if err := os.WriteFile(path, []byte("php_shield:\n  enabled: true\nintegrity:\n  binary_hash: ''\n  config_hash: ''\n  confd_hash: ''\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Writing the Shield setting restarts the PHP-FPM services that read their
// ini before it, once each; an unchanged setting restarts nothing.
func TestShieldIniWriteRestartsStaleFPM(t *testing.T) {
	marker := shieldRestartMarker(t, platform.WSApache)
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
	if err := os.WriteFile(filepath.Join(dir, "ea-php83", "php.d", "zzz_csm_shield.ini"), []byte(phpshield.IniContent(phpShieldPath, nil)), 0o644); err != nil {
		t.Fatal(err)
	}
	var restarted []string
	fail := false
	inst := &Installer{ConfigPath: shieldRestartConfig(t), operations: &installerOperations{runCommand: func(name string, args ...string) error {
		restarted = append(restarted, name+" "+strings.Join(args, " "))
		if fail {
			return os.ErrPermission
		}
		return nil
	}}}

	deployed, changed, err := writePHPShieldIniFiles(nil)
	if err != nil {
		t.Fatal(err)
	}
	if deployed != 2 || !slices.Equal(changed, []string{filepath.Join(dir, "ea-php82", "php.d")}) {
		t.Fatalf("deployed %d, changed %v", deployed, changed)
	}
	if err := inst.restartShieldPHP(changed); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(restarted, []string{"systemctl restart ea-php82-php-fpm.service"}) {
		t.Fatalf("restarted %v", restarted)
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("requested a LiteSpeed restart on Apache: %v", err)
	}
	fail = true
	restarted = nil
	if err := inst.restartShieldPHP(changed); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("restart error = %v", err)
	}
	if !slices.Equal(restarted, []string{"systemctl restart ea-php82-php-fpm.service"}) {
		t.Errorf("failed restart attempted more than once: %v", restarted)
	}
	if _, changed, err := writePHPShieldIniFiles(nil); err != nil || len(changed) != 0 {
		t.Fatalf("unchanged setting rewritten: %v", changed)
	}
}

func TestShieldDisableRemovesAllDiscoveredSettings(t *testing.T) {
	marker := shieldRestartMarker(t, platform.WSApache)
	configPath := shieldRestartConfig(t)
	if err := os.WriteFile(filepath.Join(os.Getenv("CSM_CONFIG_DIR"), "server.yaml"), []byte("web_server:\n  type: litespeed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, dir := setupShieldCoverageDoctor(t, shieldContent, true)
	setupShieldAltFPM(t, dir)
	var restarted []string
	inst := &Installer{ConfigPath: configPath, operations: &installerOperations{
		getuid: func() int { return 0 },
		runCommand: func(name string, args ...string) error {
			if _, err := os.Lstat(filepath.Join(dir, "zzz_csm_shield.ini")); !os.IsNotExist(err) {
				t.Error("restarted before removing the ini")
			}
			restarted = append(restarted, name+" "+strings.Join(args, " "))
			return nil
		},
	}}
	var disableErr error
	output := captureStdout(t, func() { disableErr = inst.DisablePHPShield() })
	if disableErr != nil {
		t.Fatal(disableErr)
	}
	if info, err := os.Lstat(marker); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("missing LiteSpeed restart request: %v, %v", info, err)
	}
	if !strings.Contains(output, "LiteSpeed PHP restart requested") || strings.Contains(output, "restart lsws") {
		t.Errorf("misleading restart instructions: %q", output)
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

func shieldUninstallFixture(t *testing.T) (*Installer, string, string, *[]string) {
	t.Helper()
	shieldRestartMarker(t, platform.WSApache)
	_, dir := setupShieldCoverageDoctor(t, shieldContent, true)
	setupShieldAltFPM(t, dir)
	root := filepath.Dir(filepath.Dir(dir))
	other := filepath.Join(root, "ea-php84", "php.d")
	var events []string
	inst := uninstallRecorder(&events, func() error { return nil })
	inst.BinaryPath = filepath.Join(t.TempDir(), "csm")
	inst.CommandPath = ""
	inst.ConfigPath = shieldRestartConfig(t)
	inst.operations.glob = nil // Use the real discovery code on the temporary tree.
	inst.operations.remove = func(path string) error {
		events = append(events, "remove "+path)
		if path == phpShieldPath || filepath.Base(path) == "zzz_csm_shield.ini" {
			if !strings.HasPrefix(filepath.Clean(path), root+"/") {
				t.Fatalf("unexpected Shield removal outside fixture: %s", path)
			}
			return os.Remove(path)
		}
		return nil
	}
	inst.operations.runCommand = func(name string, args ...string) error {
		if name == "systemctl" && len(args) == 2 && args[0] == "restart" {
			events = append(events, "restart "+args[1])
		}
		return nil
	}
	return inst, dir, other, &events
}

func TestUninstallRemovesShieldSettingsBeforeTheScript(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "restart fails"}[fail], func(t *testing.T) {
			inst, dir, other, events := shieldUninstallFixture(t)
			var restarted []string
			inst.operations.runCommand = func(name string, args ...string) error {
				if name != "systemctl" || len(args) != 2 || args[0] != "restart" {
					return nil
				}
				for _, d := range []string{dir, other} {
					if _, err := os.Lstat(filepath.Join(d, "zzz_csm_shield.ini")); !os.IsNotExist(err) {
						t.Errorf("setting left in %s at restart: %v", d, err)
					}
				}
				if _, err := os.Stat(phpShieldPath); err != nil {
					t.Errorf("script gone before restart: %v", err)
				}
				restarted = append(restarted, args[1])
				if fail {
					return os.ErrPermission
				}
				return nil
			}
			var uninstallErr error
			out := captureStdout(t, func() { uninstallErr = inst.Uninstall(false) })
			if uninstallErr != nil {
				t.Fatal(uninstallErr)
			}
			if !slices.Equal(restarted, []string{"alt-php83-fpm.service"}) {
				t.Fatalf("restarted %v", restarted)
			}
			if fail && (!strings.Contains(out, "Warning:") || !strings.Contains(out, "restart alt-php83-fpm.service manually")) {
				t.Errorf("missing manual restart warning: %s", out)
			}
			if _, err := os.Stat(phpShieldPath); !os.IsNotExist(err) || !slices.Contains(*events, "remove "+inst.BinaryPath) {
				t.Fatalf("incomplete uninstall: script stat %v, events %v", err, *events)
			}
		})
	}
}

func TestUninstallRestartsChangedPHPOnPartialRemoval(t *testing.T) {
	inst, dir, other, events := shieldUninstallFixture(t)
	remove := inst.operations.remove
	inst.operations.remove = func(path string) error {
		if path == filepath.Join(other, "zzz_csm_shield.ini") {
			return os.ErrPermission
		}
		return remove(path)
	}
	if err := inst.Uninstall(false); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("uninstall error = %v", err)
	}
	if _, err := os.Stat(phpShieldPath); err != nil {
		t.Fatal("lost the script while a setting remains")
	}
	if _, err := os.Stat(filepath.Join(dir, "zzz_csm_shield.ini")); !os.IsNotExist(err) ||
		!slices.Contains(*events, "restart alt-php83-fpm.service") {
		t.Fatalf("partial removal left stale PHP workers: %v", *events)
	}
}

func TestUninstallFindsShieldAliasesBeforeRemoval(t *testing.T) {
	inst, dir, _, events := shieldUninstallFixture(t)
	root := filepath.Dir(filepath.Dir(dir))
	if err := os.Symlink(filepath.Dir(dir), filepath.Join(root, "lsphp83")); err != nil {
		t.Fatal(err)
	}
	phpShieldIniDirGlobs = []string{filepath.Join(root, "lsphp*", "php.d"), filepath.Join(root, "*-php*", "php.d")}
	if err := inst.Uninstall(false); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(*events, "restart alt-php83-fpm.service") {
		t.Fatalf("missed PHP-FPM through a shared ini directory: %v", *events)
	}
}

func TestUninstallOnlyRestartsPHPWithShieldSettings(t *testing.T) {
	inst, dir, other, events := shieldUninstallFixture(t)
	if err := os.Remove(filepath.Join(dir, "zzz_csm_shield.ini")); err != nil {
		t.Fatal(err)
	}
	phpShieldIniDirGlobs = []string{dir, other}
	if err := inst.Uninstall(false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(other, "zzz_csm_shield.ini")); !os.IsNotExist(err) ||
		slices.Contains(*events, "restart alt-php83-fpm.service") {
		t.Fatalf("unexpected PHP cleanup: %v", *events)
	}
}

func TestUninstallKeepsShieldOnDiscoveryError(t *testing.T) {
	inst, dir, _, _ := shieldUninstallFixture(t)
	loop := filepath.Join(filepath.Dir(filepath.Dir(dir)), "lsphp83")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	if err := inst.Uninstall(false); err == nil || !strings.Contains(err.Error(), loop) {
		t.Fatalf("expected discovery failure for %s, got %v", loop, err)
	}
	if _, err := os.Stat(phpShieldPath); err != nil {
		t.Fatalf("lost script after incomplete discovery: %v", err)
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
	if _, _, err := writePHPShieldIniFiles(nil); err != nil {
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
	shieldRestartMarker(t, platform.WSNone)
	prevProc := phpShieldProcRoot
	t.Cleanup(func() { phpShieldProcRoot = prevProc })
	phpShieldProcRoot = t.TempDir()
	if err := os.WriteFile(filepath.Join(phpShieldProcRoot, "uptime"), []byte("1000.00 123.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inst := &Installer{ConfigPath: shieldRestartConfig(t), operations: &installerOperations{runCommand: func(string, ...string) error { return nil }}}

	phpShieldLSPHPRestartFile = filepath.Join(t.TempDir(), "missing", ".lsphp_restart.txt")
	if err := inst.restartShieldPHP([]string{"/opt/alt/php83/etc/php.d"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(phpShieldLSPHPRestartFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created a restart file without LiteSpeed: %v", err)
	}

	shieldRestartMarker(t, platform.WSLiteSpeed)
	if err := os.WriteFile(phpShieldLSPHPRestartFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Unix(946684800, 0)
	if err := os.Chtimes(phpShieldLSPHPRestartFile, old, old); err != nil {
		t.Fatal(err)
	}
	if err := inst.restartShieldPHP(nil); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(phpShieldLSPHPRestartFile)
	if err != nil || !before.ModTime().Equal(old) {
		t.Fatalf("unexpected marker for an unchanged setting: %v, %v", before, err)
	}
	if restartErr := inst.restartShieldPHP([]string{"/opt/alt/php83/etc/php.d"}); restartErr != nil {
		t.Fatal(restartErr)
	}
	after, err := os.Stat(phpShieldLSPHPRestartFile)
	if err != nil || !after.ModTime().After(old) || !os.SameFile(before, after) || before.Mode() != after.Mode() {
		t.Fatalf("expected a timestamp change in place: %v, %v", after, err)
	}
	if data, err := os.ReadFile(phpShieldLSPHPRestartFile); err != nil || string(data) != "keep" {
		t.Fatalf("marker content changed: %q, %v", data, err)
	}
}

// PHP inside Apache reads its settings only when Apache reloads, also when
// nginx passes it the requests. A stopped Apache stays stopped.
func TestShieldIniChangeReloadsApache(t *testing.T) {
	prevProc := phpShieldProcRoot
	t.Cleanup(func() { phpShieldProcRoot = prevProc })
	phpShieldProcRoot = t.TempDir()
	if err := os.WriteFile(filepath.Join(phpShieldProcRoot, "uptime"), []byte("1000.00 123.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		server    platform.WebServer
		running   bool
		reloadErr error
		calls     int
		output    string
	}{
		{"running", platform.WSApache, true, nil, 1, "  Apache reload requested\n"},
		{"behind nginx", platform.WSNginx, true, nil, 1, "  Apache reload requested\n"},
		{"stopped", platform.WSApache, false, nil, 1, "  Apache is not running as a service. If you started it another way, reload it yourself\n"},
		{"nginx alone", platform.WSNginx, false, nil, 1, ""},
		{"reload fails", platform.WSApache, false, os.ErrPermission, 1, ""},
		{"LiteSpeed", platform.WSLiteSpeed, true, nil, 0, "  LiteSpeed PHP restart requested\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shieldRestartMarker(t, tc.server)
			calls := 0
			inst := &Installer{ConfigPath: shieldRestartConfig(t), operations: &installerOperations{reloadApache: func() (bool, error) {
				calls++
				return tc.running, tc.reloadErr
			}}}
			if err := inst.restartShieldPHP(nil); err != nil || calls != 0 {
				t.Fatalf("unchanged setting: %d reloads, error %v", calls, err)
			}
			var err error
			out := captureStdout(t, func() { err = inst.restartShieldPHP([]string{"/opt/alt/php83/etc/php.d"}) })
			if calls != tc.calls || out != tc.output {
				t.Errorf("%d reloads, output %q; want %d, %q", calls, out, tc.calls, tc.output)
			}
			if !errors.Is(err, tc.reloadErr) || (err != nil && err.Error() != tc.reloadErr.Error()) {
				t.Errorf("reload error = %v", err)
			}
		})
	}
}

func TestShieldSocketErrorAfterApacheReload(t *testing.T) {
	shieldRestartMarker(t, platform.WSApache)
	socketErr := errors.New("stop lsphp manually")
	inst := &Installer{ConfigPath: shieldRestartConfig(t), operations: &installerOperations{
		reloadApache: func() (bool, error) { return true, socketErr },
	}}
	var err error
	out := captureStdout(t, func() { err = inst.restartWebPHP() })
	if !errors.Is(err, socketErr) || strings.Contains(err.Error(), "reload Apache manually") || out != "  Apache reload requested\n" {
		t.Errorf("reload succeeded but socket cleanup failed: output %q, error %v", out, err)
	}
}

// Deleting the script first would fail every request Apache's PHP serves.
func TestUninstallReloadsApacheBeforeRemovingTheScript(t *testing.T) {
	inst, _, _, events := shieldUninstallFixture(t)
	inst.operations.reloadApache = func() (bool, error) {
		*events = append(*events, "reload apache")
		return true, nil
	}
	if err := inst.Uninstall(false); err != nil {
		t.Fatal(err)
	}
	lastIni := -1
	for i, event := range *events {
		if strings.HasSuffix(event, "/zzz_csm_shield.ini") {
			lastIni = i
		}
	}
	reload := slices.Index(*events, "reload apache")
	script := slices.Index(*events, "remove "+phpShieldPath)
	if lastIni < 0 || reload < lastIni || script < reload {
		t.Fatalf("want settings removed, then the reload, then the script: %v", *events)
	}
}

func TestUninstallWarnsAndRestartsFPMWhenApacheReloadFails(t *testing.T) {
	inst, _, _, events := shieldUninstallFixture(t)
	inst.operations.reloadApache = func() (bool, error) {
		return false, errors.New("cannot query httpd")
	}
	var err error
	out := captureStdout(t, func() { err = inst.Uninstall(false) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Warning: PHP still loading the Shield fails every request until restarted: cannot query httpd") {
		t.Errorf("missing reload warning: %s", out)
	}
	restart := slices.Index(*events, "restart alt-php83-fpm.service")
	if restart < 0 || slices.Index(*events, "remove "+phpShieldPath) <= restart {
		t.Errorf("expected PHP-FPM restart before script removal: %v", *events)
	}
	if _, err := os.Stat(phpShieldPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("script removal: %v", err)
	}
}

func TestShieldLiteSpeedRestartErrors(t *testing.T) {
	_, dir := setupShieldCoverageDoctor(t, shieldContent, true)
	setupShieldAltFPM(t, dir)
	for _, kind := range []string{"directory", "missing parent", "symlink", "hard link", "linked parent"} {
		t.Run(kind, func(t *testing.T) {
			marker := shieldRestartMarker(t, platform.WSLiteSpeed)
			target := filepath.Join(t.TempDir(), filepath.Base(marker))
			if err := os.WriteFile(target, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			old := time.Unix(946684800, 0)
			if err := os.Chtimes(target, old, old); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "directory":
				err = os.Mkdir(marker, 0o700)
			case "missing parent":
				phpShieldLSPHPRestartFile = filepath.Join(t.TempDir(), "missing", filepath.Base(marker))
			case "symlink":
				err = os.Symlink(target, marker)
			case "hard link":
				err = os.Link(target, marker)
			case "linked parent":
				err = os.Symlink(filepath.Dir(target), marker)
				phpShieldLSPHPRestartFile = filepath.Join(marker, filepath.Base(target))
			}
			if err != nil {
				t.Fatal(err)
			}
			var calls []string
			inst := &Installer{ConfigPath: shieldRestartConfig(t), operations: &installerOperations{runCommand: func(name string, args ...string) error {
				calls = append(calls, name+" "+strings.Join(args, " "))
				return os.ErrPermission
			}}}
			err = inst.restartShieldPHP([]string{dir})
			if !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "restart LiteSpeed PHP manually") ||
				!slices.Equal(calls, []string{"systemctl restart alt-php83-fpm.service"}) {
				t.Errorf("expected both restart failures, calls %v, error %v", calls, err)
			}
			if info, err := os.Stat(target); err != nil || !info.ModTime().Equal(old) {
				t.Errorf("unrelated file changed: %v, %v", info, err)
			}
		})
	}
}

// An old or unfinished config must not fail a Shield change: the web
// server then comes from detection.
func TestShieldLiteSpeedRestartWithUnreadableConfig(t *testing.T) {
	marker := shieldRestartMarker(t, platform.WSLiteSpeed)
	t.Setenv("CSM_CONFIG_DIR", t.TempDir())
	inst := &Installer{ConfigPath: filepath.Join(t.TempDir(), "missing.yaml")}
	if err := inst.restartWebPHP(); err != nil {
		t.Fatalf("config error failed the change: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("LiteSpeed PHP restart not requested: %v", err)
	}
}
