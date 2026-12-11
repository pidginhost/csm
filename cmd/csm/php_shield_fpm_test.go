package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Writing the Shield setting restarts the PHP-FPM services that read their
// ini before it, once each; an unchanged setting restarts nothing.
func TestShieldIniWriteRestartsStaleFPM(t *testing.T) {
	dir := t.TempDir()
	proc := t.TempDir()
	prevGlobs, prevProc, prevPath := phpShieldIniDirGlobs, phpShieldProcRoot, phpShieldPath
	t.Cleanup(func() { phpShieldIniDirGlobs, phpShieldProcRoot, phpShieldPath = prevGlobs, prevProc, prevPath })
	phpShieldIniDirGlobs, phpShieldProcRoot, phpShieldPath = []string{filepath.Join(dir, "*", "php.d")}, proc, filepath.Join(dir, "php_shield.php")
	files := map[string]string{filepath.Join(proc, "stat"): "btime 1000000000\n"}
	for pid, version := range map[string]string{"10": "ea-php82", "11": "ea-php83", "12": "ea-php82"} {
		if err := os.MkdirAll(filepath.Join(dir, version, "php.d"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(proc, pid), 0o755); err != nil {
			t.Fatal(err)
		}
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
	inst := &Installer{operations: &installerOperations{runCommand: func(name string, args ...string) error {
		restarted = append(restarted, name+" "+strings.Join(args, " "))
		return nil
	}}}

	deployed, changed := writePHPShieldIniFiles()
	if deployed != 2 || !slices.Equal(changed, []string{filepath.Join(dir, "ea-php82", "php.d")}) {
		t.Fatalf("deployed %d, changed %v", deployed, changed)
	}
	inst.restartPHPFPM(changed)
	if !slices.Equal(restarted, []string{"systemctl restart ea-php82-php-fpm.service"}) {
		t.Fatalf("restarted %v", restarted)
	}
	if _, changed := writePHPShieldIniFiles(); len(changed) != 0 {
		t.Fatalf("unchanged setting rewritten: %v", changed)
	}
}
