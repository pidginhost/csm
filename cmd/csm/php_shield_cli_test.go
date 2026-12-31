package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/phpshield"
)

// The RHEL family and Remi share one ini directory between PHP-FPM and the
// command line, so there the Shield itself steps aside for the command line.
// EasyApache, alt-php and LiteSpeed keep it: their docs promise it.
func TestShieldLeavesTheSharedCommandLineAlone(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal(err)
	}
	reference, err := os.ReadFile("../../configs/php_shield.php")
	if err != nil {
		t.Fatal(err)
	}
	scanDir, err := exec.Command(php, "-n", "-r", "echo PHP_CONFIG_FILE_SCAN_DIR;").Output()
	if err != nil {
		t.Fatal(err)
	}
	native := "shield"
	if string(scanDir) == "/etc/php.d" || strings.HasPrefix(string(scanDir), "/etc/opt/remi/") {
		native = "plain"
	}
	const job = `<?php
if (defined('CSM_SHIELD_VERSION')) echo 'shield';
elseif (class_exists('CSMShieldPaths', false) || class_exists('CSMShieldPreludeStream', false)
    || function_exists('csm_checks') || function_exists('csm_shield_checks')) echo 'partial';
else echo 'plain';`
	for name, content := range map[string]string{"deployed": shieldContent, "reference": string(reference)} {
		for _, tc := range []struct {
			name, scanDir, disabled, want string
		}{
			{"native build", "", "", native},
			{"RHEL family", "/etc/php.d", "", "plain"},
			{"Remi", "/etc/opt/remi/php84/php.d", "", "plain"},
			{"Remi without string functions", "/etc/opt/remi/php84/php.d", "strpos,substr,strncmp", "plain"},
			{"EasyApache", "/opt/cpanel/ea-php84/root/etc/php.d", "", "shield"},
			{"alt-php", "/opt/alt/php84/etc/php.d", "", "shield"},
			{"LiteSpeed", "/usr/local/lsws/lsphp84/etc/php.d", "", "shield"},
			{"other", "/etc/php/8.4/cli/conf.d", "", "shield"},
			{"similar prefix", "/etc/opt/remix/php.d", "", "shield"},
			{"RHEL subdirectory", "/etc/php.d/local", "", "shield"},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				// Substitute the compile-time directory, independent of the test
				// host. A job below TMPDIR must be able to report a positive load.
				body := strings.ReplaceAll(content, phpshield.ConfPath, "shield.conf.php")
				if tc.scanDir != "" {
					body = strings.ReplaceAll(body, "PHP_CONFIG_FILE_SCAN_DIR", "'"+tc.scanDir+"'")
				}
				if err := os.WriteFile(filepath.Join(dir, "shield.conf.php"), []byte(`<?php return array('blocked_paths' => array('/wp-content/uploads/'));`), 0o600); err != nil {
					t.Fatal(err)
				}
				shield, script := filepath.Join(dir, "shield.php"), filepath.Join(dir, "job.php")
				if err := os.WriteFile(shield, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(script, []byte(job), 0o600); err != nil {
					t.Fatal(err)
				}
				// #nosec G204 -- test-only php binary from PATH.
				cmd := exec.Command(php, "-n", "-d", "auto_prepend_file="+shield, "-d", "disable_functions="+tc.disabled, script)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "PHP_INI_SCAN_DIR="+dir)
				out, err := cmd.CombinedOutput()
				if err != nil || string(out) != tc.want {
					t.Errorf("output = %q, %v, want %q", out, err, tc.want)
				}
			})
		}
	}
}
