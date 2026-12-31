package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The RHEL family and Remi share one ini directory between PHP-FPM and the
// command line, so there the Shield itself steps aside for the command line.
// EasyApache, alt-php and LiteSpeed keep it: their docs promise it.
func TestShieldLeavesTheSharedCommandLineAlone(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("php is not installed")
	}
	reference, err := os.ReadFile("../../configs/php_shield.php")
	if err != nil {
		t.Fatal(err)
	}
	scanDir, err := exec.Command(php, "-r", "echo PHP_CONFIG_FILE_SCAN_DIR;").Output()
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"deployed": shieldContent, "reference": string(reference)} {
		for _, tc := range []struct {
			name, literal string
			plain         bool
		}{
			{"its own directory", "", false},
			{"RHEL family", "'/etc/php.d'", true},
			{"Remi", "'/etc/opt/remi/'", true},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				body := content
				if tc.literal != "" {
					// The directory is compiled into PHP. Name this PHP's in its place.
					if strings.Count(body, tc.literal) != 1 {
						t.Fatalf("the Shield does not name %s once", tc.literal)
					}
					body = strings.Replace(body, tc.literal, "'"+string(scanDir)+"'", 1)
				}
				shield, script := filepath.Join(dir, "shield.php"), filepath.Join(dir, "job.php")
				if err := os.WriteFile(shield, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(script, []byte(`<?php echo defined('CSM_SHIELD_VERSION') ? 'shield' : 'plain';`), 0o600); err != nil {
					t.Fatal(err)
				}
				// #nosec G204 -- test-only php binary from PATH.
				out, err := exec.Command(php, "-d", "auto_prepend_file="+shield, script).CombinedOutput()
				if got := err == nil && string(out) == "plain"; got != tc.plain {
					t.Errorf("runs without the Shield = %v, want %v: %q, %v", got, tc.plain, out, err)
				}
			})
		}
	}
}
