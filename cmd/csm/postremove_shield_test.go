package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/phpshield"
)

// Package removal takes the Shield setting out of every PHP version the
// installer writes it to.
func TestPostremoveRemovesShieldSettingFromEveryPHP(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "build", "packaging", "scripts", "postremove.sh"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	rebase := strings.NewReplacer(" /etc/", " ./etc/", " /opt/", " ./opt/", " /usr/", " ./usr/")
	var script string
	for block := range strings.SplitSeq(string(body), "\n\n") {
		if strings.Contains(block, phpshield.IniName) {
			script = rebase.Replace(block)
			break
		}
	}
	if script == "" || strings.Contains(script, " /") {
		t.Fatal("could not isolate Shield cleanup")
	}
	var inis []string
	for _, dir := range phpshield.IniDirGlobs {
		ini := filepath.Join(root, strings.ReplaceAll(dir, "*", "81"), phpshield.IniName)
		if err := os.MkdirAll(filepath.Dir(ini), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ini, []byte("auto_prepend_file = /opt/csm/php_shield.php\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		inis = append(inis, ini)
	}
	run := func() string {
		t.Helper()
		cmd := exec.Command("bash", "-c", script) // #nosec G204 -- checked-in cleanup lines rebased onto the temporary tree.
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("postremove Shield cleanup failed: %v: %s", err, out)
		}
		return string(out)
	}
	if out := run(); out != "" {
		t.Errorf("unexpected cleanup warning: %s", out)
	}
	for _, ini := range inis {
		if _, err := os.Lstat(ini); !os.IsNotExist(err) {
			t.Errorf("postremove.sh left %s: %v", ini, err)
		}
	}
	// A directory in place of a setting makes rm fail even when run as root.
	if err := os.Mkdir(inis[0], 0o700); err != nil {
		t.Fatal(err)
	}
	if out := run(); !strings.Contains(out, phpshield.IniName) || !strings.Contains(out, "WARNING") {
		t.Errorf("silent package cleanup failure: %q", out)
	}
}
