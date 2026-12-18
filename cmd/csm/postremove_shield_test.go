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
	rebase := strings.NewReplacer(" /opt/", " "+root+"/opt/", " /usr/", " "+root+"/usr/")
	var script []string
	for _, line := range strings.Split(string(body), "\n") {
		if strings.Contains(line, phpshield.IniName) {
			script = append(script, rebase.Replace(line))
		}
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
	if out, err := exec.Command("bash", "-c", strings.Join(script, "\n")).CombinedOutput(); err != nil { // #nosec G204 -- lines from the checked-in package script, rebased onto a test temp dir.
		t.Fatalf("postremove Shield cleanup failed: %v: %s", err, out)
	}
	for _, ini := range inis {
		if _, err := os.Lstat(ini); !os.IsNotExist(err) {
			t.Errorf("postremove.sh left %s: %v", ini, err)
		}
	}
}
