package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The Shield hides its own warnings. A fatal error must still reach the log,
// and the site must get its own error level back.
func TestShieldKeepsFatalErrorsAndErrorLevel(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("php interpreter not available; behavioral shield check requires it")
	}
	reference, err := os.ReadFile(filepath.Join("..", "..", "configs", "php_shield.php"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "conf.php")
	big := filepath.Join(dir, "wp-content", "big.php")
	small := filepath.Join(dir, "wp-content", "small.php")
	if err := os.MkdirAll(filepath.Dir(big), 0o755); err != nil {
		t.Fatal(err)
	}
	// Different statements, so that the Shield itself runs out of memory.
	var source strings.Builder
	source.WriteString("<?php $a = $_GET['q'];\n")
	for i := range 20000 {
		fmt.Fprintf(&source, "$v%d=array($a,%d,array(\"k\"=>$v%d));\n", i, i, max(0, i-1))
	}
	for path, body := range map[string]string{
		conf:  `<?php return array('blocked_paths' => array('/wp-content/uploads/'));`,
		big:   source.String(),
		small: `<?php echo 'level=', error_reporting(), ';';`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string]string{"deployed": shieldContent, "reference": string(reference)} {
		t.Run(name, func(t *testing.T) {
			shield := filepath.Join(dir, name+".php")
			if err := os.WriteFile(shield, []byte(strings.ReplaceAll(content, "/opt/csm/shield.conf.php", conf)), 0o600); err != nil {
				t.Fatal(err)
			}
			run := func(script string, args ...string) string {
				args = append([]string{"-d", "auto_prepend_file=" + shield, "-d", "display_errors=0", "-d", "log_errors=1", "-d", "error_log=" + filepath.Join(dir, name+".log")}, args...)
				out, _ := exec.Command(php, append(args, script)...).Output() // The memory error exits non-zero.
				return string(out)
			}
			for _, level := range []string{"0", "8181"} {
				if out := run(small, "-d", "error_reporting="+level); out != "level="+level+";" {
					t.Errorf("error level %s: site got %q", level, out)
				}
			}
			run(big, "-d", "memory_limit=16M")
			log, err := os.ReadFile(filepath.Join(dir, name+".log"))
			if err != nil || !strings.Contains(string(log), "Allowed memory size") || !strings.Contains(string(log), shield) {
				t.Errorf("memory error in the Shield was not logged: %v, log %q", err, log)
			}
		})
	}
}
