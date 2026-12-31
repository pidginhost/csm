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
	dir, err := filepath.Abs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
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
		big: source.String(),
		small: `<?php
if (!defined('CSM_SHIELD_VERSION')) exit('Shield did not load');
$level = function_exists('error_reporting') ? error_reporting() : ini_get('error_reporting');
echo 'level=', $level, ';display=', ini_get('display_errors'), ';';`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string]string{"deployed": shieldContent, "reference": string(reference)} {
		t.Run(name, func(t *testing.T) {
			shield := filepath.Join(dir, name+".php")
			conf := filepath.Join(dir, name+".conf.php")
			writeConf := func(body string) {
				t.Helper()
				if err := os.WriteFile(conf, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			quoted := strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(conf)
			if err := os.WriteFile(shield, []byte(strings.ReplaceAll(phpShieldForWeb(t, content), "/opt/csm/shield.conf.php", quoted)), 0o600); err != nil {
				t.Fatal(err)
			}
			run := func(script string, args ...string) ([]byte, error) {
				args = append([]string{"-d", "auto_prepend_file=" + shield, "-d", "log_errors=1"}, args...)
				return exec.Command(php, append(args, script)...).CombinedOutput()
			}
			checkLevel := func(prefix string) {
				t.Helper()
				for _, disabled := range []string{"", "error_reporting", "error_reporting,ini_set"} {
					for _, level := range []string{"0", "8181", "-1"} {
						out, err := run(small, "-d", "error_reporting="+level, "-d", "disable_functions="+disabled, "-d", "display_errors=1")
						if err != nil || string(out) != prefix+"level="+level+";display=1;" {
							t.Errorf("disabled %q, level %s: %v, site got %q", disabled, level, err, out)
						}
					}
				}
			}
			checkFatal := func(script, disabled, message, file string) {
				t.Helper()
				path := filepath.Join(t.TempDir(), "php.log")
				out, err := run(script, "-d", "memory_limit=16M", "-d", "error_log="+path,
					"-d", "disable_functions="+disabled, "-d", "display_errors=0", "-d", "error_reporting=-1")
				log, readErr := os.ReadFile(path)
				if _, exited := err.(*exec.ExitError); !exited || len(out) != 0 || readErr != nil ||
					!strings.Contains(string(log), message) || !strings.Contains(string(log), file) {
					t.Errorf("disabled %q: want fatal %q in %s, got %v, output %q, log %q (%v)", disabled, message, file, err, out, log, readErr)
				}
			}
			writeConf(`<?php return array('blocked_paths' => array('/wp-content/uploads/'));`)
			checkLevel("")
			checkFatal(big, "", "Allowed memory size", shield)

			writeConf(`<?php echo 'throw;'; throw new Exception('check failed');`)
			checkLevel("throw;")

			// Trigger the fatal during the IP check, outside the config include's own @.
			writeConf(`<?php
class TestAddress {
    function __toString() { trigger_error('address check failed', E_USER_ERROR); return ''; }
}
$_SERVER['REMOTE_ADDR'] = '192.0.2.1';
return array('allowed_ips' => array(new TestAddress));`)
			for _, disabled := range []string{"", "function_exists", "error_reporting", "function_exists,error_reporting", "error_reporting,ini_set"} {
				checkFatal(small, disabled, "address check failed", conf)
			}
		})
	}
}
