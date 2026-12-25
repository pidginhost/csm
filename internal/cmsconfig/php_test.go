package cmsconfig

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// phpHarness loads a wp-config.php as WordPress does and prints what it would
// use. The stand-in for wp-settings.php calls report() first.
const phpHarness = `<?php
error_reporting(0);
ini_set('display_errors', '0');
function report() {
	global $table_prefix;
	static $done = false;
	if ($done) { return; }
	$done = true;
	$out = array('$table_prefix' => isset($table_prefix) ? (string)$table_prefix : null);
	foreach (array('DB_NAME', 'DB_USER', 'DB_PASSWORD', 'DB_HOST') as $n) {
		$out[$n] = defined($n) ? (string)constant($n) : null;
	}
	echo "\nREPORT", json_encode($out), "\n";
}
chdir(__DIR__ . '/public_html');
define('ABSPATH', __DIR__ . '/public_html/');
define('WP_USE_THEMES', true);
$wp_did_header = true;
include ABSPATH . 'wp-config.php';
report();
`

// TestMatchesPHP runs the same files through the interpreter. CSM may be
// unable to tell, but must never name another value than PHP uses.
func TestMatchesPHP(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatalf("the config reader is checked against PHP: %v", err)
	}
	compared, refused := 0, 0
	for _, tc := range wpCases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write := func(rel, body string) {
				name := filepath.Join(root, "public_html", rel)
				if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write("wp-config.php", tc.src)
			write("wp-settings.php", "<?php report();")
			write("../run.php", phpHarness)
			for rel, body := range tc.files {
				write(rel, body)
			}
			var out bytes.Buffer
			cmd := exec.Command(php, "-d", "short_open_tag=1", filepath.Join(root, "run.php"))
			cmd.Stdout, cmd.Stderr = &out, &out
			runErr := cmd.Run()
			_, report, ok := strings.Cut(out.String(), "\nREPORT")
			if !ok {
				// The tag also covers code this PHP version cannot parse.
				refused++
				t.Logf("PHP gave no values (%v)", runErr)
				return
			}
			var values map[string]*string
			if err := json.NewDecoder(strings.NewReader(report)).Decode(&values); err != nil {
				t.Fatal(err)
			}
			result := Eval([]byte(tc.src), wpOptions(tc.files))
			for name := range tc.want {
				got := lookup(result, name)
				php := absent
				if values[name] != nil {
					php = *values[name]
				}
				compared++
				if got != undecided && got != php {
					t.Errorf("%s: CSM reads %q, PHP uses %q", name, got, php)
				}
				if got == undecided && !tc.phpRefuses && php == absent {
					t.Logf("%s: not set in PHP", name)
				}
			}
		})
	}
	// Guard against a harness that stops reporting.
	if compared < 80 {
		t.Errorf("only %d values compared, %d files refused", compared, refused)
	}
}
