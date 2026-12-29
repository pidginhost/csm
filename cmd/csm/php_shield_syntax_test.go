package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The Shield loads into every installed PHP, CloudLinux alt-php 5.x
// included. A parse error or a fatal call there takes down every request,
// so both copies keep to PHP 5.2 syntax and guard optional extensions.
func TestShieldKeepsOldPHPSyntax(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("php interpreter not available; shield syntax check requires it")
	}
	reference, err := os.ReadFile(filepath.Join("..", "..", "configs", "php_shield.php"))
	if err != nil {
		t.Fatal(err)
	}
	const scan = `$function = 0;
foreach (token_get_all(file_get_contents($argv[1])) as $t) {
    if (is_array($t) && in_array($t[0], array(T_WHITESPACE, T_COMMENT, T_DOC_COMMENT), true)) continue;
    if ($function && $t === '(') echo 'anonymous function line ', $function, "\n";
    if ((is_array($t) ? $t[1] : $t) === '&') continue;
    $function = is_array($t) && $t[0] === T_FUNCTION ? $t[2] : 0;
    if (is_array($t) && in_array(token_name($t[0]), array('T_FINALLY', 'T_NS_SEPARATOR', 'T_NAME_FULLY_QUALIFIED', 'T_NAME_QUALIFIED', 'T_DIR', 'T_COALESCE', 'T_YIELD', 'T_FN'))) echo token_name($t[0]), ' line ', $t[2], "\n";
}`
	for name, src := range map[string]string{"configs/php_shield.php": string(reference), "shieldContent": shieldContent} {
		path := filepath.Join(t.TempDir(), "shield.php")
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(php, "-r", scan, path).CombinedOutput() // #nosec G204 -- test-only php binary from PATH.
		if err != nil {
			t.Fatalf("%s: tokenizer: %v: %s", name, err, out)
		}
		if len(out) > 0 {
			t.Errorf("%s uses syntax newer than PHP 5.2:\n%s", name, out)
		}
		if strings.Count(src, "json_decode(") != strings.Count(src, "function_exists('json_decode')") {
			t.Errorf("%s calls json_decode without checking the extension is loaded", name)
		}
	}
}
