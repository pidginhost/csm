package checks

import (
	"strings"
	"testing"
)

func FuzzYARAExecutableEvidence(f *testing.F) {
	f.Add("$f = $_GET['f']; if (isset($f)) $f($_POST['a']);")
	f.Add("eval($a . $_GET['x']); include dirname(__FILE__) . \"/$b\"; echo `id {$_GET['x']}`;")
	f.Add("$x = <<<A\n${'f'}\nA;\n$f = 'sys' . 'tem'; $f($x);")
	varied := "<?php /* " + strings.Repeat("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-", 1<<10) + " */ "
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 1<<12 {
			return
		}
		data := []byte(varied + source)
		if _, code := yaraExecutableEvidence("x.php", data, int64(len(data))); code != nil && len(code) != len(data) {
			t.Fatalf("the code has %d bytes, the file %d", len(code), len(data))
		}
		data = []byte(varied + "$a = 1; __halt_compiler(); " + source)
		if proven, code := yaraExecutableEvidence("x.php", data, int64(len(data))); proven || code != nil {
			t.Fatal("data after the compiler halt gave evidence")
		}
	})
}
