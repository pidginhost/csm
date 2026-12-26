package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Inspect the samples without executing them. Keep the two implementations
// identical so a positive or negative case tests both distributions.
func TestShieldInspectsCallbackValues(t *testing.T) {
	ref, err := os.ReadFile(filepath.Join("..", "..", "configs", "php_shield.php"))
	if err != nil {
		t.Fatal(err)
	}
	section := func(src string) string {
		t.Helper()
		_, body, ok := strings.Cut(src, "function csm_inspect($path)")
		if !ok {
			t.Fatal("missing Shield inspector")
		}
		body, _, ok = strings.Cut(body, "function csm_is_command_value(")
		if !ok {
			t.Fatal("missing end of Shield inspector")
		}
		last := strings.LastIndex(body, "}")
		return body[:last+1]
	}
	if section(strings.ReplaceAll(string(ref), "csm_shield_", "csm_")) != section(shieldContent) {
		t.Fatal("deployed and reference Shield inspectors differ")
	}

	dir := t.TempDir()
	shield := filepath.Join(dir, "shield.php")
	if err := os.WriteFile(shield, []byte(shieldContent), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, src string
		block     bool
	}{
		{"fixed choices", `call_user_func($_GET['upper'] ? 'strtoupper' : 'strtolower', 'x');`, false},
		{"grouped choices", `call_user_func(($_GET['upper'] ? 'strtoupper' : 'strtolower'), 'x');`, false},
		{"grouped default", `call_user_func(($fixed ? 'trim' : $_GET['format']), 'x');`, true},
		{"lookup key", `array_map($formats[$_GET['format']], $items);`, false},
		{"default on empty", `array_map($_GET['format'] ?: 'trim', $items);`, true},
		{"callback argument only", `call_user_func('trim', $_GET['text']);`, false},
		{"stored condition", `$upper = $_GET['upper']; array_map($upper ? 'strtoupper' : 'strtolower', $items);`, false},
		{"stored choices", `$f = trim($_GET['upper']) ? 'strtoupper' : 'strtolower'; array_map($f, $items);`, false},
		{"stored grouped comparison", `$f = ($_GET['upper']) === 'yes' ? 'strtoupper' : 'strtolower'; $f('x');`, false},
		{"condition with trim mask", `array_map(trim($_GET['upper'], ' ') ? 'strtoupper' : 'strtolower', $items);`, false},
		{"stored condition with trim mask", `$f = trim($_GET['upper'], ' ') ? 'strtoupper' : 'strtolower'; $f('x');`, false},
		{"choice after trim mask", `array_map(trim($_GET['upper'], ' ') ? 'strtoupper' : $_GET['format'], $items);`, true},
		{"default with trim mask", `array_map(trim($_GET['format'], ' ') ?: 'strtolower', $items);`, true},
		{"stored argument", `$value = $_GET['value']; array_map(trim($value), $items);`, true},
		{"trimmed callback", `call_user_func(trim($_GET['format']), 'x');`, true},
		{"default callback", `call_user_func(isset($_GET['format']) ? $_GET['format'] : 'trim', 'x');`, true},
		{"callback in second argument", `array_filter($items, $useDefault ? 'trim' : $_GET['format']);`, true},
		{"simple callback", `array_map($_GET['format'], $items);`, true},
		{"method dispatch", `$method = $_GET['view']; $page?->$method();`, false},
		{"literal prefix", `$format = 'bexec'; $format($_GET['value']);`, false},
		{"literal suffix", `call_user_func("execB", $_GET['value']);`, false},
		{"method named like a decoder", `$codec->base64_decode($value); eval($template);`, false},
		{"unpacker outside eval", `$ok = eval($template) && strrev($name);`, false},
		{"request in assertion string", `$x = $_GET['value']; assert('is_string($x)');`, true},
		{"boolean assertion", `assert(trim($_GET['value']) !== '');`, false},
		{"grouped comparison", `assert(($_GET['value']) === 'ok');`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(dir, "sample.php")
			if err := os.WriteFile(file, []byte("<?php "+tc.src), 0o600); err != nil {
				t.Fatal(err)
			}
			const inspect = `require $argv[1]; echo csm_is_webshell(csm_inspect($argv[2])) ? 'block' : 'pass';`
			out, err := exec.Command("php", "-r", inspect, shield, file).CombinedOutput()
			if err != nil {
				t.Fatalf("inspect: %v: %s", err, out)
			}
			want := "pass"
			if tc.block {
				want = "block"
			}
			if string(out) != want {
				t.Errorf("got %q, want %q", out, want)
			}
		})
	}
}
