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
		{"alternative if", `if ($_GET['show']): ($show ? 'trim' : $_GET['format'])('x'); endif;`, true},
		{"alternative if condition", `if ($_GET['show']): ('trim')('x'); endif;`, false},
		{"middle arm with word operator", `$f = $show ? $a and $b : $_GET['format']; $f('x');`, true},
		{"attributed arrow", `$f = $show ? #[Format] static fn(): string => 'ok' : $_GET['format']; $f();`, true},
		{"attributed closure", `$f = $show ? #[Format] function () { return 'ok'; } : $_GET['format']; $f();`, true},
		{"enum method", `enum Mode { case Plain; function apply() { $f = $_GET['format']; $f('x'); } }`, true},
		{"property hook", `class Page { public string $text { get { $f = $_GET['format']; return $f('x'); } } }`, true},
		{"tag in closure", `$f = $show ? function () { ?>ok<?php } : $_GET['format']; $f();`, true},
		{"condition across reads", `$f = $_GET['show'] ? function () { echo 1; /*` + strings.Repeat("x", 70000) + `*/ } : 'trim'; $f();`, false},
		{"large array first item", `$x = [$_GET['format'],` + strings.Repeat("0,", 70000) + `'trim']; $x[70001]();`, false},
		{"deep text calls", `$f = ` + strings.Repeat("trim(", 4000) + `$_GET['format']` + strings.Repeat(")", 4000) + `; $f('x');`, true},
		{"unfinished group", `$f = ` + strings.Repeat("(", 16000), false},
		{"indented heredoc", "$f = <<<TEXT\n    {$_GET['format']}\n    TEXT;\n$f('x');", true},
		{"heredoc with text", "$f = <<<TEXT\n    {$_GET['format']}_render\n    TEXT;\n$f('x');", false},
		{"nested heredoc", "$f = <<<OUTER\n{$_GET[<<<INNER\nformat\nINNER\n]}\nOUTER;\n$f('x');", true},
		{"nested foreach list", `foreach ([['trim', $_GET['format']]] as [$a, $f]) $f('x');`, true},
		{"nested foreach other item", `foreach ([['trim', $_GET['format']]] as [$f, $a]) $f('x');`, false},
		{"nested dynamic index", `$f = [['format' => $_GET['format']]][$i]['format']; $f('x');`, true},
		{"unpacked array", `[$a, $f] = [...['trim'], $_GET['format']]; $f('x');`, true},
		{"unpacked other item", `[$f, $a] = [...['trim'], $_GET['format']]; $f('x');`, false},
		{"unpacked arguments", `array_map(...[$_GET['format'], $items]);`, true},
		{"unpacked data", `array_map(...['trim', $_GET['items']]);`, false},
		{"numeric key after smaller key", `$x = [7 => 'trim', 0 => 'trim', $_GET['format']]; $x[8]();`, true},
		{"numeric key after leading zero string", `$x = ['02' => 'trim', $_GET['format']]; $x[0]();`, true},
		{"literal star", `$x['*'] = $_GET['text']; $x['format']('x');`, false},
		{"literal star prefix", `$x = ['*text' => $_GET['text'], 'format' => 'trim']; $x['format']('x');`, false},
		{"append and named key", `$x['format'] = 'trim'; $x[] = $_GET['text']; $x['format']('x');`, false},
		{"braced property", `$o->{'text'} = $_GET['text']; ($o->format)('x');`, false},
		{"braced property called", `$o->{'format'} = $_GET['format']; ($o->format)('x');`, true},
		// A property can be set and called in different classes that share it.
		{"property set in parent", `class A { function set() { $this->item = $_GET['text']; } } class B extends A { function show() { ($this->item)('x'); } }`, true},
		{"property set in child", `class A { function show() { ($this->item)('x'); } } class B extends A { function set() { $this->item = $_GET['text']; } }`, true},
		{"static property set in parent", `class A { static $item; } class B extends A {} A::$item = $_GET['text']; call_user_func(B::$item, 'x');`, true},
		{"joined assignment", `$f .= $_GET['format']; $f('x');`, true},
		{"chained joined assignment", `$f = $g .= $_GET['format']; $f('x');`, true},
		{"array sum assignment", `$x += $_GET; $x['format']('x');`, true},
		{"joined assignment elsewhere", `$out = ''; $out .= $_GET['text']; $f = 'trim'; $f($out);`, false},
		{"object from array", `$o = (object) ['format' => $_GET['format']]; ($o->format)('x');`, true},
		{"fixed suffix after grouping", `$f = (($_GET['page'])) . '_render'; $f();`, false},
		{"numeric flags", `assert($_GET['flags'] & 1);`, false},
		{"legacy array access", `$f = $_GET{'format'}; $f('x');`, true},
		{"nested legacy access", `$_GET{'formats'}{'name'}('x');`, true},
		{"union adds new key", `$x = ['text' => 'trim'] + ['format' => $_GET['format']]; $x['format']('x');`, true},
		{"last key wins", `$x = ['format' => $_GET['text'], 'format' => 'trim']; $x['format']('x');`, false},
		{"large fixed table", `$table = [` + strings.Repeat("[1,2,3,4],", 110000) + `]; $f = $_GET['text'] ? 'trim' : 'strlen'; $f('x');`, false},
		{"dynamic index matched", `$x[$row]['format'] = $_GET['format']; $x[$other]['format']('x');`, true},
		{"dynamic index different column", `$x[$row]['text'] = $_GET['text']; $x[$other]['format']('x');`, false},
		{"multiple unpacked arguments", `array_filter(...[$rows, 'trim'], ...[$_GET['flags']]);`, false},
		{"assignment receives joined result", `$part = ''; $f = $part .= $_GET['format']; $f('x');`, true},
		{"assignment receives bitwise result", `$part = ''; $f = $part |= $_GET['format']; $f('x');`, true},
		{"assignment receives array union", `$options = []; $options += $_GET; $options['format']('x');`, true},
		{"array union receives key", `(['text' => 'ok'] + $_GET)['format']('x');`, true},
		{"integer and string key", `$x[0x10] = $_GET['format']; $x['16']('x');`, true},
		{"different integer key", `$x[0x10] = $_GET['text']; $x[10]('x');`, false},
		{"conditional suffix can be empty", `$f = $_GET['format'] . ($empty ? strval('') : '_render'); $f('x');`, true},
		{"join keeps possible empty suffix", `$f = $_GET['format'] . ($empty ? get_suffix() : '_render'); $f('x');`, true},
		{"static property in namespace", `namespace Demo; class Page { static $item; function set() { self::$item = $_GET['format']; } } call_user_func(\Demo\Page::$item, 'x');`, true},
		{"literal array key in string", `$x['text'] = $_GET['text']; $f = "$x[format]"; $f('x');`, false},
		{"foreach key", `foreach ([$_GET['format'] => 'text'] as $f => $text) $f($text);`, true},
		{"foreach value other than key", `foreach ([$_GET['text'] => 'trim'] as $text => $f) $f($text);`, false},
		{"match inside list", `[$f] = [match ($n) { 0 => 'trim', default => $_GET['format'] }]; $f('x');`, true},
		{"match inside loop", `foreach ([match ($n) { 0 => 'trim', default => $_GET['format'] }] as $f) $f('x');`, true},
		{"match as array key", `$x[match ($n) { 0 => 'trim', default => $_GET['key'] }] = $_GET['format']; $x['format']('x');`, true},
		{"match as condition", `$f = match ($n) { 0 => 'trim', default => $_GET['format'] } ? 'trim' : 'strlen'; $f('x');`, false},
		{"incomplete member", `$f = ($show ? ->label : 'trim');`, false},
		{"deep key path", `$x` + strings.Repeat("['k']", 18000) + ` = $_GET['format']; $x` + strings.Repeat("['k']", 18000) + `('x');`, true},
		{"deep different key", `$x` + strings.Repeat("['k']", 10000) + `['text'] = $_GET['text']; $x` + strings.Repeat("['k']", 10000) + `['format']('x');`, false},
		{"key inside string across reads", `$x = "$a[format]` + strings.Repeat("x", 70000) + `"; $f = $_GET['format']; $f('x');`, true},
		{"call across reads", `array_map(trim($_GET['format']) /*` + strings.Repeat("x", 70000) + `*/, $items);`, true},
		{"callback across reads", `array_walk($items, /*` + strings.Repeat("x", 70000) + `*/ $_GET['format']);`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(dir, "sample.php")
			if err := os.WriteFile(file, []byte("<?php "+tc.src), 0o600); err != nil {
				t.Fatal(err)
			}
			const inspect = `require $argv[1]; echo csm_is_webshell(csm_inspect($argv[2])) ? 'block' : 'pass';`
			out, err := exec.Command("php", "-d", "memory_limit=96M", "-r", inspect, shield, file).CombinedOutput()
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
