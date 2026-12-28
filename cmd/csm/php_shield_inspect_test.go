package main

import (
	"fmt"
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
	if err = os.WriteFile(shield, []byte(shieldContent), 0o600); err != nil {
		t.Fatal(err)
	}
	// Ask the running PHP about the expressions whose meaning changed. In
	// particular a literal and a write to an empty array can number differently.
	const probe = `$a = array(-5 => 'x', 'y'); end($a);
echo key($a), " ";
$a = array(); $a[-5] = 'x'; $a[] = 'y'; end($a);
echo key($a), " ";
$name = 'ab'; $o = (object) array('a' => 'x', 'ab' => array('y'));
echo (int) ($o->$name[0] === 'x'), " ", (int) is_string("2" . 3 - 1), " ",
    (int) (strlen("\e") === 2), " ", (int) defined('T_ELLIPSIS'), " ", (int) defined('T_PIPE');`
	out, err := exec.Command("php", "-r", probe).Output()
	if err != nil {
		t.Fatal(err)
	}
	var literalIndex, appendIndex int
	var indexName, concatLast, slashE, ellipsis, pipe bool
	if _, err := fmt.Sscan(string(out), &literalIndex, &appendIndex, &indexName, &concatLast, &slashE, &ellipsis, &pipe); err != nil {
		t.Fatalf("PHP expression probe returned %q: %v", out, err)
	}
	optionalItems := `$ok ? array('trim') : array()`
	emptyItems := `array()`
	if ellipsis {
		optionalItems = `[...(` + optionalItems + `)]`
		emptyItems = `[...[]]`
	}
	var rows strings.Builder
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&rows, "$x = [$k => ['title' => $_GET['text']], %d => 'trim']; $x[%d]['format']('x');", i, i)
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
		{"named variadic data", `call_user_func('show', assertion: $_GET['text']);`, false},
		{"named unpacked callback", `array_map(...['array' => $items, 'callback' => $_GET['format']]);`, true},
		{"named unpacked data", `array_map(...['array' => $_GET['rows'], 'callback' => 'trim']);`, false},
		{"named unpacked mask", `$f = trim(...['characters' => $_GET['mask'], 'string' => 'trim']); $f('x');`, false},
		{"unpacked positions follow insertion order", `array_map(...[9 => 'trim', 0 => $_GET['rows']]);`, false},
		{"unpacked callback after fixed data", `array_filter(...[9 => [], 0 => $_GET['format']]);`, true},
		{"unpacked data after callback", `array_filter(...[9 => [], 0 => 'trim', 4 => $_GET['flags']]);`, false},
		{"unpacked keyed list", `['cb' => $f] = [...['title' => $_GET['title'], 'cb' => 'trim']]; $f('x');`, false},
		{"unpacked overwritten key", `$x = ['cb' => $_GET['text'], ...['cb' => 'trim']]; $x['cb']('x');`, false},
		{"unpacked renumbered list", `[$f, $t] = [...[7 => 'trim', 0 => $_GET['text']]]; $f('x');`, false},
		{"unpacked renumbered callback", `[$t, $f] = [...[7 => 'trim', 0 => $_GET['format']]]; $f('x');`, true},
		{"unpacked after explicit index", `$x = [10 => 'trim', ...[3 => $_GET['text']]]; $x[10]('x');`, false},
		{"unpacked later key", `foreach ([...[$_GET['format'] => 'x']] as $f => $text) $f($text);`, true},
		{"conditional foreach key", `foreach ($ok ? [$_GET['format'] => 'x'] : [] as $f => $text) $f($text);`, true},
		{"conditional foreach value", `foreach ($ok ? [$_GET['format'] => 'trim'] : [] as $f) $f('x');`, false},
		{"key grouped in a lookup", `$x['text'] = $_GET['text']; $x[('format')]('x');`, false},
		{"literal closing bracket", `$x[']'] = $_GET['text']; $x[0]('x');`, false},
		{"append and zero padded key", `$x[] = $_GET['text']; $x['01']('x');`, false},
		{"negative index", `$x[-1] = $_GET['text']; $x[0]('x');`, false},
		{"octal index", `$x[010] = $_GET['text']; $x[10]('x');`, false},
		{"binary index", `$x[0b10] = $_GET['text']; $x[10]('x');`, false},
		{"escaped key", `$x['Text\\Label'] = $_GET['text']; $x['format']('x');`, false},
		{"interpolated literal key", `$x['text'] = $_GET['text']; call_user_func("$x[format]", 'x');`, false},
		{"interpolated same key", `$x['format'] = $_GET['format']; call_user_func("$x[format]", 'x');`, true},
		{"braced static property", `Page::${'format'} = $_GET['format']; call_user_func(Page::$format, 'x');`, true},
		{"other braced static property", `Page::${'title'} = $_GET['text']; call_user_func(Page::$format, 'x');`, false},
		{"global followed by local", `function setTitle() { global $page; $x['title'] = $_GET['text']; } $x['title'] = 'trim'; $x['title']('x');`, false},
		{"multiple globals", `function show() { global $page, $x; $x['title']('x'); } $x['title'] = $_GET['format'];`, true},
		{"assertion with fallback flags", `assert($_GET['text'] ?: $flags & 1);`, true},
		{"assertion with flags condition", `assert(($flags & 1) ?: $_GET['text']);`, true},
		{"assertion on flags only", `$x = $_GET['text']; assert(($flags & 1) ?: false);`, false},
		{"assertion on arrow key", `$x['a->b'] = $_GET['text']; assert($x['a->b']);`, true},
		{"attributed anonymous class arm", `$f = $show ? new #[Format] class {} : $_GET['format']; $f('x');`, true},
		{"readonly anonymous class arm", `$f = $show ? new readonly class {} : $_GET['format']; $f('x');`, true},
		{"attributed class condition", `$f = $_GET['show'] ? new #[Format] class {} : 'trim'; $f('x');`, false},
		{"boolean key", `$x[false] = $_GET['text']; $x[1]('x');`, false},
		{"integer key with separator", `$x[1_000] = $_GET['text']; $x[1]('x');`, false},
		{"null key", `$x[null] = $_GET['format']; $x['']('x');`, true},
		{"text key after dynamic key", `$x = [$k => 'trim', $_GET['text'], 'format' => 'trim']; $x['format']('x');`, false},
		{"number after dynamic key", `$x = [$k => 'trim', $_GET['format']]; $x[1]('x');`, true},
		{"different property after dynamic key", `$o = (object) [$k => 'trim', $_GET['text']]; ($o->format)('x');`, false},
		{"indexed list after dynamic key", `[$f] = [$k => 'trim', $_GET['format']]; $f('x');`, true},
		{"unpacked request keys", `foreach ([...$_GET] as $f => $text) $f($text);`, true},
		{"deep grouped text", `$f = ` + strings.Repeat("trim((", 8000) + `$_GET['format']` + strings.Repeat("))", 8000) + `; $f('x');`, true},
		{"deep nested array", `$x=` + strings.Repeat("[", 4000) + `$_GET['format']` + strings.Repeat("]", 4000) + `; $x` + strings.Repeat("[0]", 4000) + `('x');`, true},
		{"deep nested array with keys", `$x = ` + strings.Repeat("array('k' => ", 1000) + `$_GET['format']` + strings.Repeat(", 'trim')", 1000) + `; call_user_func($x` + strings.Repeat("['k']", 1000) + `, 'x');`, true},
		{"deep nested array other item", `$x = ` + strings.Repeat("array(", 1000) + `$_GET['text']` + strings.Repeat(", 'trim')", 1000) + `; call_user_func($x` + strings.Repeat("[0]", 999) + `[1], 'x');`, false},
		{"deep list targets", strings.Repeat("list(", 1000) + `$f` + strings.Repeat(")", 1000) + " = " + strings.Repeat("array(", 1000) + `$_GET['format']` + strings.Repeat(")", 1000) + `; call_user_func($f, 'x');`, true},
		{"deep grouped test", `$f = ` + strings.Repeat("(", 12500) + `$_GET['show']` + strings.Repeat(")", 12500) + ` ? 'trim' : 'strlen'; $f('x');`, false},
		{"deep dynamic path", `$x` + strings.Repeat("[$i]", 1200) + `['text'] = $_GET['text']; $x` + strings.Repeat("[$j]", 1200) + `['format']('x');`, false},
		{"called below named row", `$x['row'] = $_GET; $x[$i]['format']('x');`, true},
		{"called above named row", `$x[$i]['format'] = $_GET['format']; $x['row']('x');`, false},
		{"literal plus key", `$x['+'] = $_GET['text']; $x[0]('x');`, false},
		{"append under wildcard", `$x[$i][] = $_GET['format']; $x[$j][$n]('x');`, true},
		{"append before other column", `$x[]['text'] = $_GET['text']; $x[$i]['format']('x');`, false},
		{"wildcard and fixed paths", `$x['a']['text'] = $_GET['text']; $x[$i]['format'] = $_GET['format']; $x['a']['format']('x');`, true},
		{"crossed dynamic keys", `$x[0][$i]['format'] = $_GET['format']; $x[$j][1]['format']('x');`, true},
		{"crossed keys other field", `$x[0][$i]['text'] = $_GET['text']; $x[$j][1]['format']('x');`, false},
		{"unrelated paths stay separate", `$x[0]['title'] = $_GET['text']; $x[1]['format'] = $_GET['format']; $x[0]['format']('x');`, false},
		{"large argument table", `$x = [` + strings.Repeat("[1,2,3,4],", 9800) + `]; array_map('trim', $_GET['items']);`, false},
		{"next index after negative key", fmt.Sprintf(`$x = [-5 => 'trim', $_GET['format']]; $x[%d]('x');`, literalIndex), true},
		{"negative literal at zero", `$x = array('head' => 'trim', '-5' => 'trim', $_GET['format']); call_user_func($x[0], 'x');`, literalIndex == 0},
		{"negative literal below zero", `$x = array(-5 => 'trim', -9 => 'trim', $_GET['format']); call_user_func($x[-4], 'x');`, literalIndex == -4},
		{"negative write at zero", `$x = array(); $x[-5] = 'trim'; $x[] = $_GET['format']; call_user_func($x[0], 'x');`, appendIndex == 0},
		{"negative write below zero", `$x = []; $x[-5] = 'trim'; $x[] = $_GET['format']; $x[-4]('x');`, appendIndex == -4},
		{"negative write keeps first item", `$x = array(); $x[-5] = 'trim'; $x[] = $_GET['text']; call_user_func($x[-5], 'x');`, false},
		{"append after negative literal", `$x = array(-5 => 'trim'); $x[] = $_GET['format']; call_user_func($x[-4], 'x');`, literalIndex == -4},
		{"append after named literal", `$x = array('head' => 'trim'); $x[-5] = 'trim'; $x[] = $_GET['format']; call_user_func($x[0], 'x');`, literalIndex == 0},
		{"append after named write", `$x = array(); $x['head'] = 'trim'; $x[-5] = 'trim'; $x[] = $_GET['format']; call_user_func($x[0], 'x');`, appendIndex == 0},
		{"append after empty unpack at zero", `$x = ` + emptyItems + `; $x[-5] = 'trim'; $x[] = $_GET['format']; call_user_func($x[0], 'x');`, literalIndex == 0},
		{"append after empty unpack below zero", `$x = ` + emptyItems + `; $x[-5] = 'trim'; $x[] = $_GET['format']; call_user_func($x[-4], 'x');`, literalIndex == -4},
		{"append after smaller index", `$x = array(7 => 'trim'); $x[0] = 'strlen'; $x[] = $_GET['text']; $x[7]('x');`, false},
		{"second append", `$x = array(); $x[] = 'trim'; $x[] = $_GET['format']; $x[1]('x');`, true},
		{"append keeps prior callback", `$x = array(); $x[] = 'trim'; $x[] = $_GET['text']; $x[0]('x');`, false},
		{"append after unknown key", `$x = array(); $x[$k] = 'trim'; $x[] = $_GET['format']; $x[3]('x');`, true},
		{"append after optional item", `$x = ` + optionalItems + `; $x[] = $_GET['format']; $x[0]('x');`, true},
		{"append after conditional reset", `$x = array('trim'); if ($reset) $x = array(); $x[] = $_GET['format']; $x[1]('x');`, true},
		{"append after call", `$x = array(); fillRows($x); $x[] = $_GET['format']; $x[2]('x');`, true},
		{"append after nested write", `$x = array(); $x[] = $x[3] = $_GET['format']; $x[4]('x');`, true},
		{"append after nested call", `$x = array(); $x[] = fillRows($x) ? $_GET['format'] : 'trim'; $x[2]('x');`, true},
		{"append after stored increment", `$x = array(); $x[] = $x[5]++; $x[] = $_GET['format']; call_user_func($x[7], 'x');`, true},
		{"append after stored include", `$x = array(); $x[] = include 'rows.php'; $x[] = $_GET['format']; call_user_func($x[7], 'x');`, true},
		{"append after stored reference", `$x = array(); $x[] = &$x[5]; $x[] = $_GET['format']; call_user_func($x[7], 'x');`, true},
		{"append after stored property", `$x = array(); $x[] = $row->next; $x[] = $_GET['format']; call_user_func($x[7], 'x');`, true},
		{"append after stored element", `$x = array(); $x[] = $row['next']; $x[] = $_GET['format']; call_user_func($x[7], 'x');`, true},
		{"append after joined object", `$x = array(); $x[] = $row . ''; $x[] = $_GET['format']; call_user_func($x[7], 'x');`, true},
		{"append after quoted object", `$x = array(); $x[] = "row $row"; $x[] = $_GET['format']; call_user_func($x[7], 'x');`, true},
		{"append after literal with increment", `$x = array($y++); $x[] = $_GET['format']; call_user_func($x[7], 'x');`, true},
		{"append after unpacked object", `$x = [...$row]; $x[] = $_GET['format']; $x[7]('x');`, true},
		{"append after plain rows", `$x = array('a' => array(-1, 'trim')); $x[] = 'trim'; $x[] = $name; $x[] = $_GET['text']; call_user_func($x[0], 'x');`, false},
		{"append after changing variable", `$x = array('trim'); $y = array(); $x[] = $_GET['format']; $x[1]('x');`, true},
		{"negative key and string", `$x[-5] = $_GET['format']; $x['-5']('x');`, true},
		{"escape letter in key", `$x["label\e"] = $_GET['format']; call_user_func($x['label\e'], 'x');`, slashE},
		{"escaped numeric key", `$x["\x31\062"] = $_GET['format']; call_user_func($x[12], 'x');`, true},
		{"escaped numeric key beside callback", `$x["\X31\062"] = $_GET['text']; call_user_func($x[1], 'x');`, false},
		{"literal slash before key digits", `$x["\\123"] = $_GET['text']; call_user_func($x['S'], 'x');`, false},
		{"joined literal key beside callback", `$x['for' . 'mat'] = $_GET['text']; call_user_func($x['other'], 'x');`, false},
		{"double quoted escaped key", `$x["Text\\Label"] = $_GET['text']; $x['format']('x');`, false},
		{"same escaped key", `$x["Text\\Label"] = $_GET['format']; $x['Text\Label']('x');`, true},
		{"heredoc extra indentation", "$f = <<<TEXT\n   {$_GET['format']}\n  TEXT;\n$f('x');", false},
		{"heredoc trailing spaces", "$f = <<<TEXT\n{$_GET['format']}  \nTEXT;\n$f('x');", false},
		{"heredoc interior space", "$f = <<<TEXT\n$prefix {$_GET['format']}\nTEXT;\n$f('x');", false},
		{"heredoc CRLF", "$f = <<<TEXT\r\n{$_GET['format']}\r\nTEXT;\r\n$f('x');", true},
		{"assertion with string bits", `assert((0 & 1) ?: '' . ($_GET['text'] | ''));`, true},
		{"assertion on text joined to flags", `assert($_GET['text'] . (1 | 2));`, true},
		{"assertion on flags joined to text", `assert((1 | 2) . $_GET['text']);`, true},
		{"assertion on text extended by flags", `$x = $_GET['text']; $x .= (1 | 2); assert($x);`, true},
		{"assertion with joined sum", `assert($_GET['digits'] . 3 + 1);`, concatLast},
		{"assertion with joined difference", `assert($_GET['digits'] . 3 - 1);`, concatLast},
		{"assertion with joined left shift", `assert($_GET['digits'] . 3 << 1);`, concatLast},
		{"assertion with joined right shift", `assert(14 >> 1 . $_GET['digits']);`, concatLast},
		{"assertion with grouped sum", `assert($_GET['digits'] . (3 + 1));`, true},
		{"assertion with grouped text", `assert(($_GET['digits'] . 3) - 1);`, false},
		{"brace offset in key", `$x["ab"{0}] = $_GET['format']; $x['a']('x');`, true},
		{"brace offset in lookup", `$x['a'] = $_GET['format']; $x["ab"{0}]('x');`, true},
		{"brace offset before callback choice", `array_map("ab"{0} ? $_GET['format'] : 'trim', $items);`, true},
		{"brace offset on a call", `array_map(strtolower("ab"){0} ? $_GET['format'] : 'trim', $items);`, true},
		{"brace offset on a list", `$f = array($_GET['format']){0}; $f('x');`, true},
		{"brace offset on a group", `$f = ("ab"){0} ? $_GET['format'] : 'trim'; $f('x');`, true},
		{"brace offset repeated", `$f = array("ab"){0}{1} ? $_GET['format'] : 'trim'; $f('x');`, true},
		{"brace offset on a property", `array_map(row()->name{0} ? $_GET['format'] : 'trim', $items);`, true},
		{"brace offset on a named property", `array_map(row()->$name{0} ? $_GET['format'] : 'trim', $items);`, true},
		{"brace offset binds to name or property", `$o->a[0] = $_GET['format']; $name = 'a'; call_user_func($o->$name{0}, 'x');`, !indexName},
		{"bracket binds to name or property", `$o->a[0] = $_GET['format']; $name = 'a'; call_user_func($o->$name[0], 'x');`, !indexName},
		{"bracket after explicit property name", `$o->a[0] = $_GET['format']; $name = 'a'; call_user_func($o->{$name}[0], 'x');`, true},
		{"brace offset on server metadata", `$root = $_SERVER{'DOCUMENT_ROOT'}; assert('is_string($root)');`, false},
		{"brace offset on request metadata", `$agent = $_SERVER{'HTTP_USER_AGENT'}; assert('is_string($agent)');`, true},
		{"brace offset on globals", `$q = $GLOBALS{'_GET'}{'q'}; assert('is_string($q)');`, true},
		{"brace offset on a method property", `$f = $o->row()->name{0} ? $_GET['format'] : 'trim'; $f('x');`, true},
		{"brace offset on a property in a test", `$f = row()->name{0} == $_GET['show'] ? 'trim' : 'strlen'; $f('x');`, false},
		{"brace offset in a test", `$f = "ab"{0} == $_GET['show'] ? 'trim' : 'strlen'; $f('x');`, false},
		{"block after a condition", `if (isset($_GET['show'])) { $f = 'trim'; } $f('x');`, false},
		{"piped name", `$f = $_GET['format'] |> trim(...); $f('x');`, true},
		{"piped name through named function", `$f = $_GET['format'] |> 'trim'; $f('x');`, true},
		{"piped name through grouped function", `$f = $_GET['format'] |> (trim(...)); $f('x');`, true},
		{"piped into grouped call_user_func", `$_GET['format'] |> (call_user_func(...));`, true},
		{"piped name through function or fallback", `$f = $_GET['format'] |> (trim(...) ?: $other); $f('x');`, true},
		{"piped name through default function", `$f = $_GET['format'] |> ($clean ?? trim(...)); $f('x');`, true},
		{"piped name through chosen text", `$f = $_GET['format'] |> ($clean ? 'trim' : 'strrev'); $f('x');`, true},
		{"piped name through matched function", `$f = $_GET['format'] |> (match ($clean) { 1 => trim(...), default => $other }); $f('x');`, true},
		{"piped into chosen call_user_func", `$_GET['format'] |> (call_user_func(...) ?: $other);`, true},
		{"piped lookup or fallback", `$f = $_GET['page'] |> ($find ?? findPage(...)); $f('x');`, false},
		{"piped lookup", `$f = $_GET['page'] |> findPage(...); $f('x');`, false},
		{"piped lookup by name", `$f = $_GET['page'] |> 'findPage'; $f('x');`, false},
		{"piped lookup by joined name", `$f = $_GET['page'] |> ('trim' . 'Page'); $f('x');`, false},
		{"piped lookup returned by trim", `$f = $_GET['page'] |> trim('findPage'); $f('x');`, false},
		{"piped grouped text name", `$f = $_GET['format'] |> ('\\TrIm'); $f('x');`, true},
		{"piped uppercase text", `$f = $_GET['format'] |> 'strtoupper'; $f('x');`, true},
		{"piped escaped text name", `$f = $_GET['format'] |> "\x74rim"; $f('x');`, true},
		{"piped escaped lookup name", `$f = $_GET['page'] |> "\146indPage"; $f('x');`, false},
		{"piped unicode text name", `$f = $_GET['format'] |> "\u{74}rim"; $f('x');`, true},
		{"piped joined text name", `$f = $_GET['format'] |> ('tr' . 'im'); $f('x');`, true},
		{"piped fixed suffix", `$f = ($_GET['q'] |> trim(...)) . 'rk'; $f('x');`, false},
		{"piped into request", `'x' |> $_GET['format'];`, true},
		{"piped into variable", `$f = $_GET['format']; 'x' |> $f;`, true},
		{"piped into call_user_func", `$_GET['format'] |> call_user_func(...);`, true},
		{"piped key", `$x['A' |> strtolower(...)] = $_GET['format']; $x['a']('x');`, true},
		{"pipe before callback choice", `$f = 'a' |> trim(...) ? $_GET['format'] : 'trim'; $f('x');`, true},
		{"piped data", `$f = 'trim'; $t = $_GET['text'] |> $f; $f($t);`, false},
		{"piped test", `$f = $_GET['show'] |> trim(...) == 'a' ? 'trim' : 'strlen'; $f('x');`, false},
		{"assertion with string mask", `assert($_GET['text'] ^ ' ');`, true},
		{"assertion with numeric mask", `assert(($_GET['flags'] ?? '') & 1);`, false},
		{"assertion with numeric cast", `assert($flags & (int) $_GET['flags']);`, false},
		{"empty unpack before callback", `array_map(...$args, ...[$_GET['format'], $rows]);`, true},
		{"empty unpack before data", `array_map(...$args, ...['trim', $_GET['rows']]);`, false},
		{"unpacked named callback after data", `array_filter(...[$rows], ...['mode' => 0, 'callback' => $_GET['format']]);`, true},
		{"unpacked choices of data", `array_map(...($ok ? ['trim', $_GET['rows']] : ['strlen', $rows]));`, false},
		{"unpacked choices of callbacks", `array_map(...($ok ? [$_GET['format'], $rows] : ['strlen', $rows]));`, true},
		{"unpacked selected row", `array_map(...[['trim', $_GET['rows']]][0]);`, false},
		{"unpacked fixed after unknown key", `$x = [$k => 'trim', ...['text' => $_GET['text']]]; $x['format']('x');`, false},
		{"unpacked match result", `array_map(...match ($id) { 0 => ['trim', $_GET['rows']], default => ['strlen', $rows] });`, false},
		{"unpacked unequal lists", `array_map(...($ok ? ['trim', $_GET['rows']] : ['strlen', $rows, $cols]));`, false},
		{"unpacked empty choice", `array_map(...($ok ? [] : ['trim']), ...[$_GET['format'], $rows]);`, true},
		{"unpacked named choices", `array_map(...($ok ? ['array' => $_GET['rows'], 'callback' => 'trim'] : ['callback' => 'strlen', 'array' => $rows]));`, false},
		{"unpacked choice in array", `$x = [...($ok ? ['trim', $_GET['rows']] : ['strlen', $rows, $cols])]; $x[0]('x');`, false},
		{"unpacked missing key", `$x = ['cb' => $_GET['format'], ...($ok ? ['cb' => 'trim'] : [])]; $x['cb']('x');`, true},
		{"unpacked union data", `array_map(...(['trim'] + [1 => $_GET['rows']]));`, false},
		{"unpacked union callback", `array_filter(...([7 => $rows] + [4 => $_GET['format'], 0 => $mode]));`, true},
		{"unpacked union mode", `array_filter(...([7 => $rows] + [4 => 'trim', 0 => $_GET['mode']]));`, false},
		{"union same key", `array_map(...(['trim'] + [$_GET['format'], $rows]));`, true},
		{"unpacked union after empty choice", `array_map(...(($ok ? [] : ['trim']) + [1 => $_GET['format'], 2 => $rows]));`, true},
		{"explicit key replaces dynamic", `$x = [$k => $_GET['text'], 'cb' => 'trim']; $x['cb']('x');`, false},
		{"dynamic key replaces explicit", `$x = ['cb' => 'trim', $k => $_GET['format']]; $x['cb']('x');`, true},
		{"explicit key in lookup", `([$k => $_GET['text'], 'cb' => 'trim'])['cb']('x');`, false},
		{"explicit key in nested array", `$x = [[$k => $_GET['text'], 'cb' => 'trim']]; $x[0]['cb']('x');`, false},
		{"explicit key keeps other choices", `$x = [$k => $_GET['format'], 'title' => 'ok']; $x['cb']('x');`, true},
		{"explicit key after unpack", `$x = [...$_GET, 'cb' => 'trim']; $x['cb']('x');`, false},
		{"explicit key in unpack", `$x = [$k => $_GET['text'], ...['cb' => 'trim']]; $x['cb']('x');`, false},
		{"different writes to dynamic key", `$x = [$k => $_GET['text'], 'cb' => 'trim']; $x[$j] = $_GET['format']; $x['cb']('x');`, true},
		{"overwritten at different levels", `$x = [$k => [$j => $_GET['text'], 'title' => 'trim'], 'row' => ['cb' => 'trim']]; $x['row']['cb']('x'); $x['page']['title']('x');`, false},
		{"nested key still present", `$x = [$k => [$j => $_GET['format'], 'title' => 'trim'], 'row' => ['cb' => 'trim']]; $x['page']['cb']('x');`, true},
		{"many overwritten keys", rows.String(), false},
		{"other heredoc key", "$x[<<<LABEL\ntext\nLABEL\n] = $_GET['text']; $x['format']('x');", false},
		{"same heredoc key", "$x[<<<LABEL\nformat\nLABEL\n] = $_GET['format']; $x['format']('x');", true},
		{"other nowdoc key", "$x[<<<'LABEL'\ntext\nLABEL\n] = $_GET['text']; $x['format']('x');", false},
		{"braced static assertion", `Page::${'format'} = $_GET['format']; assert(Page::${'format'});`, true},
		{"fixed string cast as key", `$x[(string) 'title'] = $_GET['text']; $x['format']('x');`, false},
		{"float key", `$x[0.0] = $_GET['text']; $x[1]('x');`, false},
		{"negative float key", `$x[-1.0] = $_GET['format']; $x[-1]('x');`, true},
		{"inverted key", `$x[~1] = $_GET['format']; $x[-2]('x');`, true},
		{"fixed match suffix", `$f = $_GET['page'] . match ($kind) { 0 => '_render', default => '_show' }; $f();`, false},
		{"long default chain", `$f = ` + strings.Repeat("$x ?? ", 40000) + `$_GET['format']; $f('x');`, true},
		{"long default condition", `$f = ` + strings.Repeat("$x ?? ", 40000) + `$_GET['show'] ? 'trim' : 'strlen'; $f('x');`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.src, "|>") && !pipe {
				t.Skip("PHP before 8.5 has no pipe operator")
			}
			file := filepath.Join(dir, "sample.php")
			if err := os.WriteFile(file, []byte("<?php "+tc.src), 0o600); err != nil {
				t.Fatal(err)
			}
			const inspect = `require $argv[1]; echo csm_is_webshell(csm_inspect($argv[2])) ? 'block' : 'pass';`
			out, err := exec.Command("php", "-d", "memory_limit=96M", "-d", "error_reporting=-1", "-d", "display_errors=1", "-r", inspect, shield, file).CombinedOutput()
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
