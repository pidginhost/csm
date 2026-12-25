package phptaint

import (
	"context"
	"strings"
	"testing"
)

const remoteReply = "$v = file_get_contents('https://e.example/x');\n"

func evalFlows(t *testing.T, src string) int {
	t.Helper()
	r := Analyze(context.Background(), []byte("<?php\n"+src))
	if r.Status != StatusAnalyzed {
		t.Fatalf("status %v (%s) for:\n%s", r.Status, r.Reason, src)
	}
	return r.TotalResults
}

// A value that was just compared equal to a quoted string is that string. The
// phpxmlrpc library builds its wrappers this way from a server's reply.
func TestComparedValueCarriesNothingRemote(t *testing.T) {
	for name, src := range map[string]string{
		"concat":     `$c = 'x'; if ($v == 'base64') { $c .= "f('$v');"; } eval($c);`,
		"identical":  `$c = 'x'; if ($v === 'base64') { $c = 'f(' . $v . ');'; } eval($c);`,
		"either":     `$c = 'x'; if ($v == 'a' || 'b' == $v or $v === "c") { $c .= "\$p$i = '$v';\n"; } eval($c);`,
		"brackets":   `$c = 'x'; if (($v == 'a') || (($v == 'b'))) { $c .= ("{$v}" . 1); } eval($c);`,
		"no braces":  `$c = 'x'; if ($v == 'a') $c .= $v; eval($c);`,
		"alt syntax": `$c = 'x'; if ($v == 'a'): $c .= $v; endif; eval($c);`,
		"else clean": `$c = 'x'; if ($v == 'a') { $c .= $v; } else { $c .= 'y'; } eval($c);`,
		"loop":       `$c = 'x'; foreach (array(1, 2) as $i) { if ($v == 'a') { $c .= $v; } } eval($c);`,
	} {
		t.Run(name, func(t *testing.T) {
			if n := evalFlows(t, remoteReply+src); n != 0 {
				t.Errorf("%d flows, want none:\n%s", n, src)
			}
			// The same code must be a flow without the comparison, or this
			// proves nothing.
			bare := strings.NewReplacer("$v == 'a'", "$i", "$v == 'b'", "$i", "'b' == $v", "$i",
				`$v === "c"`, "$i", "$v == 'base64'", "$i", "$v === 'base64'", "$i").Replace(src)
			if n := evalFlows(t, remoteReply+bare); n == 0 {
				t.Errorf("no flow without the comparison:\n%s", bare)
			}
		})
	}
}

func TestComparisonThatProvesNothingKeepsTheFlow(t *testing.T) {
	for name, src := range map[string]string{
		"not equal":             `if ($v != 'a') { $c = "$v"; } eval($c);`,
		"not identical":         `if ($v !== 'a') { $c = "$v"; } eval($c);`,
		"negated":               `if (!($v == 'a')) { $c = "$v"; } eval($c);`,
		"else":                  `if ($v == 'a') { $c = 'x'; } else { $c = "$v"; } eval($c);`,
		"elseif":                `if ($v == 'a') { $c = 'x'; } elseif ($i) { $c = "$v"; } eval($c);`,
		"after the branch":      `if ($v == 'a') { $c = 'x'; } $c .= $v; eval($c);`,
		"or something else":     `if ($v == 'a' || $i) { $c = "$v"; } eval($c);`,
		"or something first":    `if ($i || $v == 'a') { $c = "$v"; } eval($c);`,
		"or another variable":   `if ($v == 'a' || $i == 'b') { $c = "$v"; } eval($c);`,
		"xor":                   `if ($v == 'a' xor $v == 'b') { $c = "$v"; } eval($c);`,
		"and reassigns":         `if ($v == 'a' && $v = file_get_contents('https://e.example/y')) { $c = "$v"; } eval($c);`,
		"another variable":      `$w = $v; if ($i == 'a') { $c = "$w"; } eval($c);`,
		"number":                `if ($v == 0) { $c = "$v"; } eval($c);`,
		"true":                  `if ($v == true) { $c = "$v"; } eval($c);`,
		"constant":              `if ($v == LIMIT) { $c = "$v"; } eval($c);`,
		"variable":              `if ($v == $i) { $c = "$v"; } eval($c);`,
		"itself":                `if ($v == $v) { $c = "$v"; } eval($c);`,
		"interpolated":          `if ($v == "$v") { $c = "$v"; } eval($c);`,
		"assigned in condition": `if (($v = file_get_contents('https://e.example/y')) == 'a') { $c = "$v"; } eval($c);`,
		"part of the value":     `if ($v[0] == 'a') { $c = "$v"; } eval($c);`,
		"property":              `if ($v->a == 'a') { $c = "$v"; } eval($c);`,
		"length":                `if (strlen($v) == '9') { $c = "$v"; } eval($c);`,
		"reassigned in branch":  `$w = $v; if ($v == 'a') { $v = $w; $c = "$v"; } eval($c);`,
		"alias in branch":       `$w = $v; $r =& $v; if ($v == 'a') { $r = $w; $c = "$v"; } eval($c);`,
		"nested assignment":     `$w = $v; if ($v == 'a') { $c = ($v = $w) . $v; } eval($c);`,
		"jump into the branch":  `goto in; if ($v == 'a') { in: $c = "$v"; } eval($c);`,
		"call in branch":        `if ($v == 'a') { $c = f($v) . $v; } eval($c);`,
		"other value in branch": `$w = $v; if ($v == 'a') { $c = "$v$w"; } eval($c);`,
		"reference":             `if ($v == 'a') { $c =& $v; } eval($c);`,
		"nested branch":         `if ($v == 'a') { if ($i) { $v = file_get_contents('https://e.example/y'); $c = $v; } } eval($c);`,
		"computed name":         `if ($$v == 'a') { $c = "$v"; } eval($c);`,
		"computed name first":   `if ($$i == 'a' || $v == 'b') { $c = "$v"; } eval($c);`,
		"computed name last":    `if ($v == 'a' || $$i == 'b') { $c = "$v"; } eval($c);`,
		"unrelated call":        `if ($v == 'a') { $c = f($i) . $v; } eval($c);`,
		"call in a name":        `if ($v == 'a') { $c = ${f($i)} . $v; } eval($c);`,
		"second statement":      `$w = $v; if ($v == 'a') { $v = $w; $c = $v; } eval($c);`,
		"array target":          `if ($v == 'a') { $c[f()] = $v; } eval($c);`,
		"loop condition":        `while ($v == 'a') { $c = "$v"; } eval($c);`,
	} {
		t.Run(name, func(t *testing.T) {
			if n := evalFlows(t, remoteReply+src); n == 0 {
				t.Errorf("flow lost:\n%s", src)
			}
		})
	}
}

// The comparison holds in its own scope only.
func TestComparedValueStaysInItsScope(t *testing.T) {
	src := `function g($h) { $v = curl_exec($h); $c = 'x'; if ($v == 'a') { $c = $v; } eval($c); }
function k($h) { $v = curl_exec($h); $c = $v; eval($c); }`
	if n := evalFlows(t, src); n != 1 {
		t.Errorf("%d flows, want the one in k", n)
	}
}

// Code the comparison cannot see can still change the value: an object that
// answers differently when read again, or a handler that runs while the text
// is built.
func TestComparedValueThatOtherCodeCanChange(t *testing.T) {
	const object = `class A { public $n = 0; public $r; function __construct($r) { $this->r = $r; }
	function __toString() { return $this->n++ ? $this->r : 'a'; } }
$v = new A(file_get_contents('https://e.example/x')); `
	for name, src := range map[string]string{
		"object":           object + `if ($v == 'a') { $c = "$v"; } eval($c);`,
		"object lowercase": strings.Replace(object, "__toString", "__TOSTRING", 1) + `if ($v == 'a') { $c = "$v"; } eval($c);`,
		"object from a trait": strings.Replace(object, "function __toString", "use T { text as __toString; } function text", 1) +
			`if ($v == 'a') { $c = "$v"; } eval($c);`,
		"object read first": remoteReply + `class A { public $r; function __toString() { $GLOBALS['v'] = $this->r; return ''; } }
$o = new A; $o->r = $v; $v = 'a'; if ($v == 'a') { $c = "$o$v"; } eval($c);`,
		"error handler": remoteReply + `$w = $v; $v = 'a'; set_error_handler(function () { $GLOBALS['v'] = $GLOBALS['w']; return true; });
if ($v == 'a') { $c = "$missing$v"; } eval($c);`,
		"tick": remoteReply + `$w = $v; $v = 'a'; register_tick_function(function () { $GLOBALS['v'] = $GLOBALS['w']; });
if ($v == 'a') { $c = "$v"; } eval($c);`,
		"signal": remoteReply + `$w = $v; $v = 'a'; pcntl_signal(SIGALRM, function () { $GLOBALS['v'] = $GLOBALS['w']; });
if ($v == 'a') { $c = "$v"; } eval($c);`,
		"in a function": `function f($h) { $v = curl_exec($h); $c = ''; if ($v == 'a') { $c = $v; } eval($c); }
class A { function __toString() { return ''; } }`,
		"returned": `function f($h) { $v = curl_exec($h); $c = ''; if ($v == 'a') { $c = $v; } return $c; } eval(f($h));
class A { function __toString() { return ''; } }`,
	} {
		t.Run(name, func(t *testing.T) {
			if n := evalFlows(t, src); n == 0 {
				t.Errorf("flow lost:\n%s", src)
			}
		})
	}
}
