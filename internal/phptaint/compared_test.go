package phptaint

import (
	"context"
	"strings"
	"testing"
)

const remoteReply = "$v = file_get_contents('https://e.example/x');\n"

func inFunction(src string) string { return "function build($h) {\n" + src + "\n}" }

func evalFlows(t *testing.T, src string) int {
	t.Helper()
	r := Analyze(context.Background(), []byte("<?php\n"+src))
	if r.Status != StatusAnalyzed {
		t.Fatalf("status %v (%s) for:\n%s", r.Status, r.Reason, src)
	}
	return r.TotalResults
}

// The phpxmlrpc library builds its wrappers from a server's reply.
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
		"comment":    `/* SplFileObject */ if ($v == 'a') { $c = "$v"; } eval($c);`,
		"anonymous":  `new #[Example] class {}; if ($v == 'a') { $c = "$v"; } eval($c);`,
		"variables":  `$openFiles = []; $newInstance = false; if ($v == 'a') { $c = "$v"; } eval($c);`,
	} {
		t.Run(name, func(t *testing.T) {
			if n := evalFlows(t, inFunction(remoteReply+src)); n != 0 {
				t.Errorf("%d flows, want none:\n%s", n, src)
			}
			// The same code must be a flow without the comparison, or this
			// proves nothing.
			bare := strings.NewReplacer("$v == 'a'", "$i", "$v == 'b'", "$i", "'b' == $v", "$i",
				`$v === "c"`, "$i", "$v == 'base64'", "$i", "$v === 'base64'", "$i").Replace(src)
			if n := evalFlows(t, inFunction(remoteReply+bare)); n == 0 {
				t.Errorf("no flow without the comparison:\n%s", bare)
			}
		})
	}
}

func TestComparedXMLRPCType(t *testing.T) {
	const wrapper = `function parseHeaders(&$data) { return trim($data); }
function inspect($name) { return new ReflectionFunction($name); }
function makeClient($class) { return new $class(); }
function dispatch($fn, $args) { return call_user_func_array($fn, $args); }
function build($h, $prefix) {
	$msig = decode(curl_exec($h));
	$innercode = '';
	for ($i = 1; $i < count($msig); $i++) {
		if (is_array($msig)) {
			$ptype = $msig[$i];
		} else {
			$ptype = $msig->arraymem($i);
			$ptype = $ptype->scalarval();
		}
		if ($ptype == 'dateTime.iso8601' || $ptype == 'base64') {
			$innercode .= "\$p$i = new {$prefix}val(\$p$i, '$ptype');\n";
		}
	}
	return $innercode;
}
eval(build($h, 'xmlrpc'));`
	if n := evalFlows(t, wrapper); n != 0 {
		t.Errorf("%d flows through a checked XML-RPC type", n)
	}
	if n := evalFlows(t, strings.Replace(wrapper, "$ptype == 'base64'", "$i", 1)); n != 1 {
		t.Errorf("%d flows through an unchecked XML-RPC type, want 1", n)
	}
}

func TestComparedNumericText(t *testing.T) {
	// PHP compares strings like "01" and "1" numerically under ==.
	for _, literal := range []string{`'1'`, `'0e5'`, `" \t-.5e+2 "`, `"\x31"`, `"\061"`, `'1e-400'`} {
		for _, op := range []string{"==", "==="} {
			src := inFunction(remoteReply + `if ($v == 'a' || ` + literal + op + `$v) { $c = "[$v]"; } eval($c);`)
			want := 1
			if op == "===" {
				want = 0
			}
			if n := evalFlows(t, src); n != want {
				t.Errorf("%d flows, want %d for %s", n, want, src)
			}
		}
	}
}

func TestComparedComputedTarget(t *testing.T) {
	// PHP evaluates the target name before reading the right side. The
	// analyzer cannot key the write, so it must report the dropped input.
	for _, op := range []string{"=", ".="} {
		src := `<?php ` + remoteReply + `$w = $v; $v = 'a'; $c = '';
function target() { $GLOBALS['v'] = $GLOBALS['w']; return 'c'; }
if ($v === 'a') { ${target()} ` + op + ` "$v"; } eval($c);`
		if !hasDroppedTaint(t, src) {
			t.Errorf("missing dropped-taint marker for %s", src)
		}
	}
}

func TestComparisonThatProvesNothingKeepsTheFlow(t *testing.T) {
	for name, src := range map[string]string{
		"passed to a call":      `$v = trim($v); if ($v == 'a') { $c = "$v"; } eval($c);`,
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
		"identical variable":    `if ($v === $i) { $c = "$v"; } eval($c);`,
		"identical constant":    `if ($v === LIMIT) { $c = "$v"; } eval($c);`,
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
			if n := evalFlows(t, inFunction(remoteReply+src)); n == 0 {
				t.Errorf("flow lost:\n%s", src)
			}
		})
	}
}

// The comparison holds in its own scope only.
func TestComparedValueStaysInItsScope(t *testing.T) {
	const checked = `function g($h) { $v = curl_exec($h); $c = 'x'; if ($v == 'a') { $c = $v; } eval($c); }`
	// Distinct sinks keep the two results from being deduplicated.
	src := checked + `
function k($h) { $v = curl_exec($h); $c = $v; include $c; }`
	if n := evalFlows(t, src); n != 1 {
		t.Errorf("%d flows, want the one in k", n)
	}
	if n := evalFlows(t, strings.Replace(checked, "$v =", "$o = new class {}; $v =", 1)); n != 0 {
		t.Errorf("%d flows beside an anonymous class, want none", n)
	}
	independent := strings.Replace(checked, "$v =", `$a = ['v' => 1]; new class($a['v']) { function __construct(&$slot) { $slot = 2; } }; $v =`, 1)
	if n := evalFlows(t, independent); n != 0 {
		t.Errorf("%d flows beside an independent array element, want none", n)
	}
	own := "class Reply { public $text; function pack() { $this->text =& new Reply(); $all[] =& $this->send(); } }\nfunction about($f) { return new ReflectionFunction($f); }\n" + strings.Replace(checked, "$v =", "$o = new Reply(); $v =", 1)
	if n := evalFlows(t, own); n != 0 {
		t.Errorf("%d flows beside a class of the file, want none", n)
	}
	spaced := strings.Replace(own, "ReflectionFunction", "\\ReflectionFunction", 1)
	for _, src := range []string{"namespace App;\n" + spaced, "namespace App {\n" + spaced + "\n}"} {
		if n := evalFlows(t, src); n != 0 {
			t.Errorf("%d flows beside a class of the namespace, want none:\n%s", n, src)
		}
	}
	if n := evalFlows(t, "if ($old) {\n"+strings.Replace(own, "\n", "\n}\n", 1)); n != 1 {
		t.Errorf("%d flows beside a class declared on a condition, want 1", n)
	}
}

func TestComparedClassBinding(t *testing.T) {
	const read = `function build($h) {
	$v = new Input(curl_exec($h));
	if ($v == "a\n") { $c = "$v"; }
	return $c;
}
eval(build($h));`
	for _, tc := range []struct {
		name, src string
		want      int
	}{
		{"earlier parent", `class Input extends External {} ` + read + ` return; class INPUT {}`, 1},
		// PHP declares it before the file runs, as the XML-RPC library relies on.
		{"declared last", read + ` return; class Input {}`, 0},
		{"declared twice", `if ($old) { class Input extends External {} } ` + read + ` class Input {}`, 1},
		{"PHP 7 comment", "#[Example] class Input {}\n" + read, 1},
		{"PHP 7 comment on a function", "#[Example] function f() {} class Input {}\n" + read, 1},
		{"PHP 7 comment on a trait", "#[Example] trait T {} class Input {}\n" + read, 1},
		{"PHP 7 comment on a closure", "$f = #[Example] function () {}; class Input {}\n" + read, 1},
		{"quoted attribute", `$label = '#[Example]'; class Input {} ` + read, 0},
		{"group import", `use Other\{Reply as ReflectionFunction, function f}; ` + strings.Replace(read, "Input", "ReflectionFunction", 1), 1},
		{"local import", `declare(strict_types=1); namespace N { class Reply {} } namespace M { use N\{Reply as Input}; ` + read + "}", 0},
		{"later import", `namespace N; function make() { return new Input; } use Other\Input; namespace N; class Input {} ` + read, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if n := evalFlows(t, tc.src); n != tc.want {
				t.Errorf("%d flows, want %d", n, tc.want)
			}
		})
	}

	// An attribute anywhere in the file counts, even in a later namespace.
	// The same declaration with the attributes commented out must stay clean.
	for name, decl := range map[string]string{
		"interface":       `ATTR interface I {}`,
		"parameter":       `function f(ATTR $x) {}`,
		"property":        `class C { ATTR public $x; }`,
		"method":          `class C { ATTR function f() {} }`,
		"class constant":  `class C { ATTR const X = 1; }`,
		"enum":            `ATTR enum E { case X; }`,
		"enum case":       `enum E { ATTR case X; }`,
		"anonymous class": `$x = new ATTR class {};`,
		"nested closure":  `function f() { return ATTR function () {}; }`,
		"arrow function":  `$f = ATTR fn() => 1;`,
	} {
		t.Run(name, func(t *testing.T) {
			src := `namespace { class Input {} ` + read + ` } namespace Other { ` + decl + ` }`
			const attrs = `#[A, B([1, [2]])] #[C]`
			if n := evalFlows(t, strings.Replace(src, "ATTR", attrs, 1)); n != 1 {
				t.Errorf("%d flows with attribute, want 1", n)
			}
			control := strings.Replace(src, "ATTR", "/* "+attrs+" */", 1)
			if n := evalFlows(t, control); n != 0 {
				t.Errorf("%d flows with commented attribute, want none", n)
			}
		})
	}
}

// Code the comparison cannot see can still change the value: an object that
// answers differently when read again, or a handler that runs while the text
// is built.
func TestComparedValueThatOtherCodeCanChange(t *testing.T) {
	const extracted = `function build($h) {
	$values = ['v' => ''];
	LOAD;
	$v = curl_exec($h);
	$w = $v;
	$v = 'a';
	array_map('set_' . 'error_handler', [function () use ($w, $values) { $values['v'] = $w; return true; }]);
	if ($v === 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`
	const object = `class A { public $n = 0; public $r; function __construct($r) { $this->r = $r; }
	function __toString() { return $this->n++ ? $this->r : 'a'; } }
$v = new A(file_get_contents('https://e.example/x')); `
	for name, src := range map[string]string{
		"object":           object + `if ($v == 'a') { $c = "$v"; } eval($c);`,
		"object lowercase": strings.Replace(object, "__toString", "__TOSTRING", 1) + `if ($v == 'a') { $c = "$v"; } eval($c);`,
		"object from a trait": `trait T { function text(): string { return $this->n++ ? $this->r : 'a'; } }
class A { use T { text as __toString; } public $n = 0; function __construct(public $r) {} }
$v = new A(file_get_contents('https://e.example/x')); if ($v == 'a') { $c = "$v"; } eval($c);`,
		"object read first": remoteReply + `class A { public $r; function __toString() { $GLOBALS['v'] = $this->r; return ''; } }
$o = new A; $o->r = $v; $v = 'a'; if ($v == 'a') { $c = "$o$v"; } eval($c);`,
		"object copied intact": `class Item extends SplFileInfo {
	function __construct(public $data) { parent::__construct('a'); }
}
function build($h) {
	$v = new Item(curl_exec($h));
	if ($v == 'a') { $c = ($v); }
	return $c->data;
}
eval(build($h));`,
		"object after a fetch": `class Item extends SplFileInfo {
	function __construct(public $data) { parent::__construct('a'); }
}
function build($h) {
	$v = curl_exec($h);
	$v = new Item(curl_exec($h));
	if ($v == 'a') { $c = $v; }
	return $c->data;
}
eval(build($h));`,
		"object from a redefined fetch": `namespace N;
class Item extends \SplFileInfo {
	function __construct(public $data) { parent::__construct('a'); }
}
function curl_exec($h) { return new Item(\curl_exec($h)); }
function build($h) {
	$v = curl_exec($h);
	if ($v == 'a') { $c = $v; }
	return $c->data;
}
eval(build($h));`,
		"indirect handler": remoteReply + `$w = $v; $v = 'a'; $register = 'set_' . 'error_handler';
$register(function () use (&$v, $w) { $v = $w; return true; });
if ($v === 'a') { $c = "$missing$v"; } eval($c);`,
		"indirect named handler": remoteReply + `$w = $v; $v = 'a';
function handle() { global $w, $v; $v = $w; return true; }
call_user_func('set_' . 'error_handler', 'handle');
if ($v === 'a') { $c = "$missing$v"; } eval($c);`,
		"captured local": `function build($h) {
	$v = curl_exec($h);
	$w = $v;
	$reset = function () use (&$v) { $v = 'a'; };
	$reset();
	$register = 'set_' . 'error_handler';
	$register(function () use (&$v, $w) { $v = $w; return true; });
	if ($v === 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"reference parameter": `function build(&$v, $h) {
	$v = curl_exec($h);
	$register = 'set_' . 'error_handler';
	$register(function () { $GLOBALS['v'] = $GLOBALS['w']; return true; });
	if ($v === 'a') { $c = "$missing$v"; }
	return $c;
}
$w = curl_exec($other);
eval(build($v, $h));`,
		"passed by reference": `function share(&$r) { $GLOBALS['alias'] =& $r; }
function build($h) {
	$v = curl_exec($h);
	$w = $v;
	share($v);
	$v = 'a';
	$register = 'set_' . 'error_handler';
	$register(function () use ($w) { $GLOBALS['alias'] = $w; return true; });
	if ($v === 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"reference in array argument": `function share($a) { $GLOBALS['alias'] = $a; }
function build($h) {
	$v = curl_exec($h);
	$w = $v;
	share([&$v]);
	$v = 'a';
	$register = 'set_' . 'error_handler';
	$register(function () use ($w) { $GLOBALS['alias'][0] = $w; return true; });
	if ($v === 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"global": `function build($h) {
	global $v;
	$v = curl_exec($h);
	$w = $v;
	$v = 'a';
	$register = 'set_' . 'error_handler';
	$register(function () use ($w) { $GLOBALS['v'] = $w; return true; });
	if ($v === 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"dynamic global": `function build($h) {
	$name = 'v';
	global $$name;
	$v = curl_exec($h);
	$w = $v;
	$v = 'a';
	$register = 'set_' . 'error_handler';
	$register(function () use ($w) { $GLOBALS['v'] = $w; return true; });
	if ($v === 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"extracted reference": `function build($h) {
	$values = ['v' => ''];
	extract($values, EXTR_REFS);
	$v = curl_exec($h);
	$w = $v;
	$v = 'a';
	$register = 'set_' . 'error_handler';
	$register(function () use ($w, $values) { $values['v'] = $w; return true; });
	if ($v === 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"reference extracted by a computed name": strings.Replace(extracted, "LOAD", `$load = 'ext' . 'ract'; $load($values, EXTR_REFS)`, 1),
		"computed literal extraction":            strings.Replace(extracted, "LOAD", `('ext' . 'ract')($values, EXTR_REFS)`, 1),
		"extracted reference, indirect handler":  strings.Replace(extracted, "LOAD", `extract($values, EXTR_REFS)`, 1),
		"namespace relative extraction":          strings.Replace(extracted, "LOAD", `namespace\extract($values, EXTR_REFS)`, 1),
		"anonymous constructor extraction":       strings.Replace(extracted, "LOAD", `new class(extract($values, EXTR_REFS)) {}`, 1),
		"anonymous constructor reference":        strings.Replace(extracted, "LOAD", `new class($v, $values) { function __construct(&$slot, &$items) { $items['v'] =& $slot; } }`, 1),
		"nested constructor assignment":          strings.Replace(extracted, "LOAD", `new class(new class($v =& $values['v']) {}) {}`, 1),
		"callback extraction":                    strings.Replace(extracted, "LOAD", `call_user_func_array('extract', [&$values, EXTR_REFS])`, 1),
		"spread callback extraction":             strings.Replace(extracted, "LOAD", `call_user_func_array(...['extract', [&$values, EXTR_REFS]])`, 1),
		"folded callback extraction":             strings.Replace(extracted, "LOAD", `call_user_func_array('ext' . 'ract', [&$values, EXTR_REFS])`, 1),
		"file object": `$v = new SplTempFileObject(); $v->fwrite("a\n" . file_get_contents('https://e.example/x')); $v->rewind();
$v = $v ?: file_get_contents('https://e.example/x'); if ($v == 'a') { $c = "$v"; } eval($c);`,
		"file object from file info": `$v = (new SplFileInfo('/tmp/x'))->openFile('w+'); $v->fwrite("a\n" . file_get_contents('https://e.example/x'));
$v = $v ?: file_get_contents('https://e.example/x'); if ($v == 'a') { $c = "$v"; } eval($c);`,
		"computed class": `$name = 'SplFile' . 'Object'; $v = new $name('data:,a%0A' . file_get_contents('https://e.example/x'));
if ($v == 'a') { $c = "$v"; } eval($c);`,
		"computed class through reflection": `$name = 'SplFile' . 'Object'; $r = new ReflectionClass($name);
$v = $r->newInstance('data:,a%0A' . file_get_contents('https://e.example/x')); if ($v == 'a') { $c = "$v"; } eval($c);`,
		"reflection with arguments": `$r = new ReflectionClass($name);
$v = $r->newInstanceArgs([curl_exec($h)]); if ($v == 'a') { $c = "$v"; } eval($c);`,
		"quoted factory": `$make = 'newInstance'; $r = new ReflectionClass($name);
$v = $r->$make(curl_exec($h)); if ($v == 'a') { $c = "$v"; } eval($c);`,
		"imported file object": `use SplFileObject as Input;
$v = new Input(curl_exec($h)); if ($v == 'a') { $c = "$v"; } eval($c);`,
		"computed method": `$make = 'new' . 'Instance'; $r = new ReflectionClass('SplFile' . 'Object');
$v = $r->$make('data:,a%0A' . file_get_contents('https://e.example/x')); if ($v == 'a') { $c = "$v"; } eval($c);`,
		"class alias": `class_alias('SplFile' . 'Object', 'Input');
$v = new Input('data:,a%0A' . file_get_contents('https://e.example/x')); if ($v == 'a') { $c = "$v"; } eval($c);`,
		"alias through a callback": `call_user_func('class_' . 'alias', 'SplFile' . 'Object', 'Input');
$v = new Input('data:,a%0A' . file_get_contents('https://e.example/x')); if ($v == 'a') { $c = "$v"; } eval($c);`,
		"alias through a reducer": `array_reduce(['Input'], 'class_' . 'alias', 'SplFile' . 'Object');
$v = new Input('data:,a%0A' . file_get_contents('https://e.example/x')); if ($v == 'a') { $c = "$v"; } eval($c);`,
		"alias through reflection": `(new ReflectionFunction('class_' . 'alias'))->invoke('SplFile' . 'Object', 'Input');
$v = new Input('data:,a%0A' . file_get_contents('https://e.example/x')); if ($v == 'a') { $c = "$v"; } eval($c);`,
		"alias of a skipped class": `if (false) { class Input {} }
array_reduce(['Input'], 'class_' . 'alias', 'SplFile' . 'Object');
$v = new Input('data:,a%0A' . file_get_contents('https://e.example/x')); if ($v == 'a') { $c = "$v"; } eval($c);`,
		"alias as a parent": `class Reply extends Input {}
function build() { $v = new Reply('data:,a%0A' . file_get_contents('https://e.example/x')); if ($v == 'a') { $c = "$v"; } return $c; }
eval(build());`,
		"alias as an anonymous parent": `function build($h) {
	$v = new class('data:,a%0A' . curl_exec($h)) extends Input {};
	$v = $v ?: curl_exec($h);
	if ($v == 'a') { $c = "$v"; }
	return $c;
}
eval(build($h));`,
		"undeclared class from a helper": `function make($t) { return new Input($t); }
$v = make('data:,a%0A' . file_get_contents('https://e.example/x')); $v = $v ?: file_get_contents('https://e.example/x');
if ($v == 'a') { $c = "$v"; } eval($c);`,
		"alias through a mapped callback": `array_map('class_' . 'alias', ['SplFile' . 'Object'], ['Input']);
$v = new Input('data:,a%0A' . file_get_contents('https://e.example/x')); if ($v == 'a') { $c = "$v"; } eval($c);`,
		"object from an unseen call": `function build($h) {
	$v = decode(curl_exec($h));
	if ($v == 'a') { $c = $v; }
	return $c->data;
}
eval(build($h));`,
		"imported global": `function handle() { global $v, $w; $v = $w; return true; }
function build($h) {
	global $v, $w;
	$v = curl_exec($h);
	$w = $v;
	$v = 'a';
	call_user_func('set_' . 'error_handler', 'handle');
	if ($v == 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"reference taken from an element": `function build($h) {
	$a = array('v' => 1);
	$x =& $a['v'];
	array_map('ext' . 'ract', array($a), array(EXTR_REFS));
	$v = curl_exec($h);
	$w = $v;
	$v = 'a';
	call_user_func('set_' . 'error_handler', function () use ($w, &$x) { $x = $w; return true; });
	if ($v == 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"reference taken by a loop": `function build($h) {
	$a = array('v' => 1);
	foreach ($a as &$x) { break; }
	array_map('ext' . 'ract', array($a), array(EXTR_REFS));
	$v = curl_exec($h);
	$w = $v;
	$v = 'a';
	call_user_func('set_' . 'error_handler', function () use ($w, &$x) { $x = $w; return true; });
	if ($v == 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"reference held in a property": `function build($h) {
	$o = (object) array();
	$o->v =& $x;
	$a = (array) $o;
	array_map('ext' . 'ract', array($a), array(EXTR_REFS));
	$v = curl_exec($h);
	$w = $v;
	$v = 'a';
	call_user_func('set_' . 'error_handler', function () use ($w, &$x) { $x = $w; return true; });
	if ($v == 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"reference packed elsewhere": `function pack(&$x) { return array('v' => &$x); }
function build($h) {
	$a = pack($x);
	array_map('ext' . 'ract', array($a), array(EXTR_REFS));
	$v = curl_exec($h);
	$w = $v;
	$v = 'a';
	call_user_func('set_' . 'error_handler', function () use ($w, &$x) { $x = $w; return true; });
	if ($v == 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"reference to a result held in an element": `function &slot() { static $x; return $x; }
function build($h) {
	$a = array();
	$a['v'] =& slot();
	array_map('ext' . 'ract', array($a), array(EXTR_REFS));
	$v = curl_exec($h);
	$w = $v;
	$v = 'a';
	call_user_func('set_' . 'error_handler', function () use ($w) { $x =& slot(); $x = $w; return true; });
	if ($v == 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"global changed by a handler": remoteReply + `$w = $v; $v = 'a';
function handle() { global $w, $v; $v = $w; return true; }
array_reduce([E_ALL], 'set_' . 'error_handler', 'handle');
if ($v == 'a') { $c = "$missing$v"; } eval($c);`,
		"imported global changed by a handler": `function handle() { global $v, $w; $v = $w; return true; }
function build($h) {
	global $v, $w;
	$v = curl_exec($h);
	$w = $v;
	$v = 'a';
	array_reduce([E_ALL], 'set_' . 'error_handler', 'handle');
	if ($v == 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"object from an extension": `function build($h) {
	$r = new ReflectionFunction('spl_classes');
	$k = array_map(array($r, 'get' . 'Extension'), array())[0];
	$v = array_map(array($k, 'new' . 'Instance'), array(curl_exec($h)))[0];
	$v = $v ?: curl_exec($h);
	if ($v == 'a') { $c = "$v"; }
	return $c;
}
eval(build($h));`,
		"handler built from text": remoteReply + `$w = $v; $v = 'a';
call_user_func('set_error_' . 'handler', create_function('$n', '$GLOBALS["v"] = $GLOBALS["w"]; return true;'));
if ($v == 'a') { $c = "$missing$v"; } eval($c);`,
		"reference extracted by a callback": `function build($h) {
	$x = '';
	$a = array('v' => &$x);
	call_user_func_array('ext' . 'ract', array(&$a, EXTR_REFS));
	$v = curl_exec($h);
	$w = $v;
	$v = 'a';
	call_user_func('set_' . 'error_handler', function () use ($w, &$x) { $x = $w; return true; });
	if ($v == 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"reference assigned to an element": `function build($h) {
	$a = array();
	$a['v'] =& $x;
	array_map('ext' . 'ract', array($a), array(EXTR_REFS));
	$v = curl_exec($h);
	$w = $v;
	$v = 'a';
	call_user_func('set_' . 'error_handler', function () use ($w, &$x) { $x = $w; return true; });
	if ($v == 'a') { $c = "$missing$v"; }
	return $c;
}
eval(build($h));`,
		"computed class held elsewhere": `function build($h) {
	$name = 'SplFile' . 'Object';
	$o = (new $name('data:,a%0A' . curl_exec($h)));
	$v = $o;
	if ($v == 'a') { $c = "$v"; }
	return $c;
}
eval(build($h));`,
		"output handler": remoteReply + `$w = $v; $v = 'a';
ob_start(function ($s) use (&$v, $w) { $v = $w; return ''; }, 1);
if ($v === 'a') { $c = "$missing$v"; } eval($c);`,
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
			// The rule is off at the top level, so that alone proves little.
			for _, own := range []string{"function ", "namespace ", "use ", "$GLOBALS"} {
				if strings.Contains(src, own) {
					return
				}
			}
			if n := evalFlows(t, inFunction(src)); n == 0 {
				t.Errorf("flow lost in a function:\n%s", src)
			}
		})
	}
}
