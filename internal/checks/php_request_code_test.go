package checks

import (
	"math/rand/v2"
	"runtime"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

func judgePHPRequest(source string) PHPRequestCode {
	return JudgePHPRequestCode(PHPExecutableCode(source), PHPRequestFlowStructure(source))
}

func TestPHPRequestCodeProven(t *testing.T) {
	for _, src := range []string{
		`<?php $f = $_GET['filter']; $render = fn($value) => $f($_POST['text']);`,
		`<?php $f = $_GET['filter']; $render = fn($f) => trim($f); $f($_POST['text']);`,
		`<?php $f = $_GET['filter']; $page['other'] = 'trim'; $f($_POST['text']);`,
		`<?php $f = $_GET['filter']; $obj->__halt_compiler(); $f($_POST['text']);`,
		`<?php $f = $_GET['filter']; $view = fn&($f) => $f; $f($_POST['text']);`,
		`<?php $f = $_GET['filter']; if ($_POST['filter'] === 'on') $f($_POST['text']);`,
		`<?php $r = $_GET; if (in_array($r["'filter'"], $allowed)) $_GET['filter']($_POST['text']);`,
		`<?php $row['filter'] = $_GET['filter']; if ($default) { $row = defaults(); } $row['filter']($_POST['text']);`,
		`<?php $row = $_GET; if ($default) { $row['filter'] = 'trim'; } $row['filter']($_POST['text']);`,
		`<?php $row['filter'] = $_GET['filter']; $render = fn() => ($row['other'] = 'trim') && $row['filter']($_POST['text']);`,
		`<?php $row['filter'] = $_GET['filter']; $render = function () use ($row) { $row['filter']($_POST['text']); };`,
		`<?php $row['filter'] = $_GET['filter']; $row = function () use ($row) { $row['filter']($_POST['text']); };`,
		`<?php $row['filter'] = $_GET['filter']; $render = function () use ($row) { $row['filter'] = 'trim'; }; $row['filter']($_POST['text']);`,
		"<?php $task = $_GET['task']; $cmd = \"{$task} {$args}\"; echo `$cmd`;",
		`<?php $_GET['a']($_GET['b']);`,
		`<?php $_GET['a'](($_POST['text'] ?? $_POST));`,
		`<?php @$_GET["a"]/* x */ (/* y */ $_GET["b"]);`,
		`<?php $_POST[0]($_POST[1]);`,
		`<?php echo foo($_GET['a']($_GET['b']));`,
		`<?php ($_GET['a'])($_GET['b']);`,
		`<?php if (1) ($_GET['a'])($_GET['b']);`,
		`<?php base64_decode($_GET['a'])(base64_decode($_GET['b']));`,
		`<?php ${'_GET'}['a'](${'_GET'}['b']);`,
		`<?php $_SERVER['HTTP_A']($_SERVER['HTTP_B']);`,
		`<?php $_GET['a'](file_get_contents('php://input'));`,
		`<?php echo "{$_GET['a']($_GET['b'])}";`,
		`<?php $_GET[` + strings.Repeat(" ", 1000) + `'a']($_GET['b']);`,
		`<?php $f=$_GET['a'];$f($_GET['b']);`,
		`<?php $f =& $_GET['a']; $f($_POST['text']);`,
		`<?php $r =& $_GET; $r['a']($r['b']);`,
		`<?php $r =& $_GET; unset($r); $r = []; $_GET['a']($_POST['text']);`,
		`<?php $f =& $_GET['a']; unset($f); $f = 'trim'; $_GET['a']($_POST['text']);`,
		`<?php $f =& $_GET['a']; $f =& $local; $f = 'trim'; $_GET['a']($_POST['text']);`,
		`<?php $r =& $_GET; $g = function () use ($r) { $r['a'] = 'trim'; }; $_GET['a']($_POST['text']);`,
		`<?php $r =& $_GET; $g = fn() => ($r['a'] = 'trim'); $_GET['a']($_POST['text']);`,
		`<?php $copy = $_GET; foreach ($copy as &$v) $v = 'trim'; $_GET['a']($_POST['text']);`,
		`<?php $copy = $_GET['options']; foreach ($copy as &$v) $v = 'trim'; $_GET['a']($_POST['text']);`,
		`<?php [$_GET['key'] => $local] = $defaults; $_GET['a']($_POST['text']);`,
		`<?php list($_GET['key'] => $local) = $defaults; $_GET['a']($_POST['text']);`,
		`<?php $f = $_GET['filter']; $cb = $f(...); $cb($_POST['text']);`,
		`<?php $cb = $_GET['filter'](...); $cb($_POST['text']);`,
		`<?php $f = $_GET['filter']; call_user_func($f(...), $_POST['text']);`,
		`<?php $f = isset($_GET['a']) ? $_GET['a'] : ''; $v = $_GET['b']; if ($f != '') $f($v);`,
		`<?php $f = $_GET['a'] ?? 'x'; $f($_GET['b']);`,
		`<?php $f = $_GET['a'] ?: 'x'; $f($_GET['b']);`,
		`<?php $f = isset($_GET['a']) ? $_GET['a'] : pick(); $f($_GET['b']);`,
		`<?php $f = (string) trim($_GET['a']); $f($_GET['b']);`,
		`<?php namespace Tools; $f = \trim($_GET['a']); $f($_POST['b']);`,
		`<?php if ($f = $_GET['a']) $f($_GET['b']);`,
		`<?php $a = $b = $_GET['a']; $a($_GET['b']);`,
		`<?php $p = $_POST; $p['a']($p['b']);`,
		`<?php $p = $_POST; $p[$key]($p['text']);`,
		`<?php $data['args'] = $_POST; $data['args']['a']($_POST['text']);`,
		`<?php $f['x'] = $_GET['a']; $f['x']($_GET['b']);`,
		`<?php foreach ($_GET as $f => $v) $f($v);`,
		`<?php foreach ($_GET as $key => $f) if ($key === 'filter') $f($_POST['text']);`,
		`<?php if (isset($_GET['filter'])) $_GET['filter']($_POST['text']);`,
		`<?php foreach ($_POST['f'] as $f) { $f($_POST['v']); }`,
		// An assignment that may not run hides nothing.
		`<?php $f = $_GET['a']; if (0) $f = 'trim'; $f($_GET['b']);`,
		`<?php if (1) { $f = $_GET['a']; } else { $f = 'trim'; } $f($_GET['b']);`,
		`<?php function x() { $f = $_GET['a']; $f($_GET['b']); }`,
		`<?php $f = $_GET['a']; $g = function () use ($f) { $f($_GET['b']); };`,
		`<?php add_action('init', function () { $_GET['a']($_GET['b']); });`,
		// A check of another value is no check of this one.
		`<?php if (md5($_GET['p']) == 'x') $_GET['a']($_GET['b']);`,
		`<?php call_user_func($_GET['a'], $_GET['b']);`,
		`<?php foo(call_user_func($_GET['a'], $_GET['b']));`,
		`<?php $f = $_GET['a']; \call_user_func($f, $_GET['b']);`,
		`<?php call_user_func_array($_GET['a'], array($_GET['b']));`,
		`<?php call_user_func_array($_GET['a'], $_POST);`,
		`<?php $_GET['a'](...$_POST);`,
		`<?php $_GET['a'](...($_POST));`,
		`<?php $args = $_POST; call_user_func($_GET['a'], ...$args);`,
		`<?php array_filter($_POST, $_GET['a']);`,
		`<?php array_map($_GET['a'], $_POST);`,
		`<?php $r = $_GET; [$r['a']] = $defaults; $_GET['a']($_POST['text']);`,
		`<?php $copy = $_GET['a']; [$copy] = $defaults; $_GET['a']($_POST['text']);`,
		`<?php array_map($_GET['a'], array($_GET['b']));`,
		`<?php array_filter(array($_GET['b']), $_GET['a']);`,
		"<?php $c = $_GET['c']; echo `$c`;",
		"<?php $c = $_GET['c']; echo `{$c}`;",
		"<?php $c = $_GET['c']; echo `${c}`;",
		"<?php $c = $_GET['c'] . ' 2>&1'; echo `$c`;",
		"<?php $c = \"$_GET[c] 2>&1\"; echo `$c`;",
		"<?php $c = $_GET['c']; echo `cd /tmp; $c`;",
		"<?php $c = $_GET['c']; echo `sh -c \"$c\"`;",
		"<?php echo `$_GET[c]`;",
		"<?php echo `{$_GET['c']}`;",
		"<?php $c = file_get_contents('php://input'); echo `$c`;",
		"<?php echo \"{${`{$_GET['c']}`}}\";",
	} {
		if got := judgePHPRequest(src); !got.Proven || !got.Found() {
			t.Errorf("%.200q: %+v, want proof", src, got)
		}
	}
}

// Plain nesting must not reserve a full call, assignment and scope for
// each byte of a scan window, or hide a call on either side of the brackets.
func TestPHPRequestCodeDeepGroups(t *testing.T) {
	const n = 1 << 14
	for open, close := range map[string]string{"(": ")", "[": "]", "{": "}", "([": "])", "$x[": "]", "f(": ")", "$x(": ")", "if (": ")"} {
		value := "0"
		if open == "{" {
			value = "0;"
		}
		group := strings.Repeat(open, n) + value + strings.Repeat(close, n) + ";"
		const call = "$_GET['filter']($_POST['text']);"
		for _, src := range []string{call + strings.Repeat(open, n), group + call} {
			code := PHPExecutableCode("<?php " + src)
			structure := PHPRequestFlowStructure("<?php " + src)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			got := JudgePHPRequestCode(code, structure)
			runtime.ReadMemStats(&after)
			if got != (PHPRequestCode{Call: true, Proven: true}) {
				t.Errorf("nesting %q changed the call: %+v", open, got)
			}
			if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 256*uint64(len(src)) {
				t.Errorf("nesting %q allocated %d bytes for %d bytes of input", open, allocated, len(src))
			}
		}
	}
}

// Returning from each argument must not scan and fold the same long name.
func TestPHPRequestCodeManyArguments(t *testing.T) {
	const n = 4096
	src := "<?php " + strings.Repeat("A", n) + "(" + strings.Repeat("(1),", n) + "0); $_GET['filter']($_POST['text']);"
	code, structure := PHPExecutableCode(src), PHPRequestFlowStructure(src)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got := JudgePHPRequestCode(code, structure)
	runtime.ReadMemStats(&after)
	if got != (PHPRequestCode{Call: true, Proven: true}) {
		t.Errorf("call after a long name: %+v", got)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 256*uint64(len(src)) {
		t.Errorf("arguments allocated %d bytes for %d bytes of input", allocated, len(src))
	}
}

// Nested interpolations share their closing quotes. Re-reading each string
// to find its end builds a new stack for every enclosing assignment.
func TestPHPRequestCodeNestedStrings(t *testing.T) {
	const n = 1024
	source := `<?php $v=$_GET['x']; ` + strings.Repeat(`$a="$v{$b[`, n) + `0` + strings.Repeat(`]}"`, n) + ";"
	code, structure := PHPExecutableCode(source), PHPRequestFlowStructure(source)
	allocs := testing.AllocsPerRun(1, func() {
		if got := JudgePHPRequestCode(code, structure); got.Found() {
			t.Fatalf("ordinary strings counted as execution: %+v", got)
		}
	})
	if allocs > 10*n {
		t.Errorf("nested strings rebuilt the quote stack (%.0f allocations for %d strings)", allocs, n)
	}
}

func TestPHPRequestCodeNeedsReview(t *testing.T) {
	for _, src := range []string{
		`<?php $f = $_GET['a']; if (function_exists($f)) $f($_GET['b']);`,
		`<?php namespace a; call_user_func($_GET['a'], $_GET['b']);`,
		`<?php namespace Tools; function trim($value) { return 'strlen'; } $f = trim($_GET['name']); $f($_POST['text']);`,
		`<?php use function Tools\select as trim; $f = trim($_GET['name']); $run = fn() => $f($_POST['text']);`,
		"<?php namespace Tools; function trim($value) { return 'date'; } $command = trim($_GET['name']); echo `$command`;",
		"<?php $h = $_GET['h']; echo `ping $h`;",
		"<?php $c = 'ping '; $c .= $_GET['h']; echo `$c`;",
		"<?php $c = \"ping {$_GET['h']}\"; echo `$c`;",
	} {
		if got := judgePHPRequest(src); !got.Found() || got.Proven {
			t.Errorf("%q: %+v, want a finding without proof", src, got)
		}
	}
}

func TestPHPRequestCodeQuiet(t *testing.T) {
	for _, src := range []string{
		// The callback in use is a different value from the input.
		`<?php $row['filter'] = $_GET['filter']; $row = ['filter' => 'trim']; $row['filter']($_POST['text']);`,
		`<?php $filter = $_GET['filter']; $filter .= '_filter'; $filter($_POST['text']);`,
		`<?php $f =& $_GET['a']; unset($f); $f = 'trim'; $f($_POST['text']);`,
		"<?php $_SERVER['DOCUMENT_ROOT'] = realpath(__DIR__); echo `ls {$_SERVER['DOCUMENT_ROOT']}`;",
		`<?php $_SERVER['DOCUMENT_ROOT'] = 'trim'; $_SERVER['DOCUMENT_ROOT']($_POST['text']);`,
		`<?php $f =& $_GET['a']; $f =& $local; $f = 'trim'; $f($_POST['text']);`,
		`<?php $f =& $_GET['a']; if ($debug) { unset($f); $f = 'trim'; $f($_POST['text']); }`,
		`<?php $f =& $_GET['a']; $g = function () use ($f) { $f = 'trim'; $f($_POST['text']); };`,
		`<?php $filter = $_GET['filter']; $cb = $filter(...); echo $_POST['text'];`,
		`<?php $filter = $_GET['filter']; $cb = $filter(...); if (in_array($filter, $allowed)) $cb($_POST['text']);`,
		`<?php $filter = $_GET['filter']; array_map(fn($filter) => $filter($_POST['text']), ['trim']);`,
		`<?php $filter = $_GET['filter']; $render = fn&($filter) => $filter($_POST['text']);`,
		`<?php $filter = $_GET['filter']; if ($default) { $filter = 'trim'; $filter($_POST['text']); }`,
		`<?php $row['filter'] = $_GET['filter']; if ($default) { $row['filter'] = 'trim'; $row['filter']($_POST['text']); }`,
		`<?php $row = $_GET; if ($default) { $row['filter'] = 'trim'; $row['filter']($_POST['text']); }`,
		`<?php $row = $_GET; $row['filter'] = 'trim'; $render = function () use ($row) { $row['filter']($_POST['text']); };`,
		`<?php $row['args'] = $_GET; if (in_array($row['args']['filter'], $allowed)) $_GET['filter']($_POST['text']);`,
		`<?php $r = $_GET; if (in_array($r["\x66ilter"], $allowed)) $_GET['filter']($_POST['text']);`,
		`<?php $r = $_GET; if (in_array($r['it\'s'], $allowed)) $_GET["it's"]($_POST['text']);`,
		`<?php $row = $_GET; $copy =& $row; $copy['filter'] = 'trim'; $copy['filter']($_POST['text']);`,
		`<?php $row = $_GET; $render = function () use ($other) { $row['filter']($_POST['text']); };`,
		`<?php $row['filter'] = $_GET['filter']; if ($debug) { $row = []; $x = fn($arg }`,
		`<?php $filter = $_GET['filter']; $params = $_REQUEST; if (isset($allowed[$params['filter']])) $filter($_POST['text']);`,
		`<?php $filter = $_GET['filter']; $render = fn($value) => ($filter = 'trim') && $filter($_POST['text']);`,
		`<?php if (!in_array($_GET['filter'], $allowed)) exit; $_REQUEST['filter']($_POST['text']);`,
		`<?php $key = $_GET['filter']; if (!isset($allowed[$key])) exit; $f = $_GET[ 'filter' ]; $f($_POST['text']);`,
		`<?php $filter = $_GET['filter']; if (isset($allowed["$filter"])) $filter($_POST['text']);`,
		`<?php $filter = $_GET['filter']; $filter = $this->getFilter($filter); $filter($_POST['text']);`,
		`<?php $filter = $_GET['filter']; $filter = fn($x) => trim($x); $filter($_POST['text']);`,
		`<?php $filter = $_GET['filter']; if (isset($allowed[$filter])) call_user_func($filter, $_GET['v']);`,
		`<?php $data = $_GET['item']; __halt_compiler(); $_GET['filter']($_GET['v']);`,
		`<?php $filter = $_GET['filter']; $tool = new ($filter)($_POST['text']);`,
		`<?php $filter = $_GET['filter']; $tool = new $filter($_POST['text']);`,
		`<?php $filter = $_GET['filter']; $tool = new class($filter) {}; `,
		`<?php call_user_func($_GET['format'] ? 'trim' : 'strlen', $_POST['text']);`,
		`<?php $filter = $_GET['filter']; if (isset($ok[$filter])) $_GET['filter']($_POST['text']);`,
		"<?php $task = $_GET['task']; echo `{$tasks[$task]}`;",
		"<?php $task = $_GET['task']; $cmd = \"{$tasks[$task]}\"; echo `$cmd`;",
		"<?php $task = $_GET['task']; $cmd = \"{$task->label}\"; echo `$cmd`;",
		"<?php $action = $_GET['a']; $cmd = $action ? 'df' : 'du'; echo `$cmd`;",
		"<?php $cmd = $_GET['all'] ? 'df' : 'du'; echo `$cmd`;",
		// A fixed list of callbacks.
		`<?php $f = $_GET['a']; if (in_array($f, ['x', 'y'], true)) $f($_GET['b']);`,
		`<?php if (!in_array($_GET['a'], $list)) exit; $f = $_GET['a']; $f($_GET['b']);`,
		`<?php foreach ($_GET as $f => $v) if (in_array($f, $allowed)) $f($v);`,
		`<?php $f = $_GET['a']; if (isset($map[$f])) $f($_GET['b']);`,
		`<?php $map = ['a' => 'show']; $map[$_GET['a']]($_GET['b']);`,
		`<?php $f = $map[$_GET['a']]; $f($_GET['b']);`,
		`<?php $f = $_GET['a']; if ($f === 'show') $f($_GET['b']);`,
		`<?php $f = $_GET['a']; if ('show' == $f) $f($_GET['b']);`,
		`<?php if (trim($_GET['a']) == 'show') $_GET['a']($_GET['b']);`,
		`<?php $f = $_GET['a']; switch ($f) { case 'show': $f($_GET['b']); }`,
		`<?php $f = $_GET['a'] == 'x' ? 'show' : 'hide'; $f($_GET['b']);`,
		`<?php class A { function run() { $f = $_GET['a']; $f($_GET['b']); } function ok() { if (!$this->allowed($_GET['a'])) die; } }`,
		`<?php $f = $_GET['a']; $f = 'show'; $f($_GET['b']);`,
		`<?php $f = 'action_' . $_GET['a']; $f($_GET['b']);`,
		`<?php $f = "action_$_GET[a]"; $f($_GET['b']);`,
		// A request mapped to a method or a class.
		`<?php $m = $_GET['a']; $this->$m($_GET['b']);`,
		`<?php $this->{$_GET['a']}($_GET['b']);`,
		`<?php A::$m($_GET['b']); $c = $_GET['c']; new $c($_GET['b']);`,
		`<?php call_user_func([$this, $_GET['a']], $_GET['b']);`,
		`<?php call_user_func(array($this, 'do_' . $_GET['a']), $_GET['b']);`,
		`<?php [$this, $_GET['a']]($_GET['b']);`,
		// No request text reaches the function.
		`<?php $_GET['a']();`,
		`<?php $f = $_GET['a']; $f($data);`,
		`<?php $f = $_GET['a']; $f($_POST);`,
		`<?php $f = $_GET['a']; $f(($_POST));`,
		`<?php $f = $_GET['a']; $f((int) $_GET['b'], isset($_GET['c']));`,
		`<?php $f = $_GET['a']; $f((int) $_POST[trim($key)]);`,
		`<?php $f = $_GET['a']; $f((int) $_POST[$keys['name']]);`,
		`<?php $f = $_GET['a']; if (in_array($f, $allowed)) { [$f] = $defaults; $_GET['a']($_POST['text']); }`,
		`<?php function a() { $f = $_GET['a']; } function b($f) { $f($_GET['b']); }`,
		`<?php echo $_GET['callback'] . '(' . json_encode($_GET['x']) . ')';`,
		`<?php // $_GET['a']($_GET['b']);`,
		`<?php $s = '$_GET["a"]($_GET["b"])';`,
		`<p>$_GET['a']($_GET['b'])</p>`,
		// Commands the request does not reach.
		"<?php echo `uptime`; echo $_GET['x'];",
		"<?php $c = $_GET['full'] ? 'df -h' : 'df'; echo `$c`;",
		"<?php $c = $cmds[$_GET['c']] ?? 'df'; echo `$c`;",
		"<?php $k = $_GET['c']; echo `{$cmds[$k]}`; echo `$cmds[$k]`;",
		"<?php $n = (int) $_GET['n']; echo `head -n $n log`;",
		"<?php $h = escapeshellarg($_GET['h']); echo `ping $h`;",
		"<?php $c = $_GET['c']; if (in_array($c, ['df', 'uptime'])) echo `$c`;",
		"<?php $d = $_SERVER['DOCUMENT_ROOT']; $x = $_GET['x']; echo `ls $d`;",
		"<?php $c = $_GET['c']; $q = 'SELECT `$c`'; $r = \"SELECT `$c`\";",
		"<?php $c = $_GET['c']; echo `echo \\$c`;",
	} {
		if got := judgePHPRequest(src); got != (PHPRequestCode{}) {
			t.Errorf("%q: %+v, want nothing", src, got)
		}
	}
}

func TestPHPContentReportsRequestCode(t *testing.T) {
	filler := strings.Repeat("$a[] = 1234567890123456;\n", 2*phpContentReadSize/20)
	for _, tc := range []struct {
		name, src, check string
		severity         alert.Severity
	}{
		{"call", "<?php $_GET['a']($_GET['b']);", "obfuscated_php", alert.Critical},
		{"variable", "<?php $f=$_GET['a'];$f($_GET['b']);", "obfuscated_php", alert.Critical},
		{"callback", "<?php call_user_func($_GET['a'],$_GET['b']);", "obfuscated_php", alert.Critical},
		{"written argument", "<?php $_GET['b'] = 'text'; $_GET['a']($_GET['b']);", "suspicious_php_content", alert.High},
		{"request passed on", "<?php check($_GET); foreach ($_GET as $f => $v) $f($v);", "suspicious_php_content", alert.High},
		{"backticks", "<?php $c=$_GET['c'];echo `$c`;", "obfuscated_php", alert.Critical},
		{"argument", "<?php $h=$_GET['h'];echo `ping $h`;", "suspicious_php_content", alert.High},
		// The skipped middle can hold a check or open a string.
		{"end of a large file", "<?php\n" + filler + "$_GET['a']($_GET['b']);", "suspicious_php_content", alert.High},
		{"list", "<?php $f=$_GET['a'];if(in_array($f,$ok))$f($_GET['b']);", "", -1},
	} {
		got := analyzePHPString(t, tc.src)
		if got.check != tc.check || got.severity != tc.severity {
			t.Errorf("%s: %s %v, want %s %v; details %q", tc.name, got.check, got.severity, tc.check, tc.severity, got.details)
		}
	}
}

// A PHP file can use any byte encoding. The callback starts at the same
// byte in the original line even if Unicode case folding would resize it.
func TestPHPContentCallbackOffsets(t *testing.T) {
	for _, prefix := range []string{strings.Repeat("\xff", 32), "\u212a"} {
		src := "<?php /* " + prefix + " */ CaLl_UsEr_FuNc($_GET['a'], $_POST['b']);"
		got := analyzePHPString(t, src)
		if got.check != "obfuscated_php" || got.severity != alert.Critical {
			t.Errorf("callback after %q: %s %v", prefix, got.check, got.severity)
		}
		if args := phpCallUserFuncTargetArgs(src); len(args) != 1 || args[0] != "$_GET['a']" {
			t.Errorf("callback after %q: got %q", prefix, args)
		}
	}
}

func TestPHPContentCallbackTargets(t *testing.T) {
	for _, target := range []string{"$_GET['filter']", "[$reader, 'format']", "$reader->{$method}", "trim($row['a,b'])"} {
		line := "call_user_func_array(" + target + ", $_POST);"
		if args := phpCallUserFuncTargetArgs(line); len(args) != 1 || args[0] != target {
			t.Errorf("%s: got %q", line, args)
		}
	}
	if args := phpCallUserFuncTargetArgs("\u00e9call_user_func($filter, $text);"); len(args) != 0 {
		t.Errorf("a different function supplied a callback: %q", args)
	}
}

func TestPHPContentCallbackInCode(t *testing.T) {
	const call = `call_user_func(/* label; */ "\x74" . "\x72" . "\x69" . "\x6d", $text);`
	plain := strings.Replace(call, "/* label; */ ", "", 1)
	for _, line := range []string{call, strings.Replace(call, "label;", "label;\n", 1), "\u00e9(); \\" + plain, "\xff(); " + plain} {
		if got := analyzePHPString(t, "<?php "+line); got.check != "suspicious_php_content" || got.severity != alert.High {
			t.Errorf("%q: %s %v", line, got.check, got.severity)
		}
	}
	for _, line := range []string{
		"// " + plain,
		"$example = '" + plain + "';",
		"$example = <<<'DOC'\n" + plain + "\nDOC;\n",
		"$" + plain,
		"Library\\" + plain,
		"$renderer -> " + plain,
		"$renderer -> call_user_func('system', $text);",
		"$example = <<<'DOC'\ncall_user_func('system', $text);\nDOC;\n",
		"\xffcall_user_func('system', $text);",
		"\u00e9call_user_func('system', $text);",
		"\u00e9\\call_user_func('system', $text);",
	} {
		if got := analyzePHPString(t, "<?php "+line); got.check != "" {
			t.Errorf("%q: %s: %s", line, got.check, got.details)
		}
	}
}

// Passing the whole request to a function, or writing to it, can limit what the
// request names. It can also change nothing, so the call is reported without proof.
func TestPHPRequestCodeRequestPassedOnOrWritten(t *testing.T) {
	const call = `$_GET['a']($_GET['b']);`
	for _, tc := range []struct {
		src  string
		want PHPRequestCode
	}{
		{`if (array_key_exists('a', $_GET)) ` + call, PHPRequestCode{Call: true}},
		{`extract($_GET); ` + call, PHPRequestCode{Call: true}},
		{`check($_GET); foreach ($_GET as $f => $v) $f($v);`, PHPRequestCode{Call: true}},
		{`$r = $_GET; check($r); foreach ($r as $f) $f($_POST['text']);`, PHPRequestCode{Call: true}},
		{`check($_SERVER); $_SERVER['HTTP_FILTER']($_POST['text']);`, PHPRequestCode{Call: true}},
		{`array_map('trim', $_GET); ` + call, PHPRequestCode{Call: true}},
		{`call_user_func('check', $_GET); ` + call, PHPRequestCode{Call: true}},
		{`count($_GET); ` + call, PHPRequestCode{Call: true}},
		{`count(($_GET)); ` + call, PHPRequestCode{Call: true}},
		{`$_GET['a']($_POST, $_GET['b']);`, PHPRequestCode{Call: true}},
		{`call_user_func($_GET['a'], $_POST, $_GET['b']);`, PHPRequestCode{Call: true}},
		{`register_shutdown_function($_GET['a'], $_POST, $_GET['b']);`, PHPRequestCode{Call: true}},
		{`array_walk($items, $_GET['a'], $_POST); ` + call, PHPRequestCode{Call: true}},
		{`array_reduce($items, $_GET['a'], $_POST); ` + call, PHPRequestCode{Call: true}},
		{`foreach ($_GET as $value) check($value); ` + call, PHPRequestCode{Call: true}},
		{call + ` extract($_GET);`, PHPRequestCode{Call: true}},
		{`$_GET = array_map('stripslashes', $_GET); ` + call, PHPRequestCode{Call: true}},
		{`$_GET = $_GET; ` + call, PHPRequestCode{Call: true}},
		{`$_GET['a'] = $_GET['a']; ` + call, PHPRequestCode{Call: true}},
		// Nothing proves that a write runs, comes first or stays in place.
		{`$_GET = ['a' => 'show']; ` + call, PHPRequestCode{Call: true}},
		{`$_GET['a'] = 'show'; ` + call, PHPRequestCode{Call: true}},
		{`$_GET[$key] = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$_GET['b'] = 'text'; ` + call, PHPRequestCode{Call: true}},
		{`$_GET['a'] = sanitize_key($_GET['a']); ` + call, PHPRequestCode{Call: true}},
		{`$_GET['options'] = ['filter' => 'trim']; $_GET['options']['filter']($_POST['text']);`, PHPRequestCode{Call: true}},
		{`$_GET['a'] = 'trim'; foreach ($_GET as $f) $f($_POST['text']);`, PHPRequestCode{Call: true}},
		{`foreach ($filters as $_GET['a']) { ` + call + ` }`, PHPRequestCode{Call: true}},
		{`foreach ($_GET as &$v) $v = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`foreach ($_GET as &$v) { check($v); $v = 'trim'; $v($_POST['text']); }`, PHPRequestCode{Call: true}},
		{`foreach (($_GET) as &$v) $v = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$r =& $_GET; foreach ($r as &$v) $v = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$r =& $_GET; $g = function () use (&$r) { $r['a'] = 'trim'; }; ` + call, PHPRequestCode{Call: true}},
		{`$f =& $_GET['a']; if ($debug) { unset($f); } $f = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$f =& $_GET['a']; if ($debug) unset($f); $f = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`unset($_GET['a']); ` + call, PHPRequestCode{Call: true}},
		{`$_GET['b']++; ` + call, PHPRequestCode{Call: true}},
		{`$_GET['b'] **= 2; ` + call, PHPRequestCode{Call: true}},
		{`--$_GET['b']; ` + call, PHPRequestCode{Call: true}},
		{`list($_GET['a']) = $defaults; ` + call, PHPRequestCode{Call: true}},
		{`[$_GET['a']] = $defaults; ` + call, PHPRequestCode{Call: true}},
		{`foreach ($items as [$_GET['a']]) { ` + call + ` }`, PHPRequestCode{Call: true}},
		{`[$_SERVER['DOCUMENT_ROOT']] = $defaults; ` + call, PHPRequestCode{Call: true}},
		{`[[$_GET['a']]] = $defaults; ` + call, PHPRequestCode{Call: true}},
		{`$r =& $_GET; $r['a'] = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$r =& $_GET; $r[$key] = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$r =& $_GET; $r[] = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$r['filter'] =& $_GET['a']; $r['filter'] = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$r['args'] =& $_GET; $r['args']['a'] = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$r['args'] =& $_GET; $r['args'][$key] = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$r['args'] =& $_GET; $r['args'][` + strings.Repeat("x", maxPHPRequestTokens) + `] = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$r['args'] =& $_GET; $r['args']['a'] = 'trim'; $r['args']['a']($_POST['text']);`, PHPRequestCode{Call: true}},
		{`$r['filter'] =& $_GET['a']; $r['filter'] = 'trim'; $r['filter']($_GET['b']);`, PHPRequestCode{Call: true}},
		{`$r['filter'] =& $_GET['a']; $f =& $r['filter']; $f = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$r =& $_GET; $f =& $r[$key]; $f = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$_GET[choose($_GET)] = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$option = $_GET[choose($_GET)]; ` + call, PHPRequestCode{Call: true}},
		{`$option = $_GET[$_GET['a'] = 'trim']; ` + call, PHPRequestCode{Call: true}},
		{`$_GET[` + strings.Repeat("x", maxPHPRequestTokens) + `] = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`check($_GET['a']); $_GET = $defaults; ` + call, PHPRequestCode{Call: true}},
		{`check($_GET['a']); $_GET[$key] = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`check($_GET['a']); $_GET["\x61"] = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`check($_GET['a']); reset_filters($_GET); ` + call, PHPRequestCode{Call: true}},
		{`check($_GET['a']); reset_filters($_GET, $_POST); ` + call, PHPRequestCode{Call: true}},
		{`check($_GET['a']); $_GET['a']['key'] = $x; ` + call, PHPRequestCode{Call: true}},
		{`$_GET['options'] = clean($_GET['options']['filter']); $_GET['options']['filter']($_POST['text']);`, PHPRequestCode{Call: true}},
		{`$r =& $_GET; $r['a'] = 'trim'; $r['a']($r['b']);`, PHPRequestCode{Call: true}},
		{`$r =& $_GET; unset($r['a']); ` + call, PHPRequestCode{Call: true}},
		{`$r =& $_GET; $r['b']++; ` + call, PHPRequestCode{Call: true}},
		// The web server fills these entries until the script does.
		{`$_SERVER['DOCUMENT_ROOT'] = $_GET['a']; $_SERVER['DOCUMENT_ROOT']($_GET['b']);`, PHPRequestCode{Call: true}},
		{`$f =& $_SERVER['DOCUMENT_ROOT']; $f = $_GET['a']; $f($_GET['b']);`, PHPRequestCode{Call: true}},
		{`$s =& $_SERVER; $s['DOCUMENT_ROOT'] = $_GET['a']; $s['DOCUMENT_ROOT']($_GET['b']);`, PHPRequestCode{Call: true}},
		{`$_SERVER = $_SERVER; $_SERVER['DOCUMENT_ROOT']($x); ` + call, PHPRequestCode{Call: true}},
		{`$_SERVER = $_GET; $_SERVER['a']($_SERVER['b']);`, PHPRequestCode{Call: true}},
		{`$s =& $_SERVER; $s = $_GET; $s['a']($s['b']);`, PHPRequestCode{Call: true}},
		{`$f =& $_GET['a']; $f = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$f =& $_GET['a']; $f = 'trim'; $f($_GET['b']);`, PHPRequestCode{Call: true}},
		{`$x ? $f =& $_GET['a'] : $f .= 'text'; $f = 'trim'; ` + call, PHPRequestCode{Call: true}},
		{`$_GET['a'] = sanitize_key($_GET['a']); $_REQUEST['a']($_POST['text']);`, PHPRequestCode{Call: true}},
		{`$_GET = []; parse_str($_SERVER['QUERY_STRING'], $_GET); ` + call, PHPRequestCode{Call: true}},
		{call + ` $_GET['a'] = 'show';`, PHPRequestCode{Call: true}},
		{call + ` $_GET = [];`, PHPRequestCode{Call: true}},
		{`if ($x) { $_GET = []; } ` + call, PHPRequestCode{Call: true}},
		{`if ($x) { $_GET['a'] = 'show'; } ` + call, PHPRequestCode{Call: true}},
		{`$_GET = json_decode(file_get_contents('php://input'), true); ` + call, PHPRequestCode{Call: true}},
		{`$_GET = ['a' => $_POST['x'], 'b' => $_POST['y']]; ` + call, PHPRequestCode{Call: true}},
		{`$r = $_GET; $_GET = []; $r['a']($r['b']);`, PHPRequestCode{Call: true}},
	} {
		if got := judgePHPRequest("<?php " + tc.src); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.src, got, tc.want)
		}
	}
}

// The scan reads files that any account can write, so no text may break it.
// Keep it serial. The YARA check calls phar.Metadata, which sets a deadline
// from the mutable phar.SplitTimeout.
func TestPHPRequestScansSurviveBrokenCode(t *testing.T) {
	// Short snippets rarely reach YARA's PHP checks on their own.
	prefix := strings.Repeat("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-", 8)
	tokens := []string{
		"function", " use ", "(", ")", "{", "}", "[", "]", "$a", "$_GET['a']", "$_POST[b]", ",", ";", "fn", "=>", "=", "&",
		"\xff\xff\xff", "\u212a", "::", "->", "?", ":", "'x'", `"$_GET[a]"`, "`$a`", "call_user_func", `"{$a}"`, "if", "foreach",
		" as ", "new ", "static ", "list", "==", ".", "??", "\\", "class A", "$$a", "${a}", "<<<X\n", "\nX;\n", "?>", "<?php ", "#[",
		"return ", "__halt_compiler();",
	}
	random := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- repeatable test input
	for range 20000 {
		var b strings.Builder
		b.WriteString("<?php ")
		for range 3 + random.IntN(30) {
			b.WriteString(tokens[random.IntN(len(tokens))])
		}
		source := b.String()
		func() {
			defer func() {
				if err := recover(); err != nil {
					t.Fatalf("%q: %v", source, err)
				}
			}()
			if got := judgePHPRequest(source); got.Proven && !got.Found() {
				t.Fatalf("proof without a finding for %q", source)
			}
			data := []byte(prefix + source)
			if !packedRealtimeContent(string(data)) {
				t.Fatalf("sample did not reach the evidence check: %q", source)
			}
			if _, code := yaraExecutableEvidence("a.php", data, int64(len(data))); code != nil && len(code) != len(data) {
				t.Fatalf("YARA offsets changed for %q", source)
			}
		}()
	}
}
