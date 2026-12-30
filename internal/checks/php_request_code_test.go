package checks

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

func judgePHPRequest(source string) PHPRequestCode {
	return JudgePHPRequestCode(PHPExecutableCode(source), PHPRequestFlowStructure(source))
}

func TestPHPRequestCodeProven(t *testing.T) {
	for _, src := range []string{
		`<?php $_GET['a']($_GET['b']);`,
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
		`<?php $f = isset($_GET['a']) ? $_GET['a'] : ''; $v = $_GET['b']; if ($f != '') $f($v);`,
		`<?php $f = $_GET['a'] ?? 'x'; $f($_GET['b']);`,
		`<?php $f = $_GET['a'] ?: 'x'; $f($_GET['b']);`,
		`<?php $f = isset($_GET['a']) ? $_GET['a'] : pick(); $f($_GET['b']);`,
		`<?php $f = (string) trim($_GET['a']); $f($_GET['b']);`,
		`<?php if ($f = $_GET['a']) $f($_GET['b']);`,
		`<?php $a = $b = $_GET['a']; $a($_GET['b']);`,
		`<?php $p = $_POST; $p['a']($p['b']);`,
		`<?php $f['x'] = $_GET['a']; $f['x']($_GET['b']);`,
		`<?php foreach ($_GET as $f => $v) $f($v);`,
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

func TestPHPRequestCodeNeedsReview(t *testing.T) {
	for _, src := range []string{
		`<?php $f = $_GET['a']; if (function_exists($f)) $f($_GET['b']);`,
		`<?php namespace a; call_user_func($_GET['a'], $_GET['b']);`,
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
		// A fixed list of callbacks.
		`<?php $f = $_GET['a']; if (in_array($f, ['x', 'y'], true)) $f($_GET['b']);`,
		`<?php if (!in_array($_GET['a'], $list)) exit; $f = $_GET['a']; $f($_GET['b']);`,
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
		`<?php $_GET['a'] = 'show'; $_GET['a']($_GET['b']);`,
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
		`<?php $f = $_GET['a']; $f((int) $_GET['b'], isset($_GET['c']));`,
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
