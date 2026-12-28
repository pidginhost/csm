//go:build linux

package daemon

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func realtimePHPChecks(t *testing.T, body string) map[string]alert.Severity {
	t.Helper()
	path := filepath.Join(t.TempDir(), "x.php")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	ch := make(chan alert.Finding, 8)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch}
	fm.checkPHPContent(openRawFd(t, path), path, "")
	return drainChecks(ch)
}

func TestRealtimeShellCallToleratesSpaceAndComments(t *testing.T) {
	for _, body := range []string{
		`<?php system ("sh -c ".$_POST['c']);`,
		"<?php system\t(\"sh -c \".$_POST['c']);",
		`<?php system/**/($_POST['c']);`,
		"<?php system//x\n($_POST['c']);",
		`<?php exec (implode(' ', $_GET['c']), $o); echo $o[0];`,
		`<?php echo "{${system ("sh -c ".$_POST['c'])}}";`,
		"<?php echo <<<X\n{${system/**/(\"sh -c \".$_POST['c'])}}\nX;",
		`<?php echo "{${eval/**/($_POST['c'])}}";`,
		`<?php echo "{${eval/**/(file_get_contents('php://input'))}}";`,
		"<?php system(\n\"sh -c \".$_POST['c']);",
		// Invalid UTF-8 must not shift one view of the source against the other.
		"<?php $a = '\xff\xff\xff\xff'; system (\"sh -c \".$_POST['c']);",
	} {
		if realtimePHPChecks(t, body)["webshell_content_realtime"] != alert.Critical {
			t.Errorf("no Critical finding for %q", body)
		}
	}
	for _, body := range []string{
		`<?php echo 'Your operating system (' . $_SERVER['HTTP_USER_AGENT'] . ')';`,
		"<?php\n// operating system (from $_SERVER['HTTP_USER_AGENT'])\necho 1;",
		"<?php exec (\n'php ' . $_SERVER['DOCUMENT_ROOT'] . '/cron.php');",
	} {
		if got := realtimePHPChecks(t, body); len(got) != 0 {
			t.Errorf("findings %v for %q", got, body)
		}
	}
}

// A comment between the name and its argument proves the same flow, so the
// file must reach the same automatic response.
func TestRealtimeCommentedShellCallIsConfirmed(t *testing.T) {
	_, asked := countResponses(t)
	for i, body := range []string{
		`<?php system($_POST['c']);`,
		`<?php system/**/($_POST['c']);`,
		"<?php system(#x\n$_POST['c']);",
	} {
		realtimePHPChecks(t, body)
		if *asked != i+1 {
			t.Fatalf("quarantine asked %d times after %q, want %d", *asked, body, i+1)
		}
	}
	realtimePHPChecks(t, `<?php namespace a; system/**/($_POST['c']);`)
	if *asked != 3 {
		t.Fatal("a call that may reach a namespaced function was confirmed")
	}
}

// Harmless code must not lose its file to a comment before an argument, and a
// server value must not cover for request input.
func TestConfirmedFlowNeedsACallWithRequestInput(t *testing.T) {
	_, confirmed := countResponses(t)
	for _, tc := range []struct {
		body string
		want map[string]alert.Severity
		asks int
	}{
		{"<?php $cmd = $_SERVER['DOCUMENT_ROOT'] . '/bin/export.sh';\nexec(\n // nightly export\n $cmd, $out);", nil, 0},
		{"<?php exec(/* cron */ $_SERVER['DOCUMENT_ROOT'] . '/x.sh', $out);\n$q = $_POST['q'];", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 0},
		{"<?php $sql = $_POST['q'];\nclass A { public function exec(/* string */ $sql) {} }", nil, 0},
		{"<?php $sql = $_POST['q'];\nclass A { function &exec(/* string */ $sql) {} }", nil, 0},
		{"<?php $q = $_POST['q'];\n$o->exec(/* sql */ $q); A::exec(/* sql */ $q); new system(/**/ $q);", nil, 0},
		{"<?php $cmd = $_SERVER['DOCUMENT_ROOT'] . '/bin/export.sh'; exec($cmd, $out);", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 0},
		{"<?php $sql = $_POST['q'];\nclass A { public function exec($sql) {} }", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 0},
		{"<?php $c = $_SERVER['DOCUMENT_ROOT'] . ' ' . $_POST['c'];\nsystem(/**/$c);", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 1},
		{"<?php $c = $_SERVER['DOCUMENT_ROOT'] . \"; $_FILES[c]\";\nsystem(/**/$c);", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 1},
		// Request text can reach a server value in too many ways to prove, so
		// this alerts and leaves the file.
		{"<?php $_SERVER['DOCUMENT_ROOT'] = $_POST['c'];\nsystem(/**/$_SERVER['DOCUMENT_ROOT']);", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 0},
		{"<?php $function & eval/**/($_POST['c']);", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 1},
		{"<?php $a = ['x' => eval/**/($_POST['c'])];", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 1},
		{"<?php $a = $b ? 1:eval/**/($_POST['c']);", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 1},
	} {
		*confirmed = 0
		if got := realtimePHPChecks(t, tc.body); !maps.Equal(got, tc.want) || *confirmed != tc.asks {
			t.Errorf("%q: findings %v, want %v; quarantine asked %d times, want %d", tc.body, got, tc.want, *confirmed, tc.asks)
		}
	}
}

// A call that a namespaced function may answer only alerts, with or without a
// comment in it.
func TestRealtimeCommentedCallInNamespaceAlerts(t *testing.T) {
	_, confirmed := countResponses(t)
	for _, body := range []string{
		"<?php namespace a;\n$c = $_POST['c'];\nsystem/**/($c);",
		"<?php namespace a; assert/**/($_POST['c']);",
		"<?php use function b\\system;\n$c = $_POST['c'];\nsystem/**/($c);",
	} {
		if realtimePHPChecks(t, body)["webshell_content_realtime"] != alert.Critical {
			t.Errorf("no Critical finding for %q", body)
		}
	}
	if *confirmed != 0 {
		t.Errorf("quarantine asked %d times", *confirmed)
	}
}

func TestRealtimePackedPayloadToleratesSpaceAndComments(t *testing.T) {
	_, confirmed := countResponses(t)
	long := strings.Repeat("c3lzdGVt", 9)
	for _, body := range []string{
		"<?php eval(base64_decode('c3lzdGVtKCRfR0VUWzBdKTs='));",
		"<?php eval/**/(base64_decode('c3lzdGVtKCRfR0VUWzBdKTs='));",
		"<?php eval/**/(base64_decode('" + long + "'));",
		"<?php eval (base64_decode/**/('" + long + "'));",
		"<?php eval#\n(gzinflate(base64_decode('" + long + "')));",
		"<?php $a = ['x' => eval/**/(base64_decode('" + long + "'))];",
		"<?php echo \"{${eval/**/(base64_decode('" + long + "'))}}\";",
		"<?php $a = '\xff\xff\xff\u212a'; eval/**/(base64_decode('" + long + "'));",
	} {
		*confirmed = 0
		if got := realtimePHPChecks(t, body); len(got) != 1 || *confirmed != 1 {
			t.Errorf("%q: findings %v, quarantine asked %d times", body, got, *confirmed)
		}
	}
	*confirmed = 0
	for _, body := range []string{
		"<?php eval (base64_decode($x));",
		"<?php eval/**/(trim(base64_decode($x)));",
		"<?php eval(//x\ntrim(gzinflate($x)));",
		"<?php assert/**/(base64_decode($x));",
		"<?php namespace a; assert/**/(base64_decode('" + long + "'));",
	} {
		if realtimePHPChecks(t, body)["obfuscated_php_realtime"] != alert.Critical {
			t.Errorf("no Critical finding for %q", body)
		}
	}
	for _, body := range []string{
		"<?php assert(\n  strlen(base64_decode($key)) === 32\n);",
		"<?php $o->eval (base64_decode($x)); function eval/**/(base64_decode $x) {}",
		"<?php eval ($template);\n$x = base64_decode($y);",
		"<?php echo 'eval (base64_decode($x))'; // eval (base64_decode($x))",
	} {
		if got := realtimePHPChecks(t, body); len(got) != 0 {
			t.Errorf("%q: findings %v", body, got)
		}
	}
	if *confirmed != 0 {
		t.Errorf("quarantine asked %d times", *confirmed)
	}
}

// Every part of a file that is read gets the same answer on every route. Only
// the start of a file has a known context, so only it can prove a payload.
func TestEveryWindowAndRouteJudgesAlike(t *testing.T) {
	_, confirmed := countResponses(t)
	const flow = "flow"
	filler := func(n int) string { return strings.Repeat("$a[] = 'some filler text';\n", n/27) }
	concats := strings.Repeat("$z .= \"xxxx\";\n", 60)
	windows := map[string][2]string{
		"start":          {"<?php\n", ""},
		"start of large": {"<?php\n", filler(120000)},
		"past 32 KB":     {"<?php\n" + filler(40000), filler(20000)},
		"end":            {"<?php\n" + filler(120000), ""},
		"near the end":   {"<?php\n" + filler(120000), filler(20000)},
	}
	routes := map[string]string{
		"site/x.php":               "webshell_content_realtime",
		"wp-content/uploads/x.php": "php_in_uploads_realtime",
		"site/c99.php":             "webshell_realtime",
	}
	for r, route := range slices.Sorted(maps.Keys(routes)) {
		located := routes[route]
		for c, tc := range []struct {
			body, check string
			proof       bool
		}{
			{"system($_POST['c']);", flow, true},
			{"system/**/($_POST['c']);", flow, true},
			{"$c = $_POST['c'];\nsystem/**/($c);", flow, true},
			{"$c/*x*/=/*x*/$_POST['c'];\nsystem($c);", flow, true},
			{"eval#\n(file_get_contents('php://input'));", flow, true},
			{"namespace a; system/**/($_POST['c']);", flow, false},
			{"system(\"sh -c \".$_POST['c']);", "webshell_content_realtime", false},
			{"system/**/(\"sh -c \".$_POST['c']);", "webshell_content_realtime", false},
			{"system (\"sh -c \".$_POST['c']);", "webshell_content_realtime", false},
			{"system(\n\"sh -c \".$_POST['c']\n);", "webshell_content_realtime", false},
			{"foreach ($_POST as $c) exec/**/(\"sh -c $c\");", "webshell_content_realtime", false},
			{"system (\"sh -c \".${'_POST'}['c']);", "webshell_content_realtime", false},
			{"echo \"{${system (\"sh -c \".$_POST['c'])}}\";", "webshell_content_realtime", false},
			{"system (\"sh \".$_FILES['f']['name']);", "webshell_content_realtime", false},
			{"foreach (file('php://input') as $c) system (\"sh $c\");", "webshell_content_realtime", false},
			{"foreach (${'_POST'} as $c) system (\"sh $c\");", "webshell_content_realtime", false},
			{"foreach ($GLOBALS['_POST'] as $c) system (\"sh $c\");", "webshell_content_realtime", false},
			{"eval(base64_decode($x));", "obfuscated_php_realtime", false},
			{"_eval(base64_decode($x));\nfunction _eval($c) { eval($c); }", "obfuscated_php_realtime", false},
			{"my_assert(gzinflate(base64_decode($x)));", "obfuscated_php_realtime", false},
			{"$f = 'base'; $f .= '64_decode'; _eval($f($x));", "obfuscated_php_realtime", false},
			{"$f = 'base'; $f .= '64_decode'; eval ($f($x));", "obfuscated_php_realtime", false},
			{concats + "function _eval($c) { eval ($c); }\n_eval($z);", "obfuscated_php_realtime", false},
			{"eval/**/(base64_decode($x));", "obfuscated_php_realtime", false},
			{"eval(\ntrim(\nbase64_decode($x)));", "obfuscated_php_realtime", false},
			{"eval/**/(base64_decode('c3lzdGVtKCRfR0VUWzBdKTs='));", "obfuscated_php_realtime", true},
		} {
			for w, window := range slices.Sorted(maps.Keys(windows)) {
				// Coverage counters make this take minutes, so the routes take
				// turns there. The tests also run without them.
				if testing.CoverMode() != "" && (r+c+w)%len(routes) != 0 {
					continue
				}
				around := windows[window]
				check, asks := tc.check, 0
				if check == flow {
					check = located
				}
				if tc.proof && !strings.Contains(window, "end") {
					asks = 1
				}
				*confirmed = 0
				got := analyzedChecks(t, route, around[0]+tc.body+"\n"+around[1])
				if want := map[string]alert.Severity{check: alert.Critical}; !maps.Equal(got, want) || *confirmed != asks {
					t.Errorf("%s, %s, %q: findings %v, want %v; quarantine asked %d times, want %d", route, window, tc.body, got, want, *confirmed, asks)
				}
			}
		}
	}
}

// The end of a large file can open inside a string or a comment, with text made
// to leave a reader in the wrong one.
func TestEndOfFileCallSurvivesItsOpening(t *testing.T) {
	head := "<?php\n" + strings.Repeat("$a[] = 'some filler text';\n", 3000)
	pad := strings.Repeat("x", 25000)
	mix := " /* '\" /* \"/*' ` # <<<Z\n"
	for name, opening := range map[string][2]string{
		"code":          {"", ""},
		"single quotes": {"$s = '", "';"},
		"double quotes": {"$s = \"", "\";"},
		"backticks":     {"$s = `", "`;"},
		"comment":       {"/*", "*/"},
		"heredoc":       {"$s = <<<X\n", "\nX;\n"},
		"nowdoc":        {"$s = <<<'X'\n", "\nX;\n"},
		"html":          {"?>", "<?php "},
	} {
		for _, call := range []string{
			"system (\"sh -c \".$_POST[0]);",
			"$c = $_POST[0];\nsystem/**/($c);",
			"eval/**/(base64_decode($x));",
		} {
			text := mix
			switch name {
			case "code":
				text = ""
			case "single quotes":
				text = strings.ReplaceAll(mix, "'", "")
			case "double quotes":
				text = strings.ReplaceAll(mix, `"`, "")
			case "backticks":
				text = strings.ReplaceAll(mix, "`", "")
			}
			body := head + opening[0] + strings.Repeat(pad, 2) + text + opening[1] + call + "\n" + strings.Repeat("$b = 1;\n", 100)
			if name == "code" {
				body = head + head[6:] + call + "\n"
			}
			if got := realtimePHPChecks(t, body); len(got) != 1 {
				t.Errorf("%s: findings %v for %q", name, got, call)
			}
		}
	}
	// A quoted call must not lend its context to the real one after it.
	for _, body := range []string{
		"// system ( $o->\nsystem (\"sh -c \".$_POST[0]);",
		"// system ( $o->\n/**/system (\"sh -c \".$_POST[0]);",
		"// system ( function\nsystem (\"sh -c \".$_POST[0]);",
		"if ($a) { // system (\"{$a[\n$c = $_POST[0]; }\nsystem/**/($c);",
		"/* system (<<<X\n{$a[ */ system (\"sh -c \".\nX\n.$_POST[0]);",
		"$a='eval(1);$x->/*'; /**/system (\"sh -c \".$_GET[0]);",
		"$a='eval(1);$x->/*'; /**/system/**/($_GET[0]);",
		"$a='eval(1);\n$x->/*'; /**/system (\"sh -c \".$_GET[0]);",
		"$a='eval(1);\nfunction/*'; /**/eval/**/(base64_decode($_GET[0]));",
		"$a='eval(1);/*'; foreach ($_GET as $c) /**/system (\"sh $c\");",
		"$a='eval(1);/*'; foreach ($_GET as $c) /**/system (implode(' ', array_map(function ($v) {\nreturn $v; }, [$c])));",
		"$a='eval(1);$x->/*'; /**/system (implode(' ', array_map(function ($v) {\nreturn $v; }, $_GET)));",
		"$a='eval(1); function /*'; 1 /**/\n& system (\"sh -c \".$_GET[0]);",
	} {
		if got := realtimePHPChecks(t, head+head[6:]+body+"\n"); got["webshell_content_realtime"] != alert.Critical {
			t.Errorf("findings %v for %q", got, body)
		}
	}
	if got := realtimePHPChecks(t, head+head[6:]+"$a='eval(1);/*';$f=base64_decode($_POST[1]);/**/eval($f);\n"); got["obfuscated_php_realtime"] != alert.Critical {
		t.Errorf("findings %v for a decoder before the call", got)
	}
	// Quoted calls that keep the reader busy must not hide the real one.
	busy := strings.Repeat("$s = 'system (\"'; $s = \"system ('\"; /* system (<<<A\n */\n", 400)
	if got := realtimePHPChecks(t, head+busy+"system (\"sh -c \".$_POST[0]);\n"); got["webshell_content_realtime"] != alert.Critical {
		t.Errorf("findings %v behind quoted calls", got)
	}
}

// A wrapper around eval can stand at the start and its payload at the end.
func TestConcatenationPayloadFarFromItsEval(t *testing.T) {
	filler := strings.Repeat("$a[] = 'some filler text';\n", 4500)
	payload := strings.Repeat("$z .= \"xxxx\";\n", 60) + "_eval($z);\n"
	if got := realtimePHPChecks(t, "<?php\nfunction _eval($c) { eval ($c); }\n"+filler+payload); got["obfuscated_php_realtime"] != alert.Critical {
		t.Errorf("findings %v", got)
	}
}

// The start of a file cannot show that the rest reads no request input.
func TestServerValueWithRequestInputFurtherOn(t *testing.T) {
	head := "<?php function f() { system (\"sh -c \".$_SERVER['REMOTE_ADDR']); }\n" + strings.Repeat("$a[] = 'some filler text';\n", 2800)
	if got := realtimePHPChecks(t, head+"$_SERVER['REMOTE_ADDR'] = $_GET['c']; f();"); got["webshell_content_realtime"] != alert.Critical {
		t.Errorf("findings %v", got)
	}
}

func TestEndOfFileOrdinaryCodeStaysQuiet(t *testing.T) {
	filler := "<?php\n" + strings.Repeat("$a[] = 'some filler text';\n", 4500)
	for _, body := range []string{
		"$db->exec ('DELETE '.$_GET['q']);",
		"class A { function exec ($q) { return $_GET['q']; } }",
		"exec ('uptime');\n$q = $_POST['q'];",
		"/**\n * Runs system ( $cmd ) on the server.\n */\n$q = $_POST['q'];",
		"echo 'Your operating system (' . $name . ')';\n$q = $_POST['q'];",
		"eval ($template);\n$x = base64_decode($y);",
		"dol_eval($x);\n" + strings.Repeat("$html .= \"<td>\";\n", 60),
		strings.Repeat("case 'a': $a = $_POST['a']; break;\n", 400) + "f();",
		strings.Repeat("if ($op == 'restart') exec('service x ' . $op);\n", 200),
	} {
		if got := realtimePHPChecks(t, filler+body+"\n"); len(got) != 0 {
			t.Errorf("findings %v for %q", got, body)
		}
	}
}

// An encoded payload that checkPHPContent reads keeps the name of its own check
// where the location also has one.
func TestPackedPayloadInUploadsKeepsItsCheck(t *testing.T) {
	_, confirmed := countResponses(t)
	for _, name := range []string{"wp-content/uploads/x.php", "site/c99.php"} {
		*confirmed = 0
		got := analyzedChecks(t, name, "<?php eval(gzinflate(base64_decode('c3lzdGVtKCRfR0VUWzBdKTs=')));")
		if want := map[string]alert.Severity{"obfuscated_php_realtime": alert.Critical}; !maps.Equal(got, want) || *confirmed != 1 {
			t.Errorf("%s: findings %v, want %v; quarantine asked %d times", name, got, want, *confirmed)
		}
	}
}

func TestPHPConfirmationRespectsIdentifiers(t *testing.T) {
	for _, src := range []string{
		"<?php $cmd = $_POST['title'];\nexec/**/($CMD);",
		"<?php $_post = 'uptime'; exec/**/($_post);",
		"<?php namespace App; $namespace = 'app'; echo $namespace; exec/**/($_POST['title']);",
		"<?php namespace Caf\xc3\xa9; exec/**/($_POST['title']);",
		"<?php caf\xc3\xa9exec/**/($_POST['title']);",
		"<?php use function Vendor\\read as file_get_contents; exec/**/(file_get_contents('php://input'));",
		"<?php use function Vendor\\decode as base64_decode; eval/**/(base64_decode('QUFBQUFBQUFB'));",
	} {
		if confirmedPHPExecutionData([]byte(src)) {
			t.Errorf("confirmed %q", src)
		}
	}
}

func TestRealtimeUnrelatedCallsStayQuiet(t *testing.T) {
	for _, src := range []string{
		"<?php $values = [eval ($template),\n base64_decode($text)];",
		"<?php $values = [assert ($ok), base64_decode($text)];",
		"<?php assert ($ok && $codec->base64_decode($text));",
		"<?php\n" + strings.Repeat("// filler\n", 7000) + strings.Repeat("$db->exec ('UPDATE example SET value = 1');", 400),
	} {
		if got := realtimePHPChecks(t, src); len(got) != 0 {
			t.Errorf("findings %v for %.80q", got, src)
		}
	}
}

func TestRealtimeServerCommandDoesNotUseLaterInput(t *testing.T) {
	_, confirmed := countResponses(t)
	for _, src := range []string{
		`<?php if (exec/**/($_SERVER['DOCUMENT_ROOT'].'/check') && $_GET['verbose']) echo 'ok';`,
		`<?php $values = [exec/**/($_SERVER['DOCUMENT_ROOT'].'/check'), $_GET['q']];`,
		`<?php $cmd = $_SERVER['DOCUMENT_ROOT'].'/check'; exec/**/($cmd, $_POST['output']);`,
		`<?php exec/**/($_SERVER['DOCUMENT_ROOT'].'/check', $_POST['output']);`,
	} {
		*confirmed = 0
		if got := realtimePHPChecks(t, src); got["webshell_content_realtime"] != alert.Critical || *confirmed != 0 {
			t.Errorf("%q: findings %v, quarantine calls %d", src, got, *confirmed)
		}
	}
}

func TestRealtimeGeneratedMethodsWithUnrelatedInput(t *testing.T) {
	body := "<?php\n" + strings.Repeat("// filler\n", 7000) + "$page = $_GET['page'];\n" + strings.Repeat("$db->exec ('UPDATE example SET value = 1');", 400)
	if got := realtimePHPChecks(t, body); len(got) != 0 {
		t.Errorf("findings %v for database methods", got)
	}
}

func TestRealtimePHPConfirmationNeedsBuiltinChain(t *testing.T) {
	_, confirmed := countResponses(t)
	for _, tc := range []struct {
		src  string
		want int
	}{
		{`<?php use function Vendor\decode as base64_decode; eval/**/(gzinflate(base64_decode('QUFBQUFBQUFB')));`, 0},
		{`<?php $Cmd = $_POST['title']; ExEc/**/($Cmd);`, 1},
		{`<?php exec/**/($_SERVER['DOCUMENT_ROOT'].sprintf('%s', $_GET['path']));`, 1},
		{"<?php use Caf\xc3\xa9\\{function read as exec}; exec/**/($_POST['title']);", 0},
	} {
		*confirmed = 0
		got := realtimePHPChecks(t, tc.src)
		if len(got) == 0 || *confirmed != tc.want {
			t.Errorf("%q: findings %v, quarantine calls %d, want %d", tc.src, got, *confirmed, tc.want)
		}
	}
}
