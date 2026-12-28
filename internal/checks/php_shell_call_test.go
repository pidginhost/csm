package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

func TestPHPShellCallReadsRequest(t *testing.T) {
	reads := []string{
		`<?php system ("sh -c ".$_POST['c']);`,
		"<?php system\t\r\n(\"sh -c \".$_POST['c']);",
		`<?php SyStEm/*(*/("sh -c ".$_POST['c']);`,
		"<?php system//x\n(\"sh -c \".$_POST['c']);",
		"<?php system#x\n(\"sh -c \".$_POST['c']);",
		"<?php system(\n\"sh -c \".\n$_POST['c']\n);",
		`<?php exec (implode(' ', $_GET['c']), $o);`,
		`<?php shell_exec (trim($_GET['c']));`,
		`<?php passthru (trim($_COOKIE['c']));`,
		`<?php popen ("sh $_REQUEST[c]", 'r');`,
		`<?php proc_open ("sh -c {$_GET['c']}", [], $p);`,
		`<?php pcntl_exec ('/bin/sh', ['-c', $_GET['c']]);`,
		"<?php system (<<<X\ndon't {$_GET['c']}\nX\n);",
		"<?php system (`echo ' $_GET[c]`);",
		`<?php system ("sh ".$_FILES['f']['name']);`,
		// The path is safe text, but the file behind it is not.
		`<?php system ('sh '.escapeshellarg($_FILES['f']['tmp_name']));`,
		`<?php system (file_get_contents('php://input'));`,
		"<?php system (\n\"sh \".trim(file_get_contents(\"PHP://input\")));",
		`<?php echo "{${system (file_get_contents('php://input'))}}";`,
		`<?php system ("sh -c ".$_SERVER['HTTP_X']);`,
		`<?php system ("sh -c ".$_SERVER['QUERY_STRING']);`,
		`<?php system ("sh -c ".$_SERVER[$k]);`,
		`<?php system ("sh -c ".${'_POST'}['c']);`,
		`<?php $x=$_POST['c']; exec ("sh -c $x");`,
		`<?php \system ("sh -c ".$_POST['c']);`,
		`<?php echo \system ("sh -c ".$_POST['c']);`,
		`<?php return @\system ("sh -c ".$_POST['c']);`,
		`<?php namespace\system ("sh -c ".$_POST['c']);`,
		`<?php echo namespace\system ("sh -c ".$_POST['c']);`,
		`<?php $a ? 1:system ("sh -c ".$_POST['c']);`,
		`<?php 1>system ("sh -c ".$_POST['c']);`,
		`<?php $i-->system ("sh -c ".$_POST['c']);`,
		`<?php $a &system ("sh -c ".$_POST['c']);`,
		`<?php $function & system ("sh -c ".$_POST['c']);`,
		`<?php $o->function & system ("sh -c ".$_POST['c']);`,
		`<?php A::function & system ("sh -c ".$_POST['c']);`,
		"<?php $_SERVER['DOCUMENT_ROOT'] = 'x'.$_POST['c'];\nsystem ('sh -c '.$_SERVER['DOCUMENT_ROOT']);",
		"<?php $_SERVER['DOCUMENT_ROOT'] .= \"; $_POST[c]\";\nsystem ('sh -c '.$_SERVER['DOCUMENT_ROOT']);",
		"<?php $_SERVER['DOCUMENT_ROOT'] = file_get_contents('php://input');\nsystem ('sh -c '.$_SERVER['DOCUMENT_ROOT']);",
		"<?php $_SERVER = $_POST;\nsystem ('sh -c '.$_SERVER['DOCUMENT_ROOT']);",
		`<?php $db->exec ('x'); system ("sh -c ".$_POST['c']);`,
		`<?php system ("sh -c ".$_POST['c']`,
		`<?= system ("sh -c ".$_POST['c']) ?>`,
		`<?php echo "{${system ("sh -c ".$_POST['c'])}}";`,
		`<?php echo "${system/**/("sh -c ".$_POST['c'])}";`,
		`<?php echo "a $b {$a["}"][system#}"
("sh -c ".$_POST['c'])]}";`,
		`<?php echo "{$a["{$b[system ("sh -c ".$_POST['c'])]}"]}";`,
		"<?php echo `echo {$a[system (\"sh -c \".$_POST['c'])]}`;",
		"<?php echo <<<X\nit's {${system (\"sh -c \".$_POST['c'])}}\nX;",
		"<?php echo <<<\"X\"\n{$a[<<<Y\n{${system (\"sh -c \".$_POST['c'])}}\nY]}\nX;",
	}
	quiet := []string{
		`<?php echo 'Your operating system (' . $_SERVER['HTTP_USER_AGENT'] . ')';`,
		`<?php echo "Operating system (" . $_GET['os'] . ")";`,
		`<?php // operating system ($_SERVER['HTTP_USER_AGENT'])`,
		`<?php /* exec ($_GET['c']) */ echo 1;`,
		`<p>operating system (<?php echo $_SERVER['HTTP_USER_AGENT']; ?>)</p>`,
		`<?php $db->exec ($_GET['q']);`,
		"<?php $db\n  ->  exec ($_GET['q']);",
		`<?php $db?->exec ($_GET['q']);`,
		`<?php DB::exec ($_GET['q']);`,
		`<?php DB :: exec ($_GET['q']);`,
		`<?php Shell\exec ($_GET['q']);`,
		`<?php new System ($_GET['q']);`,
		`<?php new \System ($_GET['q']);`,
		`<?php echo \Shell\exec ($_GET['q']);`,
		`<?php function exec ($q) { return $_GET['q']; }`,
		`<?php function & exec ($q) { return $_GET['q']; }`,
		`<?php $exec ($_GET['q']);`,
		`<?php wp_filesystem ($_GET['q']); preg_exec ($_GET['q']);`,
		"<?php\n$q = $_POST['q'];\nexec ('uptime');\n",
		"<?php\nexec ('uptime');\n$q = $_POST['q'];\n",
		`<?php exec ('echo $_GET');`,
		`<?php exec ("echo \$_GET");`,
		"<?php exec (<<<'X'\n$_GET\nX\n);",
		`<?php exec ('php ' . $_SERVER['DOCUMENT_ROOT'] . '/cron.php');`,
		`<?php exec ('ping -c1 ' . $_SERVER["REMOTE_ADDR"]);`,
		`<?php exec ("php $_SERVER[DOCUMENT_ROOT]/cron.php");`,
		"<?php $_SERVER['DOCUMENT_ROOT'] = dirname($_SERVER['SCRIPT_FILENAME']);\nexec ('php '.$_SERVER['DOCUMENT_ROOT'].'/cron.php');",
		`<?php exec ($_GETS['q']);`,
		`<?php echo "usage: system ($_GET[c]) {$a}";`,
		`<?php echo "\{${a} exec ($_GET[c])";`,
		`<?php echo "\{$a[exec ($_GET[c])]}";`,
		`<?php echo '{${system ($_GET["c"])}}';`,
		"<?php echo <<<'X'\n{${system ($_GET['c'])}}\nX;",
		`<?php echo "{$db->exec ($_GET['q'])}";`,
		`<?php echo "{$a['exec ($_GET)']} {$a[/* exec ($_GET) */ 1]}";`,
		"<?php echo <<<X\n{$a[\nX;\n$q = 'exec (' . $_GET['q'] . ')';",
	}
	// Request text can reach a server value in more ways than any list holds, so
	// one other request source in the script is enough.
	for _, src := range []string{
		`$_SERVER["REMOTE_ADDR"] = match(true) { default => (function () { $x = 1; return $_GET["c"]; })() };`,
		`$_SERVER["REMOTE_ADDR"] = (function () { $x = 1; return $_GET["c"]; })();`,
		`foreach ([$_GET["c"]] as $_SERVER["REMOTE_ADDR"]);`,
		`list($_SERVER["REMOTE_ADDR"]) = [$_GET["c"]];`,
		`[$_SERVER["REMOTE_ADDR"]] = [$_GET["c"]];`,
		`$r = &$_SERVER["REMOTE_ADDR"]; $r = $_GET["c"];`,
		`$x = $_GET["c"]; $_SERVER["REMOTE_ADDR"] = $x;`,
		`$k = "REMOTE_ADDR"; $_SERVER[$k] = $_GET["c"];`,
		`parse_str("REMOTE_ADDR=".$_GET["c"], $_SERVER);`,
		`$_SERVER["REMOTE_"."ADDR"] = $_GET["c"];`,
		`$_SERVER["REMOTE_ADDR"] = $_SERVER["HTTP_X"];`,
		`$_SERVER["REMOTE_ADDR"] = "$_COOKIE[c]";`,
		`$_SERVER["REMOTE_ADDR"] = $_FILES["f"]["name"];`,
		`$_SERVER["REMOTE_ADDR"] = file_get_contents('php:'.'//input');`,
		`$_SERVER["REMOTE_ADDR"] = filter_input(INPUT_GET, "c");`,
		`$_SERVER["REMOTE_ADDR"] = getenv("HTTP_X");`,
		`$_SERVER["REMOTE_ADDR"] = getallheaders()["X"];`,
		`$_SERVER["REMOTE_ADDR"] = $GLOBALS["_"."GET"]["c"];`,
		`$n = "_"."GET"; $_SERVER["REMOTE_ADDR"] = $$n["c"];`,
		`$_SERVER["REMOTE_ADDR"] = ${"_"."GET"}["c"];`,
		`$_SERVER["REMOTE_ADDR"] = $ /**/ {"_"."GET"}["c"];`,
	} {
		reads = append(reads, "<?php "+src+"\nsystem ('sh -c '.$_SERVER['REMOTE_ADDR']);")
	}
	reads = append(reads,
		"<?php $_SERVER['DOCUMENT_ROOT'] = dirname($_SERVER['SCRIPT_FILENAME']);\n$q = $_GET['q'];\nexec ('php '.$_SERVER['DOCUMENT_ROOT'].'/cron.php');",
		"<?php if ($_SERVER['DOCUMENT_ROOT'] == $_GET['q']) {\nexec ('php '.$_SERVER['DOCUMENT_ROOT'].'/cron.php');}")
	// Without quotes the key is a constant, which the script can define.
	reads = append(reads,
		`<?php define('REMOTE_ADDR', 'HTTP_X'); system ("sh -c ".$_SERVER[REMOTE_ADDR]);`,
		`<?php define('REMOTE_ADDR', 'HTTP_X'); system ("sh -c {$_SERVER[REMOTE_ADDR]}");`)
	judge := func(src string) bool {
		return PHPShellCallReadsRequest(PHPExecutableCode(src), PHPRequestFlowStructure(src))
	}
	for _, src := range reads {
		if !judge(src) {
			t.Errorf("missed %q", src)
		}
	}
	for _, src := range quiet {
		if judge(src) {
			t.Errorf("reported %q", src)
		}
	}
}

func TestPHPShellCallScanIsLinear(t *testing.T) {
	limit := 5 * time.Second
	if testing.CoverMode() != "" {
		limit = time.Minute // the coverage counters slow it about 50 times
	}
	for name, src := range map[string]string{
		"nested":   "<?php " + strings.Repeat("system (", 60000),
		"one line": "<?php " + strings.Repeat("system (1);", 60000),
		"wrapped":  "<?php " + strings.Repeat("system (\n1);", 60000),
		"strings":  "<?php " + strings.Repeat(`"{$a[`, 60000),
		"server":   "<?php " + strings.Repeat("$_SERVER['DOCUMENT_ROOT'] = ", 10000) + "system ($_SERVER['DOCUMENT_ROOT']);",
		"heredocs": "<?php " + strings.Repeat("<<<X\n{$a[", 60000),
	} {
		start := time.Now()
		PHPShellCallReadsRequest(PHPExecutableCode(src), PHPRequestFlowStructure(src))
		if took := time.Since(start); took > limit {
			t.Errorf("%s: took %v", name, took)
		}
	}
}

func scheduledPHP(src string) phpAnalysisResult {
	return analyzePHPContentReaderAt("/home/a/public_html/x.php", strings.NewReader(src), int64(len(src)))
}

func TestScheduledShellCallToleratesSpaceAndComments(t *testing.T) {
	const want = "shell function with request input on same line"
	for _, src := range []string{
		`<?php system ($_POST['c']);`,
		`<?php system ("sh -c ".$_POST['c']);`,
		`<?php system/**/($_POST['c']);`,
		"<?php system//x\n($_POST['c']);",
		`<?php exec (implode(' ', $_GET['c']), $o);`,
		"<?php system(\n\"sh -c \".$_POST['c']);",
		`<?php $x=$_POST['c']; exec("sh -c $x");`,
		`<?php echo "{${system ("sh -c ".$_POST['c'])}}";`,
		"<?php echo <<<X\n{${system/**/(\"sh -c \".$_POST['c'])}}\nX;",
	} {
		got := scheduledPHP(src)
		if len(got.indicators) != 1 || got.indicators[0] != want || got.severity != alert.High {
			t.Errorf("%q: indicators %q severity %v", src, got.indicators, got.severity)
		}
	}
	if got := scheduledPHP(`<?php echo 'Your operating system (' . $_SERVER['HTTP_USER_AGENT'] . ')';`); len(got.indicators) != 0 {
		t.Errorf("prose reported: %q", got.indicators)
	}
}

func TestScheduledCorroborationToleratesSpaceAndComments(t *testing.T) {
	relay := `<?php $c = $argv[1]; echo base64_encode(shell_exec/**/(base64_decode($c)));`
	if got := scheduledPHP(relay); !containsAny(got.indicators, "command relay") {
		t.Errorf("relay missed: %q", got.indicators)
	}
	copresent := "<?php $u = 'https://pastebin.com/raw';\n$c = $_POST['c'];\nsystem (\"sh -c $c\");"
	if got := scheduledPHP(copresent); got.severity != alert.Critical || !containsAny(got.indicators, "co-present") {
		t.Errorf("co-presence missed: %v %q", got.severity, got.indicators)
	}
}

func TestObfuscatedExecutionSignalToleratesSpace(t *testing.T) {
	for _, src := range []string{
		`<?php eval(base64_decode('x'));`,
		`<?php eval (base64_decode ('x'));`,
		"<?php eval/**/(base64_decode//x\n('x'));",
	} {
		if !hasObfuscatedExecutionSignal(src) {
			t.Errorf("missed %q", src)
		}
	}
	if hasObfuscatedExecutionSignal(`<?php $x->eval (base64_decode ('x'));`) {
		t.Error("a method named eval counted as execution")
	}
}

func TestScheduledShellRequestSources(t *testing.T) {
	for _, src := range []string{
		`<?php exec ('convert '.escapeshellarg($_FILES['photo']['tmp_name']));`,
		`<?php exec (file_get_contents('php://input'));`,
		`<?php exec (file_get_contents("PHP://input"));`,
	} {
		got := scheduledPHP(src)
		if len(got.indicators) != 1 || !containsAny(got.indicators, "shell function with request input") || got.severity != alert.High {
			t.Errorf("%q: indicators %q severity %v", src, got.indicators, got.severity)
		}
	}
}

func TestPHPShellIgnoresInertTextInInterpolations(t *testing.T) {
	for _, src := range []string{
		`<?php echo "{$a['$_GET']}"; exec ('uptime');`,
		`<?php echo "{$a[/* $_GET */ 0]}"; exec ('uptime');`,
		`<?php echo "{$a['$_GET']} {$a[exec ('uptime')]}";`,
	} {
		if PHPShellCallReadsRequest(PHPExecutableCode(src), PHPRequestFlowStructure(src)) {
			t.Errorf("inert text counted as input in %q", src)
		}
	}
}
