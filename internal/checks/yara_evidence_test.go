package checks

import (
	"strings"
	"testing"
	"time"
)

// varied takes a sample over the content check, in a comment or page text.
func varied(t *testing.T, code string) []byte {
	return append([]byte(code+"\n/* "), append(makeHighEntropyContent(t, 4096), " */"...)...)
}

func TestYARAExecutableEvidence(t *testing.T) {
	const (
		no     = ""
		proven = "proven" // the code shows it by itself
		rule   = "rule"   // the rule has to match the code alone
		live   = `<?php system($_GET['c']);`
	)
	for name, tt := range map[string]struct {
		file, code, want string
	}{
		// PHP runs the file from its first full tag, whatever comes before.
		"plain":            {code: live, want: proven},
		"blank space":      {code: "\n\n  " + live, want: proven},
		"byte order mark":  {code: "\xef\xbb\xbf" + live, want: proven},
		"image header":     {code: "GIF89a\x01\x00\xff\xfe'\"`" + live, want: proven},
		"NUL in the code":  {code: "<?php /* \x00 */ system($_GET['c']);", want: proven},
		"page first":       {code: "<!DOCTYPE html><p>don't</p>\n" + live, want: proven},
		"echo tag":         {code: "<p><?= shell_exec($_GET['c']) ?></p>", want: proven},
		"second block":     {code: "<?php echo 1; ?>text" + live, want: proven},
		"old extension":    {file: "x.PHTML", code: live, want: proven},
		"short tag":        {code: "<? system($_GET['c']);"}, // text unless the host turns them on
		"no tag":           {code: "system($_GET['c']);"},
		"source extension": {file: "x.phps", code: live},
		"backup":           {file: "x.php.bak", code: live},
		"dump":             {file: "x.sql", code: live},
		"image":            {file: "x.gif", code: "GIF89a" + live},

		// The request names the function.
		"array element":             {code: "<?php $_GET['f']($_GET['a']);", want: proven},
		"variable":                  {code: "<?php $f = $_POST['f']; $f ($_POST['a']);", want: proven},
		"unwrapped":                 {code: "<?php $f = @trim($_POST['f']); $f($a);", want: proven},
		"inside a string":           {code: `<?php echo "{$_GET['f']($a)}";`, want: proven},
		"asks if it is there":       {code: "<?php if (isset($_GET['f'], $_GET['a']) && 1) { $f = $_GET['f']; if ($f) $f($_GET['a']); }", want: proven},
		"another source":            {code: "<?php if (isset($_GET['f'])) $f = $_GET['f']; else $f = $_POST['f']; $f($a);", want: proven},
		"unknown name":              {code: "<?php $f = $options['x']; $f($_POST['a']);"},
		"parameter":                 {code: "<?php function a($f, $x) { return $f($x); } $f = $_GET['f'];"},
		"picked from a list":        {code: "<?php $f = $handlers[$_GET['f']]; $f();"},
		"name with a prefix":        {code: "<?php $f = 'show_' . $_GET['f']; $f();"},
		"checked name":              {code: "<?php $f = $_GET['f']; if (in_array($f, $allowed)) $f();"},
		"checked request":           {code: "<?php if (!in_array($_GET['f'], $allowed)) exit; $f = $_GET['f']; $f();"},
		"checked elsewhere":         {code: "<?php if (!in_array($_GET['f'], $allowed)) exit; $_REQUEST['f']();"},
		"checked by key":            {code: "<?php $f = $_GET['f']; if (isset($allowed[$f])) $f();"},
		"compared":                  {code: "<?php $f = $_GET['f']; if ($f === 'show') $f();"},
		"compared in reverse":       {code: "<?php $f = $_GET['f']; if ('show' === $f) $f();"},
		"checked in a string":       {code: `<?php $f = $_GET['f']; if (!preg_match('/^a/', "$f")) exit; $f();`},
		"replaced":                  {code: "<?php $f = $_GET['f']; $f = 'trim'; $f($a);"},
		"cleaned":                   {code: "<?php $f = sanitize_key($_GET['f']); $f();"},
		"variable variable":         {code: "<?php $f = $_GET['f']; $$f($a);"},
		"method and class":          {code: "<?php $m = $_GET['m']; $o->$m($a); $c = $_GET['c']; new $c($a);"},
		"method named by text":      {code: "<?php $db->exec($_GET['q']); DB::exec($_GET['q']);"},
		"other function":            {code: "<?php function options() { $filter = $_GET['filter']; } function run() { extract(settings()); $filter($value); }"},
		"later assignment":          {code: "<?php include 'options.php'; $filter($value); $filter = $_GET['filter'];"},
		"checked copy":              {code: "<?php $check = $_GET['filter']; if (!in_array($check, $allowed)) return; $filter = $_GET['filter']; $filter($value);"},
		"checked alias":             {code: "<?php $check = $_GET['filter']; if (!in_array($check, $allowed)) return; $_REQUEST['filter']($value);"},
		"existence probe":           {code: "<?php $filter = $_GET['filter']; if (function_exists($filter)) $filter($value);"},
		"callable probe":            {code: "<?php $filter = $_GET['filter']; if (is_callable($filter)) $filter($value);"},
		"own request array":         {code: "<?php $_GET = ['filter' => 'trim']; $_GET['filter']($value);"},
		"checked command":           {code: "<?php $cmd = $_GET['task']; if (in_array($cmd, $allowed)) system($cmd);", want: rule},
		"shared key in other scope": {code: "<?php function show() { $p = $_GET['p']; } function build() { include 'settings.php'; exec($p); }", want: rule},
		"request selects command":   {code: "<?php exec($_GET['full'] ? 'date -u' : 'date');", want: rule},
		"request assertion":         {code: "<?php assert($_GET['page']);", want: rule},
		"variable assertion":        {code: "<?php $page = $_GET['page']; assert($page);", want: rule},
		"indirect assertion":        {code: "<?php $test = 'assert'; $test(is_numeric($_GET['page']));", want: rule},
		"indirect comparison":       {code: "<?php $test = 'assert'; $test($_GET['page'] !== '');", want: rule},
		"local assertion":           {code: "<?php $test = 'assert'; $_get = ['ok' => true]; $test($_get['ok']);"},
		"replaced hidden name":      {code: "<?php $tool = 'sys' . 'tem'; $tool = 'trim'; $tool($text);"},
		"assembled class":           {code: "<?php $name = 'Sys' . 'tem'; $tool = new $name($options);"},
		"variable class":            {code: "<?php $name = 'System'; $tool = new $name($_GET['id']);"},
		"local command":             {code: "<?php namespace Tools; function exec($q) { return trim($q); } $q = $_GET['query']; exec($q);", want: rule},
		"local direct command":      {code: "<?php namespace Tools; function exec($q) { return trim($q); } exec($_GET['query']);", want: rule},
		"decoded condition":         {code: "<?php $v = base64_decode($text) ? 'return true;' : 'return false;'; eval($v);"},
		"separate methods":          {code: "<?php function a() { $name = $_GET['f']; $name($v); } function b($name) { echo $name; }", want: proven},

		// CSM resolves the name.
		"assembled name":       {code: "<?php $f = 'sys' . 'tem'; $f($a);", want: proven},
		"name in brackets":     {code: "<?php ('sys'.'tem')($a);", want: proven},
		"resolved shell":       {code: "<?php $f = 'system'; $f($_POST['c']);", want: proven},
		"resolved eval":        {code: "<?php $f = 'assert'; $f(stripslashes($_POST['c']));", want: proven},
		"resolved, cleaned":    {code: "<?php $f = 'exec'; $f('convert ' . escapeshellarg($_POST['c']));", want: rule},
		"resolved to harmless": {code: "<?php $f = 'trim'; $f($_POST['c']);"},

		// The value reaches eval or a shell through a variable.
		"request to eval":    {code: "<?php $x = $_REQUEST['a']; eval($x);", want: proven},
		"request to a shell": {code: "<?php $c = $_GET['c']; system($c . ' 2>&1');", want: proven},
		"decoded to eval":    {code: "<?php $x = gzinflate(base64_decode('eA==')); eval($x);", want: proven},
		"decoded to a shell": {code: "<?php $x = base64_decode($a . $_GET['a']); exec($x);", want: rule},
		"escaped":            {code: "<?php $c = $_GET['c']; system(escapeshellcmd($c));", want: rule},
		"used elsewhere":     {code: "<?php $c = $_GET['c']; check($c); system($c);", want: rule},

		// Harmless code has these too.
		"eval":               {code: "<?php @eval ( $a . $_GET['x'] );", want: rule},
		"assert":             {code: "<?php assert($a); echo $_GET['x'];", want: rule},
		"create_function":    {code: "<?php create_function('', $_GET['x']);", want: rule},
		"process":            {code: `<?php \proc_open([$_GET['x']], [], $p);`, want: rule},
		"backticks":          {code: "<?php echo `id $_GET[x]`;", want: rule},
		"include a variable": {code: "<?php include $_GET['p'];", want: rule},
		"include text":       {code: `<?php require_once "$dir/x.php"; echo $_GET['x'];`, want: rule},
		"include a result":   {code: "<?php @include(find('eA==')); echo $_GET['x'];", want: rule},
		"include a stream":   {code: "<?php include 'php://input'; echo $_GET['x'];", want: rule},
		"include an archive": {code: "<?php require('zip://a.bin#b.php'); echo $_GET['x'];", want: rule},
		"no request":         {code: "<?php exec('convert a b'); eval($x); include $y;"},
		"lookalike request":  {code: "<?php $_get = ['c' => 'true']; system($_get['c']);"},

		"nothing to run":     {code: "<?php echo strtoupper($_GET['c']);"},
		"comment":            {code: "<?php /* system($_GET['c']); */ // eval($x)\n# `id`\necho $_GET['x'];"},
		"strings":            {code: "<?php $s = ['eval($x)', \"system('id')\", '`id`', '$f($a)', 'include $x', $_GET['x']];"},
		"heredoc":            {code: "<?php $s = <<<'X'\nsystem('id'); `id` include $x;\nX;\necho $_GET['x'];"},
		"declaration":        {code: "<?php class A { function exec($a) { return $_GET['x']; } function include($x) {} }"},
		"include a file":     {code: "<?php echo $_GET['x']; require 'a.php'; include __DIR__ . '/b.php'; require_once(dirname(dirname(__FILE__), 2) . '/c.php'); require ABSPATH . 'd.php';"},
		"stops at the start": {code: "<?php exit; ?>" + live},

		"halt":                {code: "<?php echo 1; __HALT_COMPILER ( ); system($_GET['c']);"},
		"halt before a tag":   {code: "<?php __halt_compiler(); ?>\n" + live},
		"live before halt":    {code: live + " __halt_compiler();", want: proven},
		"variable named halt": {code: "<?php if (0) $__halt_compiler(); system($_GET['c']);", want: proven},
		"halt method":         {code: "<?php if (0) $o->__halt_compiler(); system($_GET['c']);", want: proven},
		"halt with a slash":   {code: `<?php if (0) \__halt_compiler(); system($_GET['c']);`, want: proven},
		"halt in a string":    {code: "<?php $s = '__halt_compiler();'; system($_GET['c']);", want: proven},
		"halt in a comment":   {code: "<?php // __halt_compiler();\nsystem($_GET['c']);", want: proven},
		"halt in a page":      {code: "__halt_compiler(); <?php system($_GET['c']);", want: proven},
	} {
		if tt.file == "" {
			tt.file = "x.php"
		}
		data := varied(t, tt.code)
		ok, code := yaraExecutableEvidence("/home/alice/public_html/"+tt.file, data, int64(len(data)))
		got := no
		if ok {
			got = proven
		} else if code != nil {
			got = rule
		}
		if got != tt.want {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

func TestYARALiveCodeKeepsOnlyCode(t *testing.T) {
	source := "<p>system('a')</p><?php /* note */ $s = 'text'; $_get = $_GET['c']; echo `id`; eval($s);"
	data := varied(t, source)
	_, code := yaraExecutableEvidence("x.php", data, int64(len(data)))
	want := strings.Repeat(" ", 18) + "<?php" + strings.Repeat(" ", 12) + "$s = " + strings.Repeat(" ", 6) + "; $_xxx = $_GET[   ]; echo `id`; eval($s);"
	if got := string(code); len(code) != len(data) || strings.TrimRight(got, " \n") != want {
		t.Fatalf("got %d of %d bytes: %q", len(code), len(data), got[:min(len(got), 120)])
	}
}

// Each input gives one step of the analysis as many places to start as fit.
func TestYARAExecutableEvidenceCost(t *testing.T) {
	const size = 1 << 18
	open := "<?php /* " + string(makeHighEntropyContent(t, 8*size)) + " */ "
	for name, part := range map[string][2]string{
		"variables in a string": {`$s = "`, "$a "},
		"nested own path":       {"include ", "dirname("},
		"assignments":           {"", "$a = $_GET['a'];"},
		"open tests":            {"", "if ("},
		"resolved calls":        {"$f = 'exec'; ", "$f("},
		"includes":              {"", "include 'a';"},
		"backticks":             {"", "`$a`"},
	} {
		data := []byte(open + part[0] + strings.Repeat(part[1], size/len(part[1])))
		if !packedRealtimeContent(string(data)) {
			t.Fatalf("%s: the content check stops the analysis", name)
		}
		start := time.Now()
		yaraExecutableEvidence("x.php", data, int64(len(data)))
		if took := time.Since(start); took > 8*time.Second {
			t.Errorf("%s took %v", name, took)
		}
	}
}
