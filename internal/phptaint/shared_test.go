package phptaint

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Content that reaches the sink of another body without being returned to it.
func TestContentSharedBetweenBodies(t *testing.T) {
	for name, tc := range map[string]struct{ src, source string }{
		"argument":               {`function run($x) { eval($x); } run(REMOTE);`, "$x"},
		"argument variable":      {`function run($x) { eval('?>' . $x); } $a = REMOTE; run($a);`, "$x"},
		"second argument":        {`function run($a, $x) { eval($x); } run(1, REMOTE);`, "$x"},
		"named argument":         {`function run($a = 1, $x = '') { eval($x); } run(x: REMOTE);`, "$x"},
		"unpacked argument":      {`function run($a, $x) { eval($x); } $args = [1, REMOTE]; run(...$args);`, "$x"},
		"after unpacking":        {`function run($a, $x) { eval($x); } run(...$none, ...[REMOTE]);`, "$x"},
		"variadic":               {`function run(...$x) { eval($x[1]); } run(1, REMOTE);`, "$x"},
		"named variadic":         {`function run(...$x) { eval($x['a']); } run(a: REMOTE);`, "$x"},
		"undeclared argument":    {`function run() { eval(func_get_args()[0]); } run(REMOTE);`, "$func_get_args()"},
		"undeclared by index":    {`function run() { $x = func_get_arg(0); eval($x); } run(REMOTE);`, "$x"},
		"nested calls":           {`function a($x) { b($x); } function b($y) { c('?>' . $y); } function c($z) { eval($z); } a(REMOTE);`, "$z"},
		"recursive":              {`function a($x, $n) { if ($n) { a($x, $n - 1); } else { eval($x); } } a(REMOTE, 3);`, "$x"},
		"through assignment":     {`function run($x) { eval($x); } run($a = REMOTE);`, "$x"},
		"argument in expression": {`function run($x) { eval($x); return 1; } if (!run(REMOTE)) { echo 1; }`, "$x"},
		"argument of argument":   {`function run($x) { eval($x); } function id($x) { return $x; } run(id(REMOTE));`, "$x"},
		"conditional duplicates": {`if ($a) { function run($x) { echo $x; } } else { function run($y) { eval($y); } } run(REMOTE);`, "$y"},
		"imported name":          {`namespace A; use function A\run as r; function run($x) { eval($x); } r(REMOTE);`, "$x"},
		"include":                {`function run($f, $x) { file_put_contents($f, $x); include $f; } run('/tmp/a.php', REMOTE);`, "$x"},
		"method argument":        {`class A { function run($x) { eval($x); } } $a = new A; $a->run(REMOTE);`, "$x"},
		"static method argument": {`class A { static function run($x) { eval($x); } } A::run(REMOTE);`, "$x"},
		"nullsafe argument":      {`class A { function run($x) { eval($x); } } function f($a) { $a?->run(REMOTE); }`, "$x"},
		"called in a closure":    {`function run($x) { eval($x); } add_action('init', function () { run(REMOTE); });`, "$x"},

		"constructor":           {`class A { function __construct($x) { eval($x); } } new A(REMOTE);`, "$x"},
		"inherited constructor": {`class A { function __construct($x) { eval($x); } } class B extends A {} new B(REMOTE);`, "$x"},
		"parent constructor":    {`class A { function __construct($x) { eval($x); } } class B extends A { function __construct($y) { parent::__construct($y); } } new B(REMOTE);`, "$x"},
		"trait constructor":     {`trait T { function __construct($x) { eval($x); } } class B { use T; } new B(REMOTE);`, "$x"},
		"anonymous class":       {`new class(REMOTE) { function __construct($x) { eval($x); } };`, "$x"},
		"named like the class":  {`class A { function A($x) { eval($x); } } new A(REMOTE);`, "$x"},
		"new self":              {`class A { function __construct($x) { eval($x); } static function make() { return new self(REMOTE); } }`, "$x"},

		"property":               {`class A { public $x; function load() { $this->x = REMOTE; } function run() { eval($this->x); } }`, "$this->x"},
		"property appended":      {`class A { public $x; function load() { $this->x .= REMOTE; } function run() { eval($this->x); } }`, "$this->x"},
		"property element":       {`class A { public $x; function load() { $this->x['a'] = REMOTE; } function run() { eval($this->x['b']); } }`, "$this->x"},
		"property from argument": {`class A { public $x; function __construct($x) { $this->x = $x; } function run() { eval($this->x); } } (new A(REMOTE))->run();`, "$this->x"},
		"property getter":        {`class A { public $x; function load() { $this->x = REMOTE; } function get() { return $this->x; } } $a = new A; $a->load(); eval($a->get());`, "get"},
		"property in list":       {`class A { public $x; function load() { [$this->x] = [REMOTE]; } function run() { eval($this->x); } }`, "$this->x"},
		"property in foreach":    {`class A { public $x; function load() { foreach ([REMOTE] as $this->x) {} } function run() { eval($this->x); } }`, "$this->x"},
		"property iterated":      {`class A { public $x; function load() { $this->x[] = REMOTE; } function run() { foreach ($this->x as $y) { eval($y); } } }`, "$y"},
		"property reference":     {`class A { public $x; function load() { $r = &$this->x; $r = REMOTE; } function run() { eval($this->x); } }`, "$this->x"},
		"property of a parent":   {`class A { public $x; function load() { $this->x = REMOTE; } } class B extends A { function run() { eval($this->x); } }`, "$this->x"},
		"property of a child":    {`class A { function run() { eval($this->x); } } class B extends A { public $x; function load() { $this->x = REMOTE; } }`, "$this->x"},
		"property of a trait":    {`trait T { function load() { $this->x = REMOTE; } } class B { use T; public $x; function run() { eval($this->x); } }`, "$this->x"},
		"traits side by side":    {`trait T { function load() { $this->x = REMOTE; } } trait U { function run() { eval($this->x); } } class B { use T, U; public $x; }`, "$this->x"},
		"property in a closure":  {`class A { public $x; function load() { $f = function () { $this->x = REMOTE; }; $f(); } function run() { eval($this->x); } }`, "$this->x"},
		"nested property":        {`class A { function load() { $this->a->x = REMOTE; } function run() { eval($this->a->x); } }`, "$this->a->x"},
		"set from outside":       {`class A { public $x; function run() { eval($this->x); } } $a = new A; $a->x = REMOTE; $a->run();`, "$this->x"},
		"read from outside":      {`class A { public $x; function load() { $this->x = REMOTE; } } $a = new A; $a->load(); eval($a->x);`, "$a->x"},
		"object handed over":     {`function load($o) { $o->x = REMOTE; } function run($o) { eval($o->x); } $o = new stdClass; load($o); run($o);`, "$o->x"},
		"computed name":          {`class A { public $x; function load($n) { $this->$n = REMOTE; } function run() { eval($this->x); } }`, "$this->x"},
		"spliced name":           {`class A { public $x; function load() { $this->{'x' . ''} = REMOTE; } function run() { eval($this->x); } }`, "$this->x"},
		"read by computed name":  {`class A { public $x; function load() { $this->x = REMOTE; } function run($n) { eval($this->$n); } }`, "$this"},
		"same name elsewhere":    {`class A { public $x; function load() { $this->x = REMOTE; } } class B { public $x; } class C extends A { function run() { eval($this->x); } }`, "$this->x"},
		"declared twice":         {`if ($a) { class A { public $x; function load() { $this->x = REMOTE; } } } else { class A { public $x; } } $a = new A; $a->load(); eval($a->x);`, "$a->x"},

		"global":                  {`function load() { global $x; $x = REMOTE; } function run() { global $x; eval($x); } load(); run();`, "$x"},
		"global at the top":       {`function load() { global $x; $x = REMOTE; } load(); eval($x);`, "$x"},
		"global from the top":     {`$x = REMOTE; function run() { global $x; eval($x); } run();`, "$x"},
		"global in a method":      {`class A { function load() { global $x; $x = REMOTE; } function run() { global $x; eval($x); } }`, "$x"},
		"global getter":           {`function load() { global $x; $x = REMOTE; } function get() { global $x; return $x; } load(); eval(get());`, "get"},
		"GLOBALS":                 {`function load() { $GLOBALS['x'] = REMOTE; } function run() { eval($GLOBALS['x']); }`, "$GLOBALS[x]"},
		"GLOBALS to global":       {`function load() { $GLOBALS["x"] = REMOTE; } function run() { global $x; eval($x); }`, "$x"},
		"global to GLOBALS":       {`function load() { global $x; $x = REMOTE; } function run() { eval($GLOBALS['x']); }`, "$GLOBALS[x]"},
		"GLOBALS to the top":      {`function load() { $GLOBALS['x'] = REMOTE; } load(); eval($x);`, "$x"},
		"top to GLOBALS":          {`$x = REMOTE; function run() { eval($GLOBALS['x']); }`, "$GLOBALS[x]"},
		"GLOBALS element":         {`function load() { $GLOBALS['x']['a'] = REMOTE; } function run() { eval($GLOBALS['x']['b']); }`, "$GLOBALS[x]"},
		"GLOBALS property":        {`function load() { $GLOBALS['o']->x = REMOTE; } function run() { eval($GLOBALS['o']->x); }`, "$GLOBALS[o]->x"},
		"GLOBALS key computed":    {`function load($k) { $GLOBALS[$k] = REMOTE; } function run() { eval($GLOBALS['x']); }`, "$GLOBALS[x]"},
		"GLOBALS spliced key":     {`function load() { $GLOBALS['x' . 'y'] = REMOTE; } function run() { global $xy; eval($xy); }`, "$xy"},
		"GLOBALS read by any key": {`function load() { $GLOBALS['x'] = REMOTE; } function run($k) { eval($GLOBALS[$k]); }`, "$GLOBALS[]"},
		"GLOBALS in a string":     {`function load() { $GLOBALS['x'] = REMOTE; } function run() { eval("?>$GLOBALS[x]"); }`, "$GLOBALS[x]"},
		"GLOBALS in braces":       {`function load() { $GLOBALS['x'] = REMOTE; } function run() { eval("?>{$GLOBALS['x']}"); }`, "$GLOBALS[x]"},
		"GLOBALS iterated":        {`function load() { $GLOBALS['x'] = REMOTE; } function run() { foreach ($GLOBALS as $y) { eval($y); } }`, "$y"},
		"GLOBALS in one body":     {`$GLOBALS['x'] = REMOTE; eval($GLOBALS[$k]);`, "$GLOBALS[]"},
		"session":                 {`function load() { $_SESSION['x'] = REMOTE; } function run() { eval($_SESSION['x']); }`, "$_SESSION[x]"},
		"all of them":             {`class A { public $x; function load() { $this->set(REMOTE); } function set($y) { $this->x = $y; } function push() { global $z; $z = $this->x; } } function run() { global $z; go($z); } function go($v) { eval($v); }`, "$v"},
		"generator": {`class A { public $x; function load() { $this->x = REMOTE; } function each() { yield $this->x; } } foreach ((new A)->each() as $y) { eval($y); }`,
			"$y"},
		"sent to a generator": {`function g() { $x = yield 1; eval($x); } function push($g, $y) { $g->send($y); } push(g(), REMOTE);`, "$x"},
	} {
		t.Run(name, func(t *testing.T) {
			for fetch, want := range map[string]Result{
				`curl_exec($c)`:                {Confidence: ConfidenceHigh, Basis: BasisAlwaysRemote},
				`base64_decode(curl_exec($c))`: {Confidence: ConfidenceCertain, Basis: BasisAlwaysRemote},
				`file_get_contents($p)`:        {Confidence: ConfidenceLow, Basis: BasisUnresolved},
			} {
				r := Analyze(context.Background(), []byte("<?php "+strings.ReplaceAll(tc.src, "REMOTE", fetch)))
				if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Source != tc.source ||
					r.Results[0].Confidence != want.Confidence || r.Results[0].Basis != want.Basis {
					t.Errorf("%s: got %+v, want one %v %v flow from %s", fetch, r, want.Confidence, want.Basis, tc.source)
				}
			}
		})
	}
}

func TestSuperglobalKeySpelling(t *testing.T) {
	for _, tc := range []struct {
		write, read string
		same        bool
	}{
		{`0x1`, `1`, true}, {`01`, `1`, true}, {`0b1`, `1`, true}, {`0o1`, `1`, true}, {`1_0`, `10`, true}, {`1`, `0x01`, true},
		{`'1'`, `1`, true}, {`"\x78"`, `'x'`, true}, {`-1`, `'-1'`, true}, {`1.5`, `1`, true}, {`true`, `1`, true},
		{`9223372036854775808`, `9223372036854775807`, true}, {`'a->b'`, `'a->b'`, true},
		{`1`, `2`, false}, {`1`, `10`, false}, {`'x'`, `'y'`, false}, {`'01'`, `1`, false},
	} {
		for _, format := range []string{
			`$_SESSION[%s] = curl_exec($c); eval($_SESSION[%s]);`,
			`function a() { $_SESSION[%s] = curl_exec($c); } function b() { eval($_SESSION[%s]); }`,
		} {
			src := fmt.Sprintf(format, tc.write, tc.read)
			r := Analyze(context.Background(), []byte("<?php "+src))
			if r.Status != StatusAnalyzed || (len(r.Results) == 1) != tc.same {
				t.Errorf("%s: got %+v, want a flow: %t", src, r, tc.same)
			}
		}
	}
	// Quoted text does not turn a leading zero into a number.
	r := Analyze(context.Background(), []byte(`<?php $_SESSION['01'] = curl_exec($c); eval("$_SESSION[01]");`))
	if len(r.Results) != 1 {
		t.Errorf("key in quoted text: got %+v", r)
	}
}

// A superglobal read back in the body that filled it keeps the full grade, for
// every spelling of the key. Only the include of a local file name is Low.
func TestSuperglobalInOneBody(t *testing.T) {
	keys := map[string]struct{ write, read string }{
		"joined key":           {`$_SESSION['x'] = REMOTE;`, `$_SESSION['x'.'']`},
		"constant key":         {`$_SESSION['x'] = REMOTE;`, `$_SESSION[K]`},
		"variable key":         {`$_SESSION['x'] = REMOTE;`, `$_SESSION[$k]`},
		"GLOBALS key":          {`$GLOBALS['x'] = REMOTE;`, `$GLOBALS[$k]`},
		"last entry":           {`$_SESSION['x'] = REMOTE;`, `end($_SESSION)`},
		"iterated":             {`$_SESSION['x'] = REMOTE; foreach ($_SESSION as $v) {}`, `$v`},
		"listed":               {`$_SESSION['x'] = REMOTE; ['x' => $v] = $_SESSION;`, `$v`},
		"appended to":          {`$_SESSION['x'] = REMOTE;`, `$_SESSION[$k] .= ''`},
		"unknown, appended to": {`$_SESSION[$k] = REMOTE;`, `$_SESSION['x'] .= ''`},
		"list target":          {`[$_SESSION['x']] = [REMOTE];`, `$_SESSION[$k]`},
		"loop target":          {`foreach ([REMOTE] as $_SESSION['x']) {}`, `$_SESSION[$k]`},
		"written by reference": {`foreach ($_SESSION as &$v) { $v = REMOTE; }`, `$_SESSION['x']`},
		"global variable":      {`$x = REMOTE;`, `$GLOBALS['x']`},
		"any global variable":  {`$x = REMOTE;`, `$GLOBALS[$k]`},
		"GLOBALS to variable":  {`$GLOBALS['x'] = REMOTE;`, `$x`},
		"GLOBALS by any key":   {`$GLOBALS[$k] = REMOTE;`, `$x`},
		"property":             {`$_SESSION['o']->x = REMOTE;`, `$_SESSION[$k]->x`},
		"property, unknown":    {`$_SESSION[$k]->x = REMOTE;`, `$_SESSION['o']->x`},
		"property iterated":    {`$_SESSION[$k]->x = REMOTE; foreach ($_SESSION['o'] as $v) {}`, `$v`},
	}
	for name, tc := range keys {
		for _, body := range []string{"%s", "function f($p, $c, $k) { global $x; %s }"} {
			for fetch, want := range map[string]Confidence{
				`curl_exec($c)`: ConfidenceHigh, `file_get_contents($p)`: ConfidenceLow,
				`base64_decode(file_get_contents($p))`: ConfidenceCertain,
			} {
				for _, sink := range []string{"eval(%s);", "include %s;"} {
					src := "<?php " + fmt.Sprintf(body, strings.ReplaceAll(tc.write, "REMOTE", fetch)+" "+fmt.Sprintf(sink, tc.read))
					r := Analyze(context.Background(), []byte(src))
					if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Confidence != want || len(r.PrecisionLoss) != 0 {
						t.Errorf("%s: %s\ngot %+v, want one %v flow", name, src, r, want)
					}
				}
			}
		}
	}
	src := `<?php $_SESSION['x'] = file_get_contents($p); eval(base64_decode($_SESSION[$k]));`
	if r := Analyze(context.Background(), []byte(src)); len(r.Results) != 1 || r.Results[0].Confidence != ConfidenceCertain {
		t.Errorf("decoded at the sink: got %+v", r)
	}
}

func TestSuperglobalAliases(t *testing.T) {
	for _, src := range []string{
		`$_SESSION = &$x; $_SESSION['a'] = REMOTE; eval($x['a']);`,
		`$_SESSION = &$x['s']; $_SESSION['a'] = REMOTE; eval($x['s']['a']);`,
		`$_POST = &$_SESSION; $_POST['a'] = REMOTE; eval($_SESSION['a']);`,
		`$_POST = &$_SESSION; $_SESSION['a'] = REMOTE; eval($_POST['a']);`,
		`$x = &$_SESSION; $_SESSION['a'] = REMOTE; eval($x['a']);`,
		`$x = &$_SESSION; $x['a'] = REMOTE; eval($_SESSION['a']);`,
		`$_SESSION[$k] = &$x; $_SESSION['a'] = REMOTE; eval($x);`,
		`foreach ($x as &$_SESSION[$k]) { $_SESSION['a'] = REMOTE; } eval($x[0]);`,
		`$g = &$GLOBALS; $g['x'] = REMOTE; eval($GLOBALS['x']);`,
		`$GLOBALS['GLOBALS']['x'] = REMOTE; eval($GLOBALS['x']);`,
		`$GLOBALS['x'] = REMOTE; eval($GLOBALS['GLOBALS']['x']);`,
		`$GLOBALS['GLOBALS']['x'] = REMOTE; eval($GLOBALS[('GLOBALS')]['GLOBALS']['x']['y']);`,
		`$GLOBALS['GLOBALS'][$k] = REMOTE; eval($GLOBALS['x']);`,
		`$GLOBALS[$k]['x'] = REMOTE; eval($GLOBALS['x']);`,
		`$GLOBALS['x'] = REMOTE; eval($GLOBALS[$k]['x']);`,
		`$GLOBALS['_SESSION']['x'] = REMOTE; eval($_SESSION['x']);`,
		`$_SESSION['x'] = REMOTE; eval($GLOBALS['_SESSION']['x']);`,
		`$GLOBALS['GLOBALS']['o']->x = REMOTE; eval($GLOBALS['o']->x);`,
		`$_SESSION[$k] = REMOTE; foreach ($_SESSION['g'] as $v) {} eval($v);`,
		`$_SESSION['g'] = g(); function g() { yield 1; return REMOTE; } eval($_SESSION[$k]->getReturn());`,
		`$GLOBALS[$k]['x'] = REMOTE; eval($_SESSION['x']);`,
		`$GLOBALS[$k] = REMOTE; eval($_SESSION[1]);`,
		`$GLOBALS['GLOBALS'][$k]['x'] = REMOTE; eval($_SESSION['x']);`,
		`$_SESSION['x'] = REMOTE; eval($GLOBALS[$k]['x']);`,
		`$_SESSION[$i] = REMOTE; eval($GLOBALS[$k]['x']);`,
		`foreach ($GLOBALS as &$g) { $g['x'] = REMOTE; } eval($_SESSION['x']);`,
		`$_SESSION['x'] = REMOTE; foreach ($GLOBALS as $g) { eval($g['x']); }`,
		`$GLOBALS[$k]['o']->x = REMOTE; eval($_SESSION['o']->x);`,
		`$_SESSION['o']->x = REMOTE; eval($GLOBALS[$k]['o']->x);`,
		`$GLOBALS[$k]['o']->x = REMOTE; foreach ($_SESSION['m'] as $m) { eval($m); }`,
		`$_SESSION['o']->x = REMOTE; foreach ($GLOBALS[$k] as $m) { eval($m); }`,
		`$GLOBALS['o']->x = REMOTE; eval($GLOBALS[$k]->x);`,
		`foreach ($GLOBALS as $g) { $g->y = 1; } $GLOBALS[$k]->x->y = REMOTE; [$a] = $_SESSION['m']; eval($a);`,
		`$GLOBALS['_' . $k]['x'] = REMOTE; eval($_SESSION['x']);`,
		`$GLOBALS["_SES$k"]['x'] = REMOTE; eval($_SESSION['x']);`,
		`$GLOBALS[$k . 'SION']['x'] = REMOTE; eval($_SESSION['x']);`,
		`$GLOBALS["\x5f$k"]['x'] = REMOTE; eval($_SESSION['x']);`,
		`$GLOBALS['GLO' . $k]['x'] = REMOTE; eval($GLOBALS['x']);`,
		`$GLOBALS['cache_' . $i] = REMOTE; eval($GLOBALS['cache_1']);`,
		`$GLOBALS['cache_1'] = REMOTE; eval($GLOBALS["cache_$i"]);`,
		`$GLOBALS["cache_$i"] = REMOTE; eval($GLOBALS[$k]);`,
		`$GLOBALS[$k] = REMOTE; eval($GLOBALS["cache_$i"]);`,
		`$GLOBALS[] = REMOTE; eval($GLOBALS[0]);`,
	} {
		for fetch, want := range map[string]Confidence{`curl_exec($c)`: ConfidenceHigh, `base64_decode(file_get_contents($p))`: ConfidenceCertain} {
			code := strings.ReplaceAll(src, "REMOTE", fetch)
			r := Analyze(context.Background(), []byte("<?php "+code))
			if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Confidence != want {
				t.Errorf("%s: got %+v, want one %v flow", code, r, want)
			}
		}
	}
	for _, src := range []string{
		`function a() { $GLOBALS['GLOBALS']['x'] = curl_exec($c); } function b() { global $x; eval($x); }`,
		`function a() { $GLOBALS['_SESSION']['x'] = curl_exec($c); } function b() { eval($_SESSION['x']); }`,
		`function a($k) { $GLOBALS[$k]['x'] = curl_exec($c); } function b() { eval($_SESSION['x']); }`,
		`function a($k) { $GLOBALS[$k]['x'] = curl_exec($c); } function b($i) { eval($_SESSION[$i]); }`,
		`function a() { $_SESSION['x'] = curl_exec($c); } function b($k) { eval($GLOBALS[$k]['x']); }`,
		`function a($i) { $_SESSION[$i] = curl_exec($c); } function b($k) { eval($GLOBALS[$k]['x']); }`,
		`function a($i) { $GLOBALS["cache_$i"] = curl_exec($c); } function b() { global $cache_1; eval($cache_1); }`,
		`function a() { global $cache_1; $cache_1 = curl_exec($c); } function b($i) { eval($GLOBALS["cache_$i"]); }`,
		`function a($i) { $GLOBALS["cache_$i"] = curl_exec($c); } function b($k) { eval($GLOBALS[$k]); }`,
		`function a() { global $x; $_SESSION = &$x; } function b() { $_SESSION['a'] = curl_exec($c); } function c() { global $x; eval($x['a']); }`,
	} {
		if r := Analyze(context.Background(), []byte("<?php "+src)); r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Confidence != ConfidenceHigh {
			t.Errorf("%s: got %+v, want one high flow", src, r)
		}
	}
	for _, src := range []string{
		`$GLOBALS['GLOBALS']['x'] = curl_exec($c); eval($GLOBALS['y']);`,
		`$GLOBALS['_SESSION']['x'] = curl_exec($c); eval($_SESSION['y']); eval($GLOBALS['x']);`,
		`$x = &$_SESSION['a']; $_SESSION['b'] = curl_exec($c); eval($x);`,
		`$GLOBALS['x']['a'] = curl_exec($c); eval($_SESSION['a']); eval($_SESSION[$k]);`,
		`$_SESSION['a'] = curl_exec($c); eval($GLOBALS['x']['a']); eval($_COOKIE[$k]);`,
		`function a() { $GLOBALS['x'] = curl_exec($c); } function b($k) { eval($_SESSION[$k]); }`,
		`function a($k) { $_SESSION[$k] = curl_exec($c); } function b() { eval($GLOBALS['x']); eval($_COOKIE['x']); }`,
		`function a($k) { $GLOBALS[$k] = 'x'; $_SESSION['a'] = curl_exec($c); } function b() { eval($_COOKIE['a']); eval($GLOBALS['a']); }`,
		`$GLOBALS['api']->response = json_decode(curl_exec($c)); foreach ($_SESSION['modules'] as $m) { include $m; }`,
		`$GLOBALS['api']->response = curl_exec($c); [$a, $b] = $_SESSION['modules']; include $a;`,
		`$_SESSION['user']->last = curl_exec($c); foreach ($GLOBALS['files'] as $f) { include $f; }`,
		`$GLOBALS['x']->r = file_get_contents('http://192.0.2.1/'); foreach ($_SERVER['argv'] as $a) { require $a; }`,
		`$GLOBALS['conf']->file = base64_decode(file_get_contents($p)); include $_SESSION['tpl']->file;`,
		`$GLOBALS["cache_$id"] = curl_exec($c); require $_SERVER['DOCUMENT_ROOT'].'/footer.php';`,
		`$GLOBALS['cache_'.$id] = json_decode(curl_exec($c), true); require $_SERVER['DOCUMENT_ROOT'].'/footer.php';`,
		`$GLOBALS[$id.'_cache'] = curl_exec($c); require $_SERVER['DOCUMENT_ROOT'].'/footer.php';`,
		`function load($id) { $GLOBALS['cache_'.$id] = curl_exec($c); } function foot() { include $_SERVER['DOCUMENT_ROOT'].'/footer.php'; }`,
		`$_SESSION['token'] = json_decode(curl_exec($c), true); $lang = $GLOBALS['lang_'.$l]; include 'lang/'.$lang.'.php';`,
		`$GLOBALS[] = curl_exec($c); include $_SERVER['DOCUMENT_ROOT'].'/a.php';`,
		`$GLOBALS["cache_$i"]->x = curl_exec($c); foreach ($_SESSION['m'] as $m) { include $m; }`,
	} {
		if r := Analyze(context.Background(), []byte("<?php "+src)); r.Status != StatusAnalyzed || len(r.Results) != 0 {
			t.Errorf("%s: got %+v, want no flow", src, r)
		}
	}
}

func TestPromotedProperties(t *testing.T) {
	for src, want := range map[string]int{
		`final class A { function __construct(protected readonly string $x) {} function run() { eval($this->x); } } (new A(REMOTE))->run();`:                                           1,
		`class A { function __construct(public $x) {} } $a = new A(REMOTE); eval($a->x);`:                                                                                              1,
		`class A { function __construct(private $a, private string $x = '') {} function run() { eval($this->x); } } new A(x: REMOTE);`:                                                 1,
		`class A { function __construct(public $x) {} } class B extends A { function run() { eval($this->x); } } new B(REMOTE);`:                                                       1,
		`trait T { function __construct(readonly array $x) {} } class B { use T; function run() { eval($this->x[0]); } } new B([REMOTE]);`:                                             1,
		`class A { function __construct(public $x) {} function run() { eval($this->x); } } class B extends A { function __construct($y) { parent::__construct($y); } } new B(REMOTE);`: 1,
		`new class(REMOTE) { function __construct(private $x) { $this->run(); } function run() { eval($this->x); } };`:                                                                 1,
		`class A { function __construct(public &$x) { $x = REMOTE; } function run() { eval($this->x); } } new A($y);`:                                                                  1,
		`class A { function __construct(public $x, public $y) {} function run() { eval($this->y); } } new A(REMOTE, '1;');`:                                                            0,
		`class A { public $x; function __construct($x) {} function run() { eval($this->x); } } new A(REMOTE);`:                                                                         0,
		`class A { function __construct(public $x) { $x = REMOTE; } function run() { eval($this->x); } } new A('1;');`:                                                                 0,
		`class A { function __construct(public $x) {} } class B { public $x; function run() { eval($this->x); } } new A(REMOTE);`:                                                      0,
	} {
		for _, fetch := range []string{`curl_exec($c)`, `file_get_contents($p)`} {
			code := strings.ReplaceAll(src, "REMOTE", fetch)
			r := Analyze(context.Background(), []byte("<?php "+code))
			if r.Status != StatusAnalyzed || len(r.Results) != want || want == 0 && len(r.PrecisionLoss) != 0 {
				t.Errorf("%s: got %+v, want %d flows", code, r, want)
			}
		}
	}
}

// Code that shares content between bodies without running any of it.
func TestContentSharedWithoutRunning(t *testing.T) {
	for name, src := range map[string]string{
		"other parameter":         `function run($a, $x) { eval($x); } run(REMOTE, '1;');`,
		"other named parameter":   `function run($a = 1, $x = 2) { eval($x); } run(a: REMOTE);`,
		"other function":          `function show($x) { echo $x; } function run($x) { eval($x); } show(REMOTE); run('1;');`,
		"other caller's argument": `function id($x) { return $x; } $a = id(REMOTE); eval(id('1;'));`,
		"stored by the callee":    `function log_it($x) { $x = trim($x); return 1; } log_it(REMOTE); eval('1;');`,
		"overlong call":           `function run($x) { eval($x); } run('1;', REMOTE);`,
		"other property":          `class A { public $body, $file; function load() { $this->body = REMOTE; } function run() { include $this->file; } }`,
		"unrelated class":         `class A { public $x; function load() { $this->x = REMOTE; } } class B { public $x; function run() { eval($this->x); } }`,
		"sibling class":           `abstract class P {} class A extends P { public $x; function load() { $this->x = REMOTE; } } class B extends P { public $x; function run() { eval($this->x); } }`,
		"known other object":      `class A { public $x; function run() { eval($this->x); } } $r = new Response; $r->x = REMOTE;`,
		"two new objects":         `class A { public $x; } class B { public $x; } $a = new A; $b = new B; $a->x = REMOTE; eval($b->x);`,
		"whole object":            `class A { public $x, $y; function load() { $this->x = REMOTE; } function run() { eval($this->y); } }`,
		"other global":            `function load() { global $x, $y; $x = REMOTE; } function run() { global $y; eval($y); }`,
		"local of the same name":  `function load() { $x = REMOTE; } function run() { global $x; eval($x); }`,
		"top local":               `function load() { global $y; $x = REMOTE; } $x = '1;'; eval($x);`,
		"other GLOBALS entry":     `function load() { $GLOBALS['x'] = REMOTE; } function run() { include $GLOBALS['y']; }`,
		"entries in one body":     `$GLOBALS['x'] = REMOTE; include $GLOBALS['y'];`,
		"other superglobal":       `function load() { $_SESSION['x'] = REMOTE; } function run() { eval($_ENV['x']); }`,
		"compared argument":       `function run($type) { $code = ''; if ($type === 'a' || $type === 'b') { $code .= "f('$type');"; } eval($code); } run(REMOTE);`,
		"only a choice":           `class A { public $x; function load() { $this->x = REMOTE; } function run() { include $this->x ? 'a.php' : 'b.php'; } }`,
	} {
		t.Run(name, func(t *testing.T) {
			for _, fetch := range []string{`curl_exec($c)`, `file_get_contents($p)`} {
				r := Analyze(context.Background(), []byte("<?php "+strings.ReplaceAll(src, "REMOTE", fetch)))
				if r.Status != StatusAnalyzed || len(r.Results) != 0 || len(r.PrecisionLoss) != 0 {
					t.Errorf("%s: got %+v", fetch, r)
				}
			}
		})
	}
}

func TestContentInUnknownPropertyIsRecorded(t *testing.T) {
	for src, want := range map[string]bool{
		`function load($o, $n) { $o->$n = curl_exec($c); } function run($o) { eval($o->x); }`: true,
		`function load($o, $n) { $o->$n = 'a'; curl_exec($c); } eval('1;');`:                  false,
	} {
		r := Analyze(context.Background(), []byte("<?php "+src))
		if r.Status != StatusAnalyzed || slices.Contains(r.PrecisionLoss, "computed-property") != want {
			t.Errorf("%s: got %+v, want loss %t", src, r, want)
		}
	}
}

// The compiled solver and the direct evaluation must agree on what a body
// passes on, or a file could be built to use whichever sees less.
func TestSharedSolversAgree(t *testing.T) {
	for _, src := range []string{
		`function run($x) { eval($x); } $z = 'a' . run(base64_decode($a = curl_exec($c)), $b, !$a);`,
		`class A { function load($n) { $this->x = curl_exec($c); $this->$n = $this->x; f(...$this->x); } } function f($x) { eval($x); }`,
	} {
		root, status, _ := parseSource([]byte("<?php " + src))
		if status != StatusAnalyzed {
			t.Fatalf("%s: status %v", src, status)
		}
		all := collectScope(root)
		p := filePaths{root: root, tree: all.declarationTree(), calls: newResolvedCallIndex(all)}
		flow, err := p.shareContent(context.Background(), all)
		if err != nil || flow == nil || len(flow.scopes) == 0 {
			t.Fatalf("%s: flow = %+v, err = %v", src, flow, err)
		}
		for i := range flow.values {
			flow.values[i] = setOf(directGrade(ConfidenceLow, BasisUnresolved))
		}
		for _, scope := range flow.scopes {
			tables := summaryTables{flow: flow}
			got, want := fallbackScope(scope.facts, tables), solveLocals(scope.facts, tables)
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("%s:\nfallback = %v\n  solver = %v", src, got, want)
			}
		}
	}
}

func TestSharedWorkIsBounded(t *testing.T) {
	limit := maxSharedWork
	if testing.CoverMode() != "" {
		limit /= 4
	}
	flow := &sharedFlow{work: limit - 1}
	if !flow.charge(&scopeFacts{}) || flow.exhausted || flow.work != limit {
		t.Fatalf("work at the limit: work=%d, exhausted=%t", flow.work, flow.exhausted)
	}
	if flow.charge(&scopeFacts{}) || !flow.exhausted {
		t.Error("work past the limit was accepted")
	}
	if r := incomplete(errSharedLimit); r.Status != StatusResourceLimit || r.Reason != "shared-content-limit" {
		t.Errorf("report = %+v", r)
	}
}

// Files built to make the cells settle slowly must still end quickly, with
// the flow found or the limit reported.
func TestHostileSharedContentStaysCheap(t *testing.T) {
	const n = 900
	var calls, getters, fields, classes, objects, entries strings.Builder
	for i := range n {
		fmt.Fprintf(&calls, "function f%d($x) { f%d($x); }\n", i, i+1)
		fmt.Fprintf(&getters, "function g%d() { return $this->p%d; } function m%d() { $this->p%d = $this->g%d(); }\n", i, i, i, i+1, i)
		fmt.Fprintf(&fields, "function h%d() { $this->p%d = $this->p%d; }\n", i, i, i+1)
		fmt.Fprintf(&classes, "class C%d extends C%d { function r%d() { eval($this->x); } }\n", i+1, i, i)
		fmt.Fprintf(&objects, "function o%d($o) { $o->a%d = $o->a%d; $o->b%d = $this->a%d; }\n", i, i, i+1, i, i)
		fmt.Fprintf(&entries, "function e%d() { $GLOBALS['e%d'] = $GLOBALS['e%d']; global $e%d; $e%d = $GLOBALS[$k]; }\n", i, i, i+1, i, i)
	}
	for name, src := range map[string]string{
		"call chain":     calls.String() + fmt.Sprintf("function f%d($x) { eval($x); } f0(curl_exec($c));", n),
		"getter chain":   "class A { function load() { $this->p0 = curl_exec($c); }\n" + getters.String() + fmt.Sprintf("function run() { eval($this->p%d); } }", n),
		"property chain": fmt.Sprintf("class A { function load() { $this->p%d = curl_exec($c); }\n", n) + fields.String() + "function run() { eval($this->p0); } }",
		"class chain":    "class C0 { function load() { $this->x = curl_exec($c); } }\n" + classes.String(),
		"unknown object": objects.String() + fmt.Sprintf("function load($o) { $o->a%d = curl_exec($c); } function run($o) { eval($o->a0); }", n),
		"entry chain":    entries.String() + fmt.Sprintf("function load() { $GLOBALS['e%d'] = curl_exec($c); } function run() { eval($GLOBALS['e0']); }", n),
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			r := Analyze(context.Background(), []byte("<?php "+src))
			if r.Status != StatusAnalyzed || len(r.Results) == 0 {
				t.Errorf("status %v (%s), %d results", r.Status, r.Reason, len(r.Results))
			}
			took := time.Since(start)
			t.Log(took)
			if took > 20*time.Second {
				t.Errorf("took %v", took)
			}
		})
	}
}

// Two bodies that keep waking each other run into the limit. That is reported,
// and must not hide a flow that needs none of it.
func TestSharedLimitKeepsOtherFlows(t *testing.T) {
	const n = 1000
	var odd, even strings.Builder
	for i := range n {
		fmt.Fprintf(&odd, "$this->p%d = $this->p%d;", 2*i+1, 2*i)
		fmt.Fprintf(&even, "$this->p%d = $this->p%d;", 2*i+2, 2*i+1)
	}
	src := "<?php class A { function load() { $this->p0 = curl_exec($c); } function a() { " + odd.String() +
		" } function b() { " + even.String() + fmt.Sprintf(" } function run() { eval($this->p%d); } }", 2*n)
	r := Analyze(context.Background(), []byte(src))
	if r.Status != StatusResourceLimit || !strings.Contains(r.Reason, errSharedLimit.Error()) {
		t.Errorf("got %+v, want the limit", r)
	}
	r = Analyze(context.Background(), []byte(src+" $x = curl_exec($c); eval($x);"))
	if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Source != "$x" ||
		!slices.Contains(r.PrecisionLoss, errSharedLimit.Error()) {
		t.Errorf("got %+v, want the direct flow and the limit", r)
	}
}
