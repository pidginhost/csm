package phptaint

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// requireHelperFlow analyzes src with URL replaced by a remote address. An @
// marks the call that must be named as the one that made the path remote.
func requireHelperFlow(t *testing.T, conf Confidence, cases map[string]string) {
	t.Helper()
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			src = "<?php " + strings.ReplaceAll(src, "URL", testURL)
			at := strings.Index(src, "@")
			if at < 0 {
				t.Fatal("no resolving call marked")
			}
			src = src[:at] + src[at+1:]
			got := analyzedFlow(t, src)
			if got.Confidence != conf || got.Basis != BasisCallArgument || got.ResolutionOffset != at {
				t.Errorf("%s\ngot %v %s at %d, want %v at %d", src, got.Confidence, got.Basis, got.ResolutionOffset, conf, at)
			}
		})
	}
}

// requireHelperLow wants every flow in src to stay at today's grade.
func requireHelperLow(t *testing.T, cases map[string]string) {
	t.Helper()
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			src = "<?php " + strings.ReplaceAll(src, "URL", testURL)
			report := Analyze(context.Background(), []byte(src))
			if report.Status != StatusAnalyzed || len(report.Results) == 0 {
				t.Fatalf("%s\nstatus=%v %s results=%v, want a Low flow", src, report.Status, report.Reason, report.Results)
			}
			for _, r := range report.Results {
				if r.Confidence != ConfidenceLow || r.Basis != BasisUnresolved || r.ResolutionOffset != -1 {
					t.Errorf("%s\ngot %+v, want Low", src, r)
				}
			}
		})
	}
}

const getHelper = "function get($u) { return file_get_contents($u); } "

func TestHelperReturnsFetch(t *testing.T) {
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"function":            getHelper + "eval(@get('URL'));",
		"declared later":      "eval(@get('URL')); " + getHelper,
		"derived path":        "function get($u) { return file_get_contents(dirname($u).'/x'); } eval(@get('URL'));",
		"through a variable":  getHelper + "$u='URL'; $c=@get($u); eval($c);",
		"locals in helper":    "function get($u) { $x=$u; $c=file_get_contents($x); $d=$c; return $d; } eval(@get('URL'));",
		"stream":              "function get($u) { $h=fopen($u,'r'); return stream_get_contents($h); } eval(@get('URL'));",
		"method":              "class C { function get($u) { return file_get_contents($u); } } $c=new C; eval($c->x(1).@$c->get('URL'));",
		"nullsafe":            "class C { function get($u) { return file_get_contents($u); } } eval(@$c?->get('URL'));",
		"static":              "class C { static function get($u) { return file_get_contents($u); } } eval(@C::get('URL'));",
		"self":                "class C { static function get($u) { return file_get_contents($u); } function f() { eval(@self::get('URL')); } }",
		"inherited":           "class C { static function get($u) { return file_get_contents($u); } } class D extends C {} eval(@D::get('URL'));",
		"parent":              "class C { function get($u) { return file_get_contents($u); } } class D extends C { function f() { eval(@parent::get('URL')); } }",
		"trait":               "trait T { static function get($u) { return file_get_contents($u); } } class D { use T; } eval(@D::get('URL'));",
		"split address":       "function get($h,$p) { return file_get_contents($h.$p); } eval(@get('ht','tp://e.test/x'));",
		"scheme in helper":    "function get($h) { return file_get_contents('ht'.$h); } eval(@get('tp://e.test/x'));",
		"request":             getHelper + "eval(@get($_GET['u']));",
		"request after empty": "function get($d,$n) { return file_get_contents($d.$n); } eval(@get('',$_GET['u']));",
		"array element":       "function get($o) { return file_get_contents($o['url']); } eval(@get(['url'=>'URL','t'=>'/x']));",
		"array of all":        "function get($o) { foreach($o as $u) return file_get_contents($u); } eval(@get(['/x','URL']));",
		"constant argument":   "const U='URL'; " + getHelper + "eval(@get(U));",
		"include written":     getHelper + "file_put_contents('/tmp/x',@get('URL')); include '/tmp/x';",
		"called in a closure": getHelper + "eval((function(){ return @get('URL'); })());",
		"closure sink":        getHelper + "$f=function() { eval(@get('URL')); };",
		"two declarations":    "if ($x) { function get($u) { return ''; } } else { function get($u) { return file_get_contents($u); } } eval(@get('URL'));",
	})
}

func TestHelperKeepsCallsSeparate(t *testing.T) {
	const load = "function load($d,$n) { return file_get_contents($d.$n); } "
	requireHelperLow(t, map[string]string{
		"other call is remote":     getHelper + "$a=get('URL'); eval(get('/x'));",
		"through a wrapper":        getHelper + "function w($u) { return get($u); } $a=w('URL'); eval(w('/x'));",
		"fragments of two calls":   load + "$a=load('ht','/x'); eval(load('/l','tp://e.test/x').load('ht','x'));",
		"request behind a folder":  load + "eval(load('',$local).load('/dir/',$_GET['f']));",
		"same, in a wrapper":       load + "function w($d,$n) { return load($d,$n); } eval(w('',$local).w('/dir/',$_GET['f']));",
		"same, sink in the helper": "function run($d,$n) { eval(file_get_contents($d.$n)); } function w($d,$n) { run($d,$n); } w('',$local); w('/dir/',$_GET['f']);",
		"result not returned":      "function get($u,$l) { $x=file_get_contents($u); return file_get_contents($l); } eval(get('URL','/x'));",
		"other array element":      "function get($o) { return file_get_contents($o['t']); } eval(get(['url'=>'URL','t'=>'/x']));",
		"ambiguous method":         "class D { function run($u) {} } class C { function run($u) { eval(file_get_contents($u)); } } $c->run('URL');",
		"callable, not a call":     "function run($u='URL') { eval(file_get_contents($u)); } $f=run(...);",
		"recursive":                "function get($u,$n) { if ($n) return get($u.'/x',$n-1); return file_get_contents($u); } eval(get($x,1));",
		"repeat not returned":      "function get($u,$v,$n) { if ($n) get($v,$u,0); return file_get_contents($u); } eval(get('/x','URL',1));",
		"closure parameter":        "function get($u,$l) { $c=file_get_contents($u); return file_get_contents($l).(function($c) { return $c; })(1); } eval(get('URL','/x'));",
		"sink in another body":     getHelper + "function a() { $x=get('URL'); } function b() { eval(get('/x')); }",
		"return of a sink body":    "function run($u) { $c=file_get_contents($u); if ($x) eval($c); return $c; } eval(run($l)); ",
	})
	// The helper's own sink sees the remote call; its other result does not.
	src := "<?php function run($u) { $c=file_get_contents($u); eval($c); return $c; } run('" + testURL + "'); include run('/x');"
	report := Analyze(context.Background(), []byte(src))
	want := map[string]Confidence{"eval": ConfidenceHigh, "include": ConfidenceLow}
	if len(report.Results) != 2 {
		t.Fatalf("%+v", report)
	}
	for _, r := range report.Results {
		if r.Confidence != want[r.Sink] {
			t.Errorf("%s: %+v", r.Sink, r)
		}
	}
}

func TestHelperRunsFetch(t *testing.T) {
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"sink in the helper": "function run($u) { eval(file_get_contents($u)); } run('/x'); @run('URL');",
		"method":             "class C { function run($u) { $c=file_get_contents($u); eval($c); } } $c->run('/x'); @$c->run('URL');",
		"calls itself":       "function run($a,$b,$c,$n) { if ($n) run($b,$c,$a,$n-1); eval(file_get_contents($a)); } @run('/a','/b','URL',2);",
		"wrapper repeats":    "function run($u) { eval(file_get_contents($u)); } function w($a,$b,$c,$n) { if ($n) w($b,$c,$a,$n-1); run($a); } @w('/a','/b','URL',2);",
		"result, then again": getHelper + "function run($a,$b,$c,$n) { if ($n) run($b,$c,$a,$n-1); eval(get($a)); } @run('/a','/b','URL',2);",
		"two levels":         "function run($u) { eval(file_get_contents($u)); } function w($u) { run($u); } @w('URL');",
		"helper result":      getHelper + "function run($u) { eval(get($u)); } @run('URL');",
		"written":            "function run($u) { file_put_contents('/tmp/x',file_get_contents($u)); include '/tmp/x'; } @run('URL');",
		"call in a method":   "function run($u) { eval(file_get_contents($u)); } class C { function f() { @run('URL'); } }",
		"nested function":    "function a() { function run($u) { eval(file_get_contents($u)); } @run('URL'); }",
	})
}

func TestHelperWrappers(t *testing.T) {
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"passes it on":          getHelper + "function w($v) { return get($v); } eval(@w('URL'));",
		"adds the address":      getHelper + "function w($p) { return @get('http://e.test/'.$p); } eval(w('x'));",
		"wrapper has the URL":   getHelper + "function w() { return @get('URL'); } eval(w());",
		"scheme then host":      getHelper + "function w($h) { return get('ht'.$h); } eval(@w('tp://e.test/x'));",
		"swapped":               "function get($a,$b) { return file_get_contents($b); } function w($a,$b) { return get($b,$a); } eval(@w('URL','/x'));",
		"recursive":             "function get($u,$n) { if ($n) return get($u,$n-1); return file_get_contents($u); } eval(@get('URL',3));",
		"recursive rotation":    "function get($a,$b,$c,$n) { if ($n) return get($b,$c,$a,$n-1); return file_get_contents($a); } eval(@get('/a','/b','URL',2));",
		"recursive constant":    "function get($u) { if (!$u) return @get('URL'); return file_get_contents($u); } eval(get($x));",
		"mutual recursion":      "function a($u) { if ($x) return b($u); return file_get_contents($u); } function b($u) { return a($u); } eval(@b('URL'));",
		"function and a method": getHelper + "class C { function get($u) { return get($u); } } eval(@$c->get('URL'));",
	})
}

func TestHelperArguments(t *testing.T) {
	const two = "function get($t,$u) { return file_get_contents($u); } "
	const def = "function get($u='URL') { return file_get_contents($u); } "
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"named":                 two + "eval(@get(u:'URL',t:1));",
		"positional then named": two + "eval(@get(1,u:'URL'));",
		"default":               def + "eval(@get());",
		"default constant":      "class C { const U='URL'; static function get($u=self::U) { return file_get_contents($u); } } eval(@C::get());",
		"default behind a name": "function get($t=1,$u='URL') { return file_get_contents($u); } eval(@get(t:2));",
		"spread":                two + "eval(@get(...[1,'URL']));",
		"spread of names":       two + "eval(@get(...['u'=>'URL','t'=>1]));",
		"spread variable":       two + "$a=[1,'URL']; eval(@get(...$a));",
		"spread after one":      two + "eval(@get(1,...['URL']));",
		"empty spread default":  def + "eval(@get(...$a));",
		"by reference":          "function get(&$u) { return file_get_contents($u); } $u='URL'; eval(@get($u));",
		"unknown spread first":  "function get($t,$u='URL') { return file_get_contents($u); } eval(@get(1,...$a));",
		"variadic":              "function get(...$a) { return file_get_contents($a[1]); } eval(@get(1,'URL'));",
	})
	requireHelperLow(t, map[string]string{
		"named for the other":        two + "eval(get(t:'URL',u:'/x'));",
		"name in another case":       two + "eval(get('/x',U:'URL'));",
		"default is replaced":        def + "eval(get('/x'));",
		"default replaced named":     def + "eval(get(u:'/x'));",
		"default replaced by a list": def + "eval(get(...['/x']));",
		"default replaced by a key":  def + "eval(get(...['u'=>'/x']));",
		"default replaced after one": "function get($t,$u='URL') { return file_get_contents($u); } $a=['/x']; eval(get(1,...$a));",
		"null is supplied":           def + "eval(get(null));",
		"spread to the other":        two + "eval(get(...['URL','/x']));",
		"variadic other":             "function get(...$a) { return file_get_contents($a[1]); } eval(get('URL','/x'));",
		"extra argument":             getHelper + "eval(get('/x','URL'));",
	})
}

// The length of a parameter's array is the caller's to choose, so an element
// behind it has no fixed position.
func TestSpreadParameterHasNoFixedLength(t *testing.T) {
	src := "<?php function get($a) { if ($x) $a=['/l']; $b=[...$a,'" + testURL + "']; return file_get_contents($b[2]); } eval(get(['/a','/b']));"
	if got := analyzedFlow(t, src); got.Confidence != ConfidenceHigh {
		t.Errorf("%+v", got)
	}
}

func TestHelperNames(t *testing.T) {
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"same namespace":   "namespace A; " + getHelper + "eval(@get('URL'));",
		"fully qualified":  "namespace A; " + getHelper + "eval(@\\A\\get('URL'));",
		"relative":         "namespace A; " + getHelper + "eval(@namespace\\get('URL'));",
		"function import":  "namespace A { " + getHelper + "} namespace B { use function A\\get as g; eval(@g('URL')); }",
		"namespace import": "namespace A\\X { " + getHelper + "} namespace B { use A\\X; eval(@X\\get('URL')); }",
		"global fallback":  "namespace { " + getHelper + "} namespace B { eval(@get('URL')); }",
		"case":             getHelper + "eval(@GET('URL'));",
		"class import":     "namespace A { class C { static function get($u) { return file_get_contents($u); } } } namespace B { use A\\C as D; eval(@D::get('URL')); }",
	})
	requireHelperLow(t, map[string]string{
		"another namespace":     "namespace A { " + getHelper + "} namespace B { function get($u) { return ''; } eval(get('URL')); }",
		"another class":         "class C { static function get($u) { return file_get_contents($u); } } class D {} eval(D::get('URL'));",
		"class not in the file": "class C { static function get($u) { return file_get_contents($u); } } eval(D::get('URL'));",
		"sibling class":         "class P {} class C extends P { static function get($u) { return file_get_contents($u); } } class D extends P {} eval(D::get('URL'));",
		"function and a method": "class C { function get($u) { return file_get_contents($u); } } function f() { return file_get_contents($x); } $a=$c->get('/x'); eval(f()); get('URL');",
	})
	// Two classes with the method: no telling which one runs.
	src := "<?php class C { function get($u) { return file_get_contents($u); } } class D { function get($u) { return ''; } } eval($c->get('" + testURL + "'));"
	if r := Analyze(context.Background(), []byte(src)); len(r.Results) != 0 || !slices.Contains(r.PrecisionLoss, "ambiguous-method") {
		t.Errorf("ambiguous method: %+v", r)
	}
}

func TestHelperDecodes(t *testing.T) {
	requireHelperFlow(t, ConfidenceCertain, map[string]string{
		"in the helper":  "function get($u) { return base64_decode(file_get_contents($u)); } eval(@get('URL'));",
		"in the wrapper": getHelper + "function w($u) { $c=get($u); return gzinflate($c); } eval(@w('URL'));",
		"at the sink":    getHelper + "eval(base64_decode(@get('URL')));",
		"sink in helper": "function run($u) { eval(base64_decode(file_get_contents($u))); } @run('URL');",
	})
	// Only what passes through the decoder is decoded.
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"unrelated decoder": "function get($u) { $x=base64_decode($y); return file_get_contents($u).$x; } eval(@get('URL'));",
	})
}

func TestIncludePrefersStrongerContent(t *testing.T) {
	src := "<?php $p=file_get_contents($x); file_put_contents($p,curl_exec($c)); include $p;"
	got := analyzedFlow(t, src)
	if got.Confidence != ConfidenceHigh || got.Source != "curl_exec" || got.Basis != BasisAlwaysRemote {
		t.Errorf("%+v", got)
	}
	src = "<?php $p=curl_exec($x); file_put_contents($p,fsockopen($c)); include $p;"
	if got := analyzedFlow(t, src); got.Source != "$p" {
		t.Errorf("a tie must keep the endpoint: %+v", got)
	}
}

func TestLooseArgumentsAreReported(t *testing.T) {
	for src, want := range map[string]bool{
		getHelper + "eval(get(...$a));": true,
		"function get($t,...$a) { return file_get_contents($a[0]); } eval(get(1,$u));":                                         true,
		"function a($u) { if ($x) return b($u); return file_get_contents($u); } function b($u) { return a($u); } eval(a($y));": true,
		"function get(&$a,&$b) { $b='/x'; return file_get_contents($a); } eval(get($u,$u));":                                   true,
		getHelper + "eval(get(...['/x']));": false,
		getHelper + "eval(get('/x'));":      false,
		"function get($u,$a) { if ($x) return get($u,[$a,$u]); return file_get_contents($u); } eval(get($y,[]));":               true,
		"function get($u,$a) { if ($x) { $a['k']=$_GET; return get($u,$a); } return file_get_contents($u); } eval(get($y,[]));": false,
	} {
		r := Analyze(context.Background(), []byte("<?php "+src))
		if got := slices.Contains(r.PrecisionLoss, "unresolved-call-args"); r.Status != StatusAnalyzed || got != want {
			t.Errorf("%s: %v %v, want marker %v", src, r.Status, r.PrecisionLoss, want)
		}
	}
}

// Whoever writes the file chooses the call graph. Too many ways through it
// must end as a gap and must not hide what is proven without them.
func TestHelperCallGraphIsBounded(t *testing.T) {
	var branching strings.Builder
	branching.WriteString("function f0($a,$b){return file_get_contents($a.$b);}")
	for i := 1; i < 40; i++ {
		prev, cur := strconv.Itoa(i-1), strconv.Itoa(i)
		branching.WriteString("function f" + cur + "($a,$b){return f" + prev + "($a.'x',$b).f" + prev + "($b,$a);}")
	}
	var long strings.Builder
	long.WriteString("function g0($u){return file_get_contents($u);}")
	for i := 1; i < 1500; i++ {
		long.WriteString("function g" + strconv.Itoa(i) + "($u){return g" + strconv.Itoa(i-1) + "($u);}")
	}
	many := getHelper + strings.Repeat("$x=get('/a');", 50_000) + "eval(get('" + testURL + "'));"
	for name, test := range map[string]struct {
		src    string
		status Status
		conf   Confidence
	}{
		"branching":        {branching.String() + "eval(f39($x,$y));", StatusResourceLimit, 0},
		"branching, proof": {branching.String() + "eval(f39($x,$y)); eval(curl_exec($c));", StatusAnalyzed, ConfidenceHigh},
		"many calls":       {many, StatusAnalyzed, ConfidenceHigh},
	} {
		start := time.Now()
		r := Analyze(context.Background(), []byte("<?php "+test.src))
		t.Logf("%s: %v %s in %v", name, r.Status, r.Reason, time.Since(start))
		if r.Status != test.status || r.Status == StatusAnalyzed && !slices.ContainsFunc(r.Results, func(x Result) bool { return x.Confidence == test.conf }) {
			t.Errorf("%s: %+v", name, r)
		}
	}
	r := Analyze(context.Background(), []byte("<?php "+long.String()+"eval(g1499('"+testURL+"'));"))
	if r.Status == StatusAnalyzed && (len(r.Results) != 1 || r.Results[0].Confidence != ConfidenceHigh) {
		t.Errorf("a long chain must resolve or be a gap: %+v", r)
	}
	t.Logf("long: %v %s", r.Status, r.Reason)
}
