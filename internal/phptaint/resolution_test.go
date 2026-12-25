package phptaint

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestDistinctFetchPaths(t *testing.T) {
	low := func(name, src string) fetchPathCase { return fetchPathCase{name, src, BasisUnresolved} }
	requireFetchPath(t, ConfidenceLow, []fetchPathCase{
		low("earlier constant read", "namespace A { const X='URL'; } namespace B { eval(file_get_contents(U)); use const A\\X as U; }"),
		low("earlier class read", "namespace A { class X {const U='URL';} } namespace B { eval(file_get_contents(C::U)); use A\\X as C; }"),
		low("class name bytes", "class \xc3\x84 {const U='URL';} class \xc3\xa4 {const U='/';} eval(file_get_contents(\xc3\xa4::U));"),
		low("namespace bytes", "namespace \xc3\x84 { const U='URL'; } namespace \xc3\xa4 { eval(file_get_contents(U)); }"),
		low("shadowed define", "namespace A; function define($n,$v) {} define('U','URL'); eval(file_get_contents(U));"),
		low("uncertain define value", "define('U', ...['URL']); eval(file_get_contents(U[0]));"),
		low("function nested in method", "class C { const U='URL'; function f() { function g() {eval(file_get_contents(self::U));} } }"),
		low("parenthesized key", "$a=['u'=>'URL','x'=>'/']; eval(file_get_contents($a[('x')]));"),
		low("negative key", "$a=[-1=>'URL',0=>'/']; eval(file_get_contents($a[0]));"),
		low("hex key", "$a=[0x10=>'URL',0=>'/']; eval(file_get_contents($a[0]));"),
		low("escaped key", "$a=[\"\\x75\"=>'URL','x'=>'/']; eval(file_get_contents($a['x']));"),
		low("boolean key", "$a=[true=>'URL',0=>'/']; eval(file_get_contents($a[0]));"),
		low("float key", "$a=[2.5=>'URL',0=>'/']; eval(file_get_contents($a[0]));"),
		low("cast to text", "$a=['URL']; $b=(string)$a; eval(file_get_contents($b[0]));"),
		low("spread offset", "$a=['URL']; $b=['/',...$a]; eval(file_get_contents($b[0]));"),
		low("append and string key", "$a['x']='/'; $a[]='URL'; eval(file_get_contents($a['x']));"),
		low("spread and string keys", "$a=['u'=>'URL','x'=>'/']; $b=[...$a]; eval(file_get_contents($b['x']));"),
		low("spread and numeric keys", "$a=[5=>'URL','/']; $b=[...$a]; eval(file_get_contents($b[1]));"),
		low("spread and later value", "$a=['x'=>'/']; $b=[...$a,'URL']; eval(file_get_contents($b['x']));"),
	})
}

func TestFetchPathSpellings(t *testing.T) {
	requireFetchPath(t, ConfidenceHigh, []fetchPathCase{
		{"unrelated namespace function", "namespace A { function dirname($p){} } namespace B { $p='URL'; eval(file_get_contents(dirname($p))); }", BasisLiteral},
		{"qualified builtin", "namespace A; function dirname($p){} $p='URL'; eval(file_get_contents(\\dirname($p)));", BasisLiteral},
		{"aliased builtin", "namespace A; function dirname($p){} use function dirname as d; $p='URL'; eval(file_get_contents(d($p)));", BasisLiteral},
		{"leading separator import", "namespace A {const U='URL';} namespace B {use const \\A\\U as V; eval(file_get_contents(V));}", BasisLiteral},
		{"group constants", "namespace A {const U='URL';} namespace B {use const A\\{U as V}; eval(file_get_contents(V));}", BasisLiteral},
		{"group class", "namespace A {class C {const U='URL';}} namespace B {use A\\{C as D}; eval(file_get_contents(D::U));}", BasisLiteral},
		{"string cast", "$u='URL'; eval(file_get_contents((string)$u));", BasisLiteral},
		{"spread numeric reindex", "$a=[5=>'URL']; $b=['/',...$a]; eval(file_get_contents($b[1]));", BasisLiteral},
		{"spread associative", "$a=['u'=>'URL']; $b=[...$a]; eval(file_get_contents($b['u']));", BasisLiteral},
		{"escaped literal key", "$a=[\"\\x75\"=>'URL']; eval(file_get_contents($a['u']));", BasisLiteral},
		{"server array copy", "$a=$_SERVER; eval(file_get_contents($a['HTTP_X_U']));", BasisRequest},
		{"server destructure", "['HTTP_X_U'=>$u]=$_SERVER; eval(file_get_contents($u));", BasisRequest},
		{"list reference", "$a=['/']; [&$u]=$a; $u='URL'; eval(file_get_contents($a[0]));", BasisLiteral},
		{"array reference", "$a=[&$u]; $a[0]='URL'; eval(file_get_contents($u));", BasisLiteral},
		{"named write alias", "use function file_put_contents as save; function f(){ $u='URL'; save(data:file_get_contents($u),filename:$p); include $p; }", BasisLiteral},
	})
}

func TestCombinedPathLimits(t *testing.T) {
	deep := "'/x'" + strings.Repeat(".''", maxAnalysisDepth)
	src := "<?php " + exhaustingPath() + "$x=file_get_contents($u); file_put_contents(" + deep + ",curl_exec($c)); eval(base64_decode(curl_exec($c)));"
	r := Analyze(context.Background(), []byte(src))
	if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Confidence != ConfidenceCertain || !slices.Equal(r.PrecisionLoss, []string{"locality-depth-limit", "locality-state-limit"}) {
		t.Fatalf("%+v", r)
	}
}

func TestArrayFanoutChargesWork(t *testing.T) {
	g := newPathGraph(context.Background(), &definitionIndex{joiner: &nameJoiner{}}, declTree{}, resolvedCallIndex{})
	n := g.unknownNode()
	for range 100 {
		_, s := g.newArray()
		g.member(n, s)
	}
	if err := g.solve(); err != nil {
		t.Fatal(err)
	}
	g.maxSteps = g.steps + 50
	out := g.unknownNode()
	g.pair(out, n, n)
	if g.err != errLocalityState {
		t.Errorf("visiting existing memberships exceeded budget without a gap: %v", g.err)
	}
}

func TestRepeatedNameLookupsAreBounded(t *testing.T) {
	long := strings.Repeat("x", 100_000)
	for _, src := range []string{
		"use const " + long + " as X;" + strings.Repeat("$u=X;", 200),
		"use " + long + " as X;" + strings.Repeat("$u=X::U;", 200),
	} {
		report := Analyze(context.Background(), []byte("<?php "+src+"eval(file_get_contents($u));"))
		if report.Status != StatusResourceLimit || report.Reason != "resource_limit: locality-state-limit" {
			t.Errorf("%+v", report)
		}
	}
}

func TestSpreadWriteSharesItsPath(t *testing.T) {
	root, status, reason := parseSource([]byte("<?php file_put_contents($p,...$a,...$b);"))
	if status != StatusAnalyzed {
		t.Fatal(reason)
	}
	if got := len(collectScope(root).fileWrites); got != 1 {
		t.Fatalf("got %d paths for a single write", got)
	}
}

func TestRelationsChargeState(t *testing.T) {
	g := newPathGraph(context.Background(), &definitionIndex{}, declTree{}, resolvedCallIndex{})
	i := g.unknownNode()
	g.maxState = g.state
	g.text(i, []byte("ht"))
	if g.err != errLocalityState {
		t.Errorf("uncounted relation: %v", g.err)
	}
}

func TestReferenceElementKeys(t *testing.T) {
	requireFetchPath(t, ConfidenceHigh, []fetchPathCase{
		{"nested list", "$a=[['/']]; [[&$u]]=$a; $u='URL'; eval(file_get_contents($a[0][0]));", BasisLiteral},
		{"nested array", "$a=['x'=>[&$u]]; $a['x'][0]='URL'; eval(file_get_contents($u));", BasisLiteral},
		{"array after numeric key", "$a=[5=>'',&$u]; $a[6]='URL'; eval(file_get_contents($u));", BasisLiteral},
	})
	requireFetchPath(t, ConfidenceLow, []fetchPathCase{
		{"distinct list keys", "$a=['/','/']; [&$u,$x]=$a; $u='URL'; eval(file_get_contents($a[1]));", BasisUnresolved},
		{"distinct array keys", "$a=[&$u,'/']; $a[1]='URL'; eval(file_get_contents($u));", BasisUnresolved},
	})
}

func TestResolvedPathSurvivesUnrelatedLimit(t *testing.T) {
	for _, src := range []string{"$v='URL';eval(file_get_contents($v));", "eval(file_get_contents($v));$v='URL';"} {
		report := Analyze(context.Background(), []byte("<?php "+exhaustingPath()+"$x=file_get_contents($u);"+strings.ReplaceAll(src, "URL", testURL)))
		if report.Status != StatusAnalyzed || len(report.Results) != 1 || report.Results[0].Confidence != ConfidenceHigh || !slices.Equal(report.PrecisionLoss, []string{"locality-state-limit"}) {
			t.Fatalf("%+v", report)
		}
	}
}

func TestLongSharedKeyChargesWork(t *testing.T) {
	src := "<?php " + strings.Repeat("$a=['x'=>1];", 100) + "eval(file_get_contents($a['" + strings.Repeat("x", 100_000) + "']));"
	if _, _, err := resolveWithin(context.Background(), t, src, maxLocalityState, 10000); err != errLocalityState {
		t.Fatalf("err = %v", err)
	}
}

func TestWriteEvidenceAndLabels(t *testing.T) {
	for _, test := range []struct {
		src, source, sink string
		conf              Confidence
		basis             Basis
	}{
		{"file_put_contents($p,file_get_contents($u));include $p;", "file_get_contents", "include", ConfidenceLow, BasisUnresolved},
		{"file_put_contents($p,...[],...[file_get_contents($u)]);include $p;", "file_get_contents", "include", ConfidenceLow, BasisUnresolved},
		{"define('ABSPATH','URL');eval(file_get_contents(ABSPATH).curl_exec($c));", "curl_exec", "eval", ConfidenceHigh, BasisAlwaysRemote},
		{"define('ABSPATH','URL');eval(file_get_contents(ABSPATH));", "file_get_contents", "eval", ConfidenceHigh, BasisLiteral},
	} {
		got := analyzedFlow(t, "<?php "+strings.ReplaceAll(test.src, "URL", testURL))
		if got.Source != test.source || got.Sink != test.sink || got.Basis != test.basis || got.Confidence != test.conf || got.ResolutionOffset != -1 {
			t.Errorf("%s: %+v", test.src, got)
		}
	}
}

func TestForeachReferenceDoesNotCopySiblings(t *testing.T) {
	requireFetchPath(t, ConfidenceLow, []fetchPathCase{
		{"unmodified reference", "$a=['URL','/']; foreach($a as &$v) {} eval(file_get_contents($a[1]));", BasisUnresolved},
		{"distinct nested list", "$a=['URL','/']; [,$v]=$a; eval(file_get_contents($v));", BasisUnresolved},
		{"ordinary copy by reference", "$r=&$a[$k]; $a=['URL','/']; eval(file_get_contents($a[1]));", BasisUnresolved},
	})
}

func TestNamedPathArgumentsStayDistinct(t *testing.T) {
	src := "<?php file_put_contents(filename:f(a:'x'), data:curl_exec($c));include f(b:'x');"
	if got := Analyze(context.Background(), []byte(src)); got.Status != StatusAnalyzed || len(got.Results) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestWritePathKeys(t *testing.T) {
	for _, src := range []string{
		"file_put_contents(U,curl_exec($c));include u;",
		"file_put_contents(f(...$x),curl_exec($c));include f($x);",
		"file_put_contents(f('a','b'),curl_exec($c));include f('a\\',s:\\'b');",
	} {
		if got := Analyze(context.Background(), []byte("<?php "+src)); got.Status != StatusAnalyzed || len(got.Results) != 0 {
			t.Errorf("%s: %+v", src, got)
		}
	}
}

// A leading separator does not make a global constant another file.
func TestWritePathConstantSpellings(t *testing.T) {
	for _, src := range []string{
		"file_put_contents(\\ABSPATH.'x.php',curl_exec($c));include ABSPATH.'x.php';",
		"file_put_contents(ABSPATH.'x.php',curl_exec($c));include \\ABSPATH.'x.php';",
	} {
		if got := analyzedFlow(t, "<?php "+src); got.Sink != "include" || got.Confidence != ConfidenceHigh {
			t.Errorf("%s: %+v", src, got)
		}
	}
}

func TestLargeGroupFunctionNames(t *testing.T) {
	long := strings.Repeat("x", 100_000)
	for _, src := range []string{
		"use function " + long + "\\{" + strings.Repeat("foo,", 180) + "bar};",
		"use function " + long + "\\foo as x;" + strings.Repeat("x();", 180),
	} {
		r := Analyze(context.Background(), []byte("<?php "+src+"eval(file_get_contents($u));"))
		if r.Status != StatusResourceLimit || r.Reason != "resource_limit: locality-state-limit" {
			t.Errorf("unbounded function name expansion: %+v", r)
		}
		r = Analyze(context.Background(), []byte("<?php "+src+"eval(curl_exec($h));"))
		if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Confidence != ConfidenceHigh || !slices.Contains(r.PrecisionLoss, "locality-state-limit") {
			t.Errorf("lost proof: %+v", r)
		}
	}
}

func TestReferenceTargetsStayIsolated(t *testing.T) {
	requireFetchPath(t, ConfidenceLow, []fetchPathCase{
		{"dynamic reference target", "$a=['URL']; $$n=&$a[0]; eval(file_get_contents($c?$a['x']:$$m));", BasisUnresolved},
		{"unknown target after foreach", "$a=['URL']; foreach($a as &$$n) {} eval(file_get_contents($c?$a['x']:$$m));", BasisUnresolved},
	})
}

func TestSpreadPositions(t *testing.T) {
	requireFetchPath(t, ConfidenceLow, []fetchPathCase{
		{"implicit after spread", "$a=['/'];$b=[...$a,'URL'];eval(file_get_contents($b[0]));", BasisUnresolved},
		{"second spread", "$a=['/'];$b=[...$a,...['URL']];eval(file_get_contents($b[0]));", BasisUnresolved},
		{"indexed after spread", "$a=['/'];$b=[...$a,8=>'/', 'URL'];eval(file_get_contents($b[8]));", BasisUnresolved},
		{"nested spread", "$a=['/','URL'];$b=[...$a];$c=[...$b];eval(file_get_contents($c[0]));", BasisUnresolved},
		{"negative string", "$a=[-'1'=>'URL',1=>'/'];eval(file_get_contents($a[1]));", BasisUnresolved},
	})
	requireFetchPath(t, ConfidenceHigh, []fetchPathCase{
		{"implicit after spread", "$a=['/'];$b=[...$a,'URL'];eval(file_get_contents($b[1]));", BasisLiteral},
		{"quoted define", "namespace A; define(\"A\\\\U\",'URL');eval(file_get_contents(U));", BasisLiteral},
		{"quoted define unescaped", "namespace A; define(\"A\\U\",'URL');eval(file_get_contents(U));", BasisLiteral},
	})
}

func TestWrappersAndTextConsumeBudget(t *testing.T) {
	for _, test := range []struct {
		expr         string
		state, steps int
	}{
		{strings.Repeat("(", 500) + "$x" + strings.Repeat(")", 500), 100, maxLocalitySteps},
		{"$x.'" + strings.Repeat("x", 100_000) + "'", maxLocalityState, 100},
	} {
		if _, _, err := resolveWithin(context.Background(), t, "<?php eval(file_get_contents("+test.expr+"));", test.state, test.steps); err != errLocalityState {
			t.Errorf("state %d steps %d: %v", test.state, test.steps, err)
		}
	}
}
