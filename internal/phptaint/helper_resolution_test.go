package phptaint

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/VKCOM/php-parser/pkg/ast"
)

func TestHelperCallIdentity(t *testing.T) {
	const method = "class C { static function get($u) { return file_get_contents($u); } } "
	const wrapper = "namespace A { " + getHelper + "function w() { return get('URL'); } } "
	requireHelperLow(t, map[string]string{
		"method callable":          "class C { function run($u='URL') { eval(file_get_contents($u)); } } $f=$c->run(...);",
		"unrelated self":           method + "class D { function f(){ eval(self::get('URL')); } }",
		"unrelated late static":    method + "class D { function f(){ eval(static::get('URL')); } }",
		"unrelated parent":         method + "class P {} class D extends P { function f(){ eval(parent::get('URL')); } }",
		"unrelated this":           method + "class D { function f(){ eval($this->get('URL')); } }",
		"unrelated construction":   method + "class D {} eval((new D)->get('URL'));",
		"trait not used":           "trait T { static function get($u) { return file_get_contents($u); } } class D {} eval(D::get('URL'));",
		"unrelated wrapper":        wrapper + "namespace B { function w(){ return file_get_contents($x); } eval(w()); }",
		"unrelated method wrapper": getHelper + "class C { static function w() { return get('URL'); } } class D {} eval(D::w());",
	})
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"imported wrapper":  "namespace A { " + getHelper + "function w(){return @get('URL');} } namespace B { use function A\\w; eval(w()); }",
		"qualified wrapper": "namespace A { " + getHelper + "function w(){return @get('URL');} } namespace B { eval(\\A\\w()); }",
		"late static":       "class C { function f(){ eval(@static::get('URL')); } } class D extends C { static function get($u){return file_get_contents($u);} }",
		"this subclass":     "class C { function f(){ eval(@$this->get('URL')); } } class D extends C { function get($u){return file_get_contents($u);} }",
		"nested traits":     "trait T { static function get($u){return file_get_contents($u);} } trait U { use T; } class C { use U; } eval(@C::get('URL'));",
	})
}

func TestHelperRecursiveArgumentsStayTogether(t *testing.T) {
	requireHelperFlow(t, ConfidenceCertain, map[string]string{
		"recursive decode": "function load($a,$b){ if($x) return base64_decode(load($b,$a)); return file_get_contents($a); } eval(@load('/dir/','URL'));",
	})

	requireHelperLow(t, map[string]string{
		"entry and repeat": "function load($a,$b){ if($x) return load('/dir/',$_GET['f']); return file_get_contents($a.$b); } eval(load('',$local));",
		"two repeats":      "function load($a,$b){ if($x) return load('ht','x'); if($y) return load('/dir/','tp://e.test'); return file_get_contents($a.$b); } eval(load('/dir/','x'));",
		"executed wrapper": "function run($a,$b){ eval(file_get_contents($a.$b)); } function w($a,$b){ if($x) w('/dir/',$_GET['f']); run($a,$b); } w('',$local);",
	})
}

func TestHelperReturnAndExecutionGrades(t *testing.T) {
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"decoder only on return": getHelper + "function w(){ $c=@get('URL'); eval($c); return base64_decode($c); } w();",
		"reversed reference":     getHelper + "function w($u){ $x=&$y; $x=get($u); return $y; } eval(@w('URL'));",
		"nested assignment":      getHelper + "function w($u){$x=($y=get($u)); return $x;} eval(@w('URL'));",
	})
	requireHelperLow(t, map[string]string{
		"write only target":               getHelper + "function w($u,$v){$x=get($u); return ($x=get($v));} eval(w('URL','/local'));",
		"named spread suppresses default": "function get($u='URL'){ return file_get_contents($u); } $args=['u'=>'/local']; eval(get(...$args));",
	})
}

func TestHelperRepeatedKeyBudget(t *testing.T) {
	key := strings.Repeat("x", 64<<10)
	src := "<?php function get($a){return file_get_contents($a['" + key + "']);} eval(" + strings.Repeat("get($a).", 1500) + "'');"
	r := Analyze(context.Background(), []byte(src))
	if r.Status != StatusResourceLimit || r.Reason != "resource_limit: locality-state-limit" {
		t.Fatalf("unaccounted repeated key: %+v", r)
	}
}

func TestHelperSpreadThroughWrapper(t *testing.T) {
	const def = "function get($u='URL'){ return file_get_contents($u); } "
	const wrapped = def + "function w($args){return get(...$args);} "
	requireHelperLow(t, map[string]string{
		"named":               wrapped + "eval(w(['u'=>'/local']));",
		"positional":          wrapped + "eval(w(['/local']));",
		"variadic":            def + "function w(...$args){return get(...$args);} eval(w('/local'));",
		"nested array":        def + "eval(get(...[...['/local']]));",
		"parenthesized array": def + "eval(get(...(['/local'])));",
	})
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"empty":                         wrapped + "eval(@w([]));",
		"other argument":                "function get($v,$u='URL'){return file_get_contents($u);} function w($args){return get(...$args);} eval(@w(['v'=>'/local']));",
		"import with leading separator": "namespace A { " + getHelper + " } namespace B { use function \\A\\get as f; eval(@f('URL')); }",
	})
}

func TestHelperRelativeEvidence(t *testing.T) {
	r := analyzedFlow(t, "<?php namespace A; "+getHelper+"eval(namespace\\get('"+testURL+"'));")
	if r.Source != `namespace\get` || r.Basis != BasisCallArgument {
		t.Fatalf("missing source: %+v", r)
	}
}

func TestHelperOffsetAfterDecoding(t *testing.T) {
	requireHelperFlow(t, ConfidenceCertain, map[string]string{
		"two callers": "function readBoth($a,$b){ return file_get_contents($a).base64_decode(file_get_contents($b)); } function run($a,$b){ eval(base64_decode(readBoth($a,$b))); } @run('URL','/local');run('/local','URL');",
	})
}

func TestHelperReceiverClass(t *testing.T) {
	const method = "class C { function get($u){return file_get_contents($u);} } class D {} "
	requireHelperLow(t, map[string]string{
		"assigned receiver": method + "$c=new D;eval($c->get('URL'));",
		"typed receiver":    method + "function f(D $c){eval($c->get('URL'));}",
	})
}

func TestHelperSliceChargesTraversal(t *testing.T) {
	src := "<?php " + getHelper + "eval(" + strings.Repeat("get($a).", 500) + "'');"
	root, status, reason := parseSource([]byte(src))
	if status != StatusAnalyzed {
		t.Fatalf("%v: %s", status, reason)
	}
	all := collectScope(root)
	p := filePaths{root: root, tree: all.declarationTree(), calls: newResolvedCallIndex(all)}
	r := routeFinder{pathGraph: newPathGraph(context.Background(), p.definitions(), p.tree, p.calls), paths: &p, slices: map[ast.Vertex]*contentSlice{}}
	r.helpers = r.indexHelpers(all)
	r.maxSteps = r.steps + 100
	r.slice(nil)
	if r.err != errLocalityState {
		t.Errorf("slice did not charge call origins: %v", r.err)
	}
}

func TestHelperRecursiveArray(t *testing.T) {
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"repeated array": "function load($a){ if($x) return @load(['URL']); return file_get_contents($a[0]); } eval(load(['/local']));",
	})
}
func TestHelperReturnedPathsStayLocal(t *testing.T) {
	requireHelperLow(t, map[string]string{
		"imported local":  "namespace A { " + getHelper + " } namespace B { use function A\\get as fetch; eval(fetch('/local')); }",
		"qualified local": "namespace A { " + getHelper + " } namespace B { eval(\\A\\get('/local')); }",
	})
}

func TestHelperAlternativeArguments(t *testing.T) {
	const def = "function get($u='URL'){ return file_get_contents($u); } "
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"one empty spread":              def + "eval(@get(...($flag?[]:['/local'])));",
		"trait receiver":                "trait T { function f(){ eval(@$this->get('URL')); } } class C { use T; function get($u){return file_get_contents($u);} }",
		"through two imported wrappers": "namespace B { function outer(){ return \\A\\w(); } eval(outer()); } namespace A { " + getHelper + "function w(){return @get('URL');} }",
	})
}

// A helper that passes an array on to itself makes a new one each time. Only
// new contents are worth another look, or ordinary code runs into the limit.
func TestHelperRecursionSettlesOnArrays(t *testing.T) {
	requireHelperLow(t, map[string]string{
		"element written":     "function get($u,$a) { if ($x) { $a['k']='/l'; return get($u,$a); } return file_get_contents($u.$a['k']); } eval(get($y,[]));",
		"appended":            "function get($u,$a) { if ($x) { $a[]=$u; return get($u,$a); } return file_get_contents($a[0]); } eval(get($y,[]));",
		"list grows":          "function get($u,$a) { if ($x) return get($u,[...$a,'/l']); return file_get_contents($a[0]); } eval(get($y,[]));",
		"executed":            "function run($u,$a) { if ($x) { $a['k'][]=$u; run($u,$a); } eval(file_get_contents($a['k'][0])); } run($y,[]);",
		"forwarded":           "function get(...$a) { if ($x) return get(...$a); return file_get_contents($a[0]); } eval(get($y,'/l'));",
		"forwarded, more":     "function get(...$a) { if ($x) return get(...$a,...['/l']); return file_get_contents($a[0]); } eval(get($y,'/l'));",
		"forwarded in a list": "function get(...$a) { if ($x) return get(...[...$a]); return file_get_contents($a[0]); } eval(get($y,'/l'));",
		"built in a loop":     "function get($u,$a) { $b=[]; while ($z) $b=[$b,$u]; if ($x) return get($u,$b); return file_get_contents($u); } eval(get($y,[]));",
		"grows in front":      "function get($u,$a) { if ($x) return get($u,['/l',...$a]); return file_get_contents($a[0]); } eval(get($y,[]));",
		"forwarded in front":  "function get(...$a) { if ($x) return get('/l',...$a); return file_get_contents($a[0]); } eval(get($y,'/l'));",
		"list in a list":      "function get($u,$a) { if ($x) return get($u,['k'=>[...$a['k'],'/l']]); return file_get_contents($a['k'][0]); } eval(get($y,['k'=>[]]));",
		"request passed":      "function get($u,$a) { if ($x) { $a['k']=$_GET; return get($u,$a); } return file_get_contents($u); } eval(get($y,[]));",
	})
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"found on the third call": "function get($a,$n) { if ($n) return get(['u'=>$a['v'],'v'=>$a['w'],'w'=>'/l'],$n-1); return file_get_contents($a['u']); } eval(@get(['u'=>'/a','v'=>'/b','w'=>'URL'],2));",
		"keys rotate":             "function get($a,$n) { if ($n) return get(['u'=>$a['v'],'v'=>$a['w'],'w'=>$a['x'],'x'=>$a['u']],$n-1); return file_get_contents($a['u']); } eval(@get(['u'=>'/a','v'=>'/b','w'=>'/c','x'=>'URL'],3));",
		"deep keys rotate":        "function get($a,$n) { if ($n) { $o=$a[0][0][0][0][0]; return get([[[[[['u'=>$o['v'],'v'=>$o['w'],'w'=>$o['x'],'x'=>$o['u']]]]]]],$n-1); } return file_get_contents($a[0][0][0][0][0]['u']); } eval(@get([[[[[['u'=>'/a','v'=>'/b','w'=>'/c','x'=>'URL']]]]]],3));",
		"moved by forwarding":     "function get(...$a) { if ($x) return get('/x',...$a); return file_get_contents($a[3]); } eval(@get('URL',...['/x']));",
		"moved by either list":    "function get(...$a) { if ($x) return get(...($y?['/x']:['/y']),...$a); return file_get_contents($a[3]); } eval(@get('URL',...['/x']));",
		"moved by unpacking":      "function load($a,$b,$c,$d,$e,$f,$g,$h,$i,$j,$k) { return file_get_contents($k); } function get($a,$n) { if ($n) return get(['/x',...$a],$n-1); return load(...$a); } eval(@get(['URL'],10));",
		"nested keys rotate":      "function get($a,$n) { if ($n) { $o=$a['o']; return get(['o'=>['u'=>$o['v'],'v'=>$o['w'],'w'=>$o['x'],'x'=>$o['u']]],$n-1); } return file_get_contents($a['o']['u']); } eval(@get(['o'=>['u'=>'/a','v'=>'/b','w'=>'/c','x'=>'URL']],3));",
		"nested":                  "function get($a,$n) { if ($n) { $a['o']['u']=$a['o']['v']; return get($a,$n-1); } return file_get_contents($a['o']['u']); } eval(@get(['o'=>['u'=>'/a','v'=>'URL']],2));",
	})
}

// Arrays that keep growing deeper give new arguments forever. Stopping must
// show, because a later call could be the one with the address.
func TestHelperRecursionDepthIsAVisibleGap(t *testing.T) {
	for _, src := range []string{
		"function get($u,$a) { if ($x) return get($u,[$a,$u]); return file_get_contents($u); } eval(get($y,[]));",
		"function get($u,$a) { if ($x) { $a['k']=$a; return get($u,$a); } return file_get_contents($u); } eval(get($y,[]));",
	} {
		if r := Analyze(context.Background(), []byte("<?php "+src)); r.Status != StatusResourceLimit {
			t.Errorf("%s\nstatus=%v results=%+v, want a gap", src, r.Status, r.Results)
		}
		r := Analyze(context.Background(), []byte("<?php "+src+" eval(curl_exec($c));"))
		if !slices.ContainsFunc(r.Results, func(x Result) bool { return x.Confidence == ConfidenceHigh }) {
			t.Errorf("%s\nthe proven flow is lost: %+v", src, r)
		}
	}
}

// Only the recursion that never settles is cut. Other calls are still followed.
func TestHelperRecursionDepthKeepsOtherCalls(t *testing.T) {
	const deep = " function more($u,$a) { if ($x) return more($u,[$a,$u]); return file_get_contents($u); } eval(more($y,[])); "
	const plain = " function get($u) { return file_get_contents($u); } eval(get('" + testURL + "')); "
	for _, src := range []string{deep + plain, plain + deep} {
		r := Analyze(context.Background(), []byte("<?php"+src))
		if !slices.ContainsFunc(r.Results, func(x Result) bool { return x.Basis == BasisCallArgument }) {
			t.Errorf("%s\nthe other call is lost: %+v", src, r)
		}
	}
}

// Two unpacked lists can differ only in what was appended to them.
func TestRepeatKeySeesAppendedValues(t *testing.T) {
	root, _, _ := parseSource([]byte("<?php ;"))
	all := collectScope(root)
	tree, calls := all.declarationTree(), newResolvedCallIndex(all)
	g := newPathGraph(context.Background(), indexDefinitions(root, tree, calls), tree, calls)
	key := func(text string) uint64 {
		_, site := g.newArray()
		value, args := g.node(relNone, 0), g.node(relNone, 0)
		g.text(value, []byte(text))
		g.store(site, arrayKey{appended: true}, value)
		// Only the list of appended values may tell the two apart.
		g.sites[site].any, g.sites[site].unkeyed = 0, 0
		g.spread(args, site, 0)
		if err := g.solve(); err != nil {
			t.Fatal(err)
		}
		return g.repeatKey(&frame{args: boundArgs{node: args}})
	}
	first, second, other := key("h"), key("h"), key("t")
	if first == other {
		t.Error("different appended values have the same key")
	}
	if first != second {
		t.Error("equal appended values have different keys")
	}
}
