package phptaint

import (
	"context"
	"runtime"
	"strings"
	"testing"
)

func TestHelperKnownReceiverTypes(t *testing.T) {
	const method = "class C { function get($u){return file_get_contents($u);} } class D {} "
	requireHelperLow(t, map[string]string{
		"nullable":             method + "function f(?D $c){eval($c?->get('URL'));}",
		"union":                method + "function f(D|E $c){eval($c->get('URL'));}",
		"parenthesized":        method + "$c=(new D);eval($c->get('URL'));",
		"multiple assignments": method + "$c=new D; if ($b) $c=new D; eval($c->get('URL'));",
		"assigned in call":     method + "eval(($c=new D)->get('URL'));",
		"alias":                method + "$d=new D; $c=$d; eval($c->get('URL'));",
	})
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"base declared elsewhere": "class C extends B { function get($u){return file_get_contents($u);} } function f(B $c){eval(@$c->get('URL'));}",
		"nullable import":         "namespace A { " + method + "} namespace B {use A\\C as X; function f(?X $c){eval(@$c?->get('URL'));}}",
		"union includes target":   method + "function f(D|C $c){eval(@$c->get('URL'));}",
	})
}

func TestHelperSpreadDefaults(t *testing.T) {
	const def = "function get($u='URL'){ return file_get_contents($u); } "
	const two = "function get($v,$u='URL'){return file_get_contents($u);} "
	requireHelperLow(t, map[string]string{
		"spread then positional":       two + "eval(get(...[...['/a'],'/b']));",
		"alternative name or position": def + "eval(get(...($flag?['u'=>'/a']:['/b'])));",
		"two projected alternatives":   def + "eval(get(...($flag?[...['/a']]:[...['/b']])));",
		"named write":                  def + "$a=[]; $a['u']='/local'; eval(get(...$a));",
		"append":                       def + "$a=[]; $a[]='/local'; eval(get(...$a));",
		"position after nested spread": getHelper + "eval(get(...[...['/a'],'URL']));",
		"second unpacked position":     two + "eval(get(...['URL',...['/local']]));",
		"passed to wrapper":            two + "function w($a){return get(...[...$a,'/b']);} eval(w(['/a']));",
	})
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"conditional named write":   def + "$a=[];if($x) $a['u']='/local';eval(@get(...$a));",
		"conditional append":        def + "$a=[];if($x) $a[]='/local';eval(@get(...$a));",
		"empty, deeply nested":      def + "eval(@get(..." + strings.Repeat("[...", 12) + "[]" + strings.Repeat("]", 12) + "));",
		"optional nested spread":    def + "eval(@get(...[...($flag?[]:['/a'])]));",
		"default on shorter spread": two + "eval(@get(...[...($flag?[]:['/a']),'/b']));",
	})
}

func TestHelperRecursiveSpreadContents(t *testing.T) {
	const code = "function get($a,$n) { if($n) return get([...$a,'/x'],$n-1); return file_get_contents($a[0]); } "
	requireHelperLow(t, map[string]string{"appended after local": code + "eval(get(['/a','URL'],2));"})
	requireHelperFlow(t, ConfidenceHigh, map[string]string{"remote first": code + "eval(@get(['URL','/a'],2));"})
}

func TestHelperSharedRecursiveArgument(t *testing.T) {
	src := "<?php function get($a,$u){if($x) return get($a,$u);return " + strings.Repeat("file_get_contents($u).", 150) + "'';} eval(get([" + strings.Repeat("1,", 25000) + "],$x));"
	r := Analyze(context.Background(), []byte(src))
	if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Confidence != ConfidenceLow {
		t.Fatalf("%+v", r)
	}
}

func TestRepeatKeyIncludesProjectedAppends(t *testing.T) {
	src := "<?php " + getHelper + "$a['key']='" + testURL + "';$a[]='/local'; get(...$a); $b['key']='" + testURL + "';$b[]='" + testURL + "';get(...$b);"
	root, status, reason := parseSource([]byte(src))
	if status != StatusAnalyzed {
		t.Fatalf("%v: %s", status, reason)
	}
	all := collectScope(root)
	tree, calls := all.declarationTree(), newResolvedCallIndex(all)
	g := newPathGraph(context.Background(), indexDefinitions(root, tree, calls), tree, calls)
	g.helpers = g.indexHelpers(all)
	first := g.enter(0, g.unbound(nil))
	second := g.enter(1, g.unbound(nil))
	if g.repeatKey(first) == g.repeatKey(second) || g.err != nil {
		t.Fatalf("different positional values treated as equal: %v", g.err)
	}
}

func TestHelperImportedNameBudget(t *testing.T) {
	src := "<?php use function " + strings.Repeat("x", 65536) + " as prefix; function get($u){return file_get_contents(prefix($u).$u);} eval(" + strings.Repeat("get($a).", 1500) + "'');"
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	report := Analyze(context.Background(), []byte(src))
	runtime.ReadMemStats(&after)
	if report.Status != StatusAnalyzed || len(report.Results) != 1 || report.Results[0].Confidence != ConfidenceLow {
		t.Fatalf("%+v", report)
	}
	if size := (after.TotalAlloc - before.TotalAlloc) >> 20; size > 64 {
		t.Fatalf("allocated %d MiB for one imported name", size)
	}
}

func TestHelperSpreadPositions(t *testing.T) {
	const wrapper = getHelper + "function w($a){return get(...[...$a,'URL']);} "
	const load = "function load($d,$n){return file_get_contents($d.$n);} function w($d,$n){return load(...[...[$d],$n]);} "
	requireHelperLow(t, map[string]string{
		"outer caller supplies first": wrapper + "eval(w(['/local']));",
		"separate callers":            load + "eval(w('',$local).w('/dir/',$_GET['f']));",
		"separate fragments":          load + "eval(w('ht','x').w('/l','tp://e.test'));",
		"unpacked variadic":           "function get(...$a){return file_get_contents($a[0]);} eval(get(...[...['/a'],'URL']));",
	})
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"outer caller leaves first":  wrapper + "eval(@w([]));",
		"explicit index then spread": "function get($x,$u){return file_get_contents($u);} eval(@get(...[5=>'/local',...['URL']]));",
		"nested reversed":            "function get($x,$u){return file_get_contents($u);} eval(@get(...[...['/local'],'URL']));",
		"separate valid":             load + "eval(@w('ht','tp://e.test'));",
	})
}

func TestHelperReceiverAlternatives(t *testing.T) {
	const method = "class C { function get($u){return file_get_contents($u);} } class D {} "
	requireHelperLow(t, map[string]string{
		"nullable conditional": method + "$c=$x?new D:null; eval($c?->get('URL'));",
		"intersection":         method + "function f(D&E $c){eval($c->get('URL'));}",
		"conditional":          method + "$c=$x?new D:new D; eval($c->get('URL'));",
	})
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"intersection matches": "class C implements D,E { function get($u){return file_get_contents($u);} } function f(D&E $c){eval(@$c->get('URL'));}",
		"conditional matches":  method + "$c=$x?new C:new D; eval(@$c->get('URL'));",
	})
}

func TestHelperSpreadCarriesContent(t *testing.T) {
	const wrapper = getHelper + "function w(...$args){return get(...$args);} "
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"forwarded":        wrapper + "eval(@w(...[...['URL']]));",
		"request":          getHelper + "eval(@get(...$_GET));",
		"variadic request": "function get(...$args){return file_get_contents($args[0]);} eval(@get(...$_GET));",
		"variadic named":   wrapper + "eval(@w(...['u'=>'URL']));",
		"executed":         "function run($u){eval(file_get_contents($u));} function w(...$args){run(...$args);} @w(...['URL']);",
	})
	requireHelperLow(t, map[string]string{
		"forwarded local": wrapper + "eval(w(...[...['/a'],'URL']));",
	})
}

func TestHelperRecursiveDecoderOrder(t *testing.T) {
	requireHelperFlow(t, ConfidenceCertain, map[string]string{
		"later step decodes": "function get($a,$b,$c){if($x) return get($b,$c,'/l'); if($y) return base64_decode(get($b,'/l','/l')); return file_get_contents($a);} eval(@get('/a','/b','URL'));",
	})
	// The decoder raises the unresolved summary independently. It must
	// not raise the argument proof of the other call.
	src := "<?php function get($a,$b){if($x) return base64_decode(get('/l','/l')); return file_get_contents($a);} eval(get('" + testURL + "','/l'));"
	got := analyzedFlow(t, src)
	if got.Confidence != ConfidenceCertain || got.Basis != BasisUnresolved || got.ResolutionOffset != -1 {
		t.Fatalf("decoded summary: %+v", got)
	}
	root, status, reason := parseSource([]byte(src))
	if status != StatusAnalyzed {
		t.Fatalf("%v: %s", status, reason)
	}
	all := collectScope(root)
	paths := filePaths{root: root, tree: all.declarationTree(), calls: newResolvedCallIndex(all)}
	resolved, err := paths.resolveFetches(context.Background(), all)
	if err != nil || len(resolved.returned) != 1 || len(resolved.executed) != 0 {
		t.Fatalf("resolved %+v: %v", resolved, err)
	}
	for span, set := range resolved.returned {
		at := strings.LastIndex(src, "get(")
		if span.start != at || set != setOf(grade{conf: ConfidenceHigh, basis: BasisCallArgument, offset: at}) {
			t.Fatalf("unexpected proof at %v: %+v", span, set)
		}
	}
}

func TestHelperRecursionReusesUnchangedArray(t *testing.T) {
	// Only the small array changes while the lookup table passes through unchanged.
	const body = "function get($table,$a) { if($x) return get($table,[$a[1],$a[2],$a[3],$a[4],$a[5],$a[6],$a[7],$a[0]]); return file_get_contents($a[0]); } "
	src := "<?php " + body + "eval(get([" + strings.Repeat("1,", 120000) + "],['/l','/l','/l','/l','/l','/l','/l','" + testURL + "']));"
	report := Analyze(context.Background(), []byte(src))
	if report.Status != StatusAnalyzed || len(report.Results) != 1 {
		t.Fatalf("%+v", report)
	}
	if got := report.Results[0]; got.Confidence != ConfidenceHigh || got.Basis != BasisCallArgument || got.ResolutionOffset != strings.LastIndex(src, "get(") {
		t.Fatalf("%+v", got)
	}
}

func TestHelperSpreadWritesStayOrdered(t *testing.T) {
	const load = "function load($d,$n){return file_get_contents($d.$n);} "
	const appendArgs = load + "function w($d,$n){$a=[];$a[]=$d;$a[]=$n;return load(...$a);} "
	const indexed = load + "function w($d,$n){$a=[];$a[0]=$d;$a[1]=$n;return load(...$a);} "
	requireHelperLow(t, map[string]string{
		"appends": appendArgs + "eval(w('',$local).w('/dir/',$_GET['f']));",
		"indexes": indexed + "eval(w('',$local).w('/dir/',$_GET['f']));",
	})
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"appends": appendArgs + "eval(@w('ht','tp://e.test'));",
		"indexes": indexed + "eval(@w('ht','tp://e.test'));",
	})
}
