package phptaint

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func nestedSpreads(x string, n int) string {
	return strings.Repeat("[...", n) + x + strings.Repeat("]", n)
}

func TestHelperSpreadLimit(t *testing.T) {
	wrap := func(x string) string { return nestedSpreads(x, maxSpreadLevels) }
	const def = "function get($u='URL'){ return file_get_contents($u); } "
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"unknown layout or empty":   def + "eval(@get(...($flag?[]:[...[], $key=>'/l'])));",
		"deep positional candidate": getHelper + "eval(@get(..." + wrap("['/l','URL']") + "));",
		"empty":                     def + "eval(@get(..." + wrap("[]") + "));",
		"short":                     "function get($a,$u='URL'){ return file_get_contents($u); } eval(@get(..." + wrap("['/local']") + "));",
	})
	requireHelperLow(t, map[string]string{
		"prefix": def + "eval(get('/local',..." + wrap("['URL']") + "));",
		"named":  def + "eval(get(..." + wrap("['u'=>'/local']") + "));",
		"filled": def + "eval(get(..." + wrap("['/local']") + "));",
	})
}

func TestHelperRecursionKeepsEarlierProof(t *testing.T) {
	for _, src := range []string{
		"function get($u,$a){if ($x) return get($u,[$a]); return file_get_contents($u);} eval(get('URL',[]));",
		"function get($u,$v,$a){if ($x) return get($v,$u,[$a]); return file_get_contents($u);} eval(get('/l','URL',[]));",
		getHelper + "eval(get('URL')); function f($a){if ($x) return f([$a]);return file_get_contents($a[0]);} eval(f([]));",
	} {
		r := Analyze(context.Background(), []byte("<?php "+strings.ReplaceAll(src, "URL", testURL)))
		if r.Status != StatusAnalyzed || !slices.Contains(r.PrecisionLoss, "locality-state-limit") || !slices.ContainsFunc(r.Results, func(x Result) bool { return x.Confidence == ConfidenceHigh && x.Basis == BasisCallArgument }) {
			t.Errorf("%s\n%+v", src, r)
		}
	}
}

func TestRepeatKeyCountsUnknownAppend(t *testing.T) {
	src := "<?php " + getHelper + "$a[$k]=$x; get(...$a); $b[$k]=$x; $b[]=$x; get(...$b);"
	g := repeatGraph(t, src)
	first, second := g.enter(0, g.unbound(nil)), g.enter(1, g.unbound(nil))
	if g.readArgument(first.args.node, 0, "u", g.unknownNode()) || !g.readArgument(second.args.node, 0, "u", g.unknownNode()) {
		t.Fatal("append should supply the first position")
	}
	if g.repeatKey(first) == g.repeatKey(second) || g.err != nil {
		t.Fatalf("missing and unknown append treated as equal: %v", g.err)
	}
}

func TestHelperArrayRebuildsSettle(t *testing.T) {
	requireHelperLow(t, map[string]string{
		"loop":              "function get($u,$a) { $b=[]; while ($z) $b=[[[[[[[[[[[[$b]]]]]]]]]]]]; if ($x) return get($u,$b); return file_get_contents($u); } eval(get($y,[]));",
		"append or prepend": "function get($a) {if($x) return get([...$a,'/x']); if($y) return get(['/y',...$a]); return file_get_contents($a[0]);} eval(get([]));",
		"rebuilt parameter": "function get($a) { $a=[...$a,'/x']; if ($z) return get($a); return file_get_contents($a[0]); } eval(get([]));",
		"rebuilt variadic":  "function get(...$a) { $a=['/x',...$a]; if ($z) return get(...$a); return file_get_contents($a[0]); } eval(get('/y'));",
		"append twice":      "function get($a) {if($x) return get([...$a,...$a]); return file_get_contents($a[0]);} eval(get(['/l']));",
		"variadic":          "function get(...$a) {if($x) return get(...$a,...$a);return file_get_contents($a[0]);} eval(get('/l'));",
	})
}

func TestRepeatKeyVariadicElementOrder(t *testing.T) {
	// Both orders project the same values at unknown offsets. A direct read of
	// the saved variadic starts a fresh traversal of its argument list.
	pair := func(n int) string {
		return "f(..." + nestedSpreads("[...$e,$x,$y]", n) + "); f(..." + nestedSpreads("[...$e,$y,$x]", n) + ");"
	}
	src := "<?php " + getHelper + "function f(...$a){ get($a); } $e=[]; if ($z) $e=[]; $x='/l'; $y='" + testURL + "'; " +
		pair(maxSpreadLevels-2) + pair(maxSpreadLevels-1)
	g := repeatGraph(t, src)
	key := func(i int32, remote bool) uint64 {
		outer := g.enter(i, g.unbound(nil))
		inner := g.enter(0, outer)
		read := g.unknownNode()
		g.linkKey(g.variable(outer, "a"), arrayKey{known: true, text: "0"}, read)
		if err := g.solve(); err != nil || g.relations.remote(g.nodes[read].relation) != remote {
			t.Fatalf("first element: %+v, %v", g.nodes[read], err)
		}
		return g.repeatKey(inner)
	}
	if key(1, false) == key(2, true) || g.err != nil {
		t.Fatalf("variadic order lost: %v", g.err)
	}
	if key(3, true) != key(4, true) || g.err != nil {
		t.Fatalf("unobservable order still changes the key: %v", g.err)
	}
}

func TestRepeatKeyProjectedCycle(t *testing.T) {
	// Only the projection of each list survives the dynamic key. Reading
	// 'self' exposes the list again, including its original insertion order.
	src := "<?php " + getHelper + "$e=[]; if ($z) $e=[]; $x='/l'; $y='" + testURL + "'; " +
		"$a=[...$e,$x,$y,'self'=>$a]; get([...$a,$k=>1]); " +
		"$b=[...$e,$y,$x,'self'=>$b]; get([...$b,$k=>1]);"
	g := repeatGraph(t, src)
	key := func(i int32, remote bool) uint64 {
		f := g.enter(i, g.unbound(nil))
		v := g.unknownNode()
		g.linkKey(g.variable(f, "u"), arrayKey{known: true, text: "self"}, v)
		if err := g.solve(); err != nil {
			t.Fatal(err)
		}
		read := g.unknownNode()
		g.readArgument(v, 0, "", read)
		if err := g.solve(); err != nil || g.relations.remote(g.nodes[read].relation) != remote {
			t.Fatalf("first element: %+v, %v", g.nodes[read], err)
		}
		return g.repeatKey(f)
	}
	if key(0, false) == key(1, true) || g.err != nil {
		t.Fatalf("cycle lost insertion order: %v", g.err)
	}
}

func TestRepeatKeyOuterIsNotCached(t *testing.T) {
	g := repeatGraph(t, "<?php ;")
	a, as := g.newArray()
	b, bs := g.newArray()
	g.store(as, arrayKey{known: true, text: "inner"}, b)
	g.store(bs, arrayKey{known: true, text: "outer"}, a)
	if err := g.solve(); err != nil {
		t.Fatal(err)
	}
	g.repeatKey(&frame{args: boundArgs{node: a}})
	if _, ok := g.repeatSites[siteDepth{site: as, depth: maxRepeatDepth}]; !ok || g.err != nil {
		t.Fatalf("missing complete key: %v", g.err)
	}
	for at := range g.repeatSites {
		if at.site == bs {
			t.Fatal("cached a key referring to its outer array")
		}
	}
}

func repeatGraph(t *testing.T, src string) *pathGraph {
	t.Helper()
	root, status, reason := parseSource([]byte(src))
	if status != StatusAnalyzed {
		t.Fatalf("%v: %s", status, reason)
	}
	all := collectScope(root)
	tree, calls := all.declarationTree(), newResolvedCallIndex(all)
	g := newPathGraph(context.Background(), indexDefinitions(root, tree, calls), tree, calls)
	g.helpers = g.indexHelpers(all)
	return g
}
