package phptaint

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// Every program here runs what $h fetched, by way of a loop.
var remoteLoops = map[string]string{
	"value":                 `$a = [curl_exec($h)]; foreach ($a as $v) { eval($v); }`,
	"no braces":             `$a = [curl_exec($h)]; foreach ($a as $v) eval($v);`,
	"alt syntax":            `$a = [curl_exec($h)]; foreach ($a as $v): eval($v); endforeach;`,
	"after the loop":        `foreach ([curl_exec($h)] as $v) {} eval($v);`,
	"key":                   `$a = [curl_exec($h) => 1]; foreach ($a as $k => $v) { eval($k); }`,
	"value beside key":      `$a = [curl_exec($h)]; foreach ($a as $k => $v) { eval($v); }`,
	"short list":            `foreach ([[1, curl_exec($h)]] as [$x, $v]) { eval($v); }`,
	"long list":             `foreach ([[1, curl_exec($h)]] as list(, $v)) { eval($v); }`,
	"keyed list":            `foreach ([['c' => curl_exec($h)]] as ['c' => $v]) { eval($v); }`,
	"nested list":           `foreach ([[1, [curl_exec($h)]]] as [$x, [$v]]) { eval($v); }`,
	"list beside key":       `foreach ([[curl_exec($h)]] as $k => [$v]) { eval($v); }`,
	"array element":         `foreach ([curl_exec($h)] as $b['x']) { eval($b['x']); }`,
	"appended element":      `foreach ([curl_exec($h)] as $b[]) {} eval($b[0]);`,
	"property":              `foreach ([curl_exec($h)] as $o->code) { eval($o->code); }`,
	"property as key":       `foreach ([curl_exec($h) => 1] as $o->code => $v) { eval($o->code); }`,
	"direct source":         `foreach (explode('|', curl_exec($h)) as $v) { eval($v); }`,
	"assigned in head":      `foreach ($a = [curl_exec($h)] as $v) { eval($v); }`,
	"head assignment":       `foreach ($a = [curl_exec($h)] as $v) {} eval($a[0]);`,
	"nested loops":          `$a = [[curl_exec($h)]]; foreach ($a as $b) { foreach ($b as $v) { eval($v); } }`,
	"built in a loop":       `$a = [curl_exec($h)]; $c = ''; foreach ($a as $v) { $c .= $v; } eval($c);`,
	"set after its read":    `foreach ($a as $v) { eval($v); } $a = [curl_exec($h)];`,
	"element of an array":   `$a['x'] = [curl_exec($h)]; foreach ($a['x'] as $v) { eval($v); }`,
	"looped property":       `$o->parts = [curl_exec($h)]; foreach ($o->parts as $v) { eval($v); }`,
	"reference":             `$a = ['x']; foreach ($a as &$v) { $v = curl_exec($h); } eval($a[0]);`,
	"reference with key":    `$a = ['x']; foreach ($a as $k => &$v) { $v = curl_exec($h); } eval($a[0]);`,
	"reference property":    `$o->a = ['x']; foreach ($o->a as &$v) { $v = curl_exec($h); } eval($o->a[0]);`,
	"reference in a list":   `$a = [['x']]; foreach ($a as [&$v]) { $v = curl_exec($h); } eval($a[0][0]);`,
	"object":                `$o->code = curl_exec($h); foreach ($o as $v) { eval($v); }`,
	"object as array":       `$o->code = curl_exec($h); foreach ((array) ($o) as $v) { eval($v); }`,
	"object in an object":   `$o->a->code = curl_exec($h); foreach ($o->a as $v) { eval($v); }`,
	"object from outside":   `$o->a->code = curl_exec($h); foreach ($o as $v) { eval($v->code); }`,
	"object by reference":   `foreach ($o as &$v) { $v = curl_exec($h); } eval($o->code);`,
	"written by the loop":   `foreach ([curl_exec($h)] as $o->code) {} foreach ($o as $v) { eval($v); }`,
	"in a function":         `function f($h) { $a = [curl_exec($h)]; foreach ($a as $v) { eval($v); } }`,
	"returned":              `function f($h) { foreach ([curl_exec($h)] as $v) { return $v; } } eval(f($h));`,
	"in a closure":          `$f = function ($h) { foreach ([curl_exec($h)] as $v) { eval($v); } };`,
	"in a method":           `class C { function f($h) { foreach ([curl_exec($h)] as $v) { eval($v); } } }`,
	"included file":         `foreach ([curl_exec($h)] as $v) { file_put_contents('/tmp/x', $v); } include '/tmp/x';`,
	"generator":             `function g($h) { yield curl_exec($h); } foreach (g($h) as $v) { eval($v); }`,
	"generator key":         `function g($h) { yield curl_exec($h) => 1; } foreach (g($h) as $k => $v) { eval($k); }`,
	"generator of many":     `function g($h) { yield from [curl_exec($h)]; } foreach (g($h) as $v) { eval($v); }`,
	"generator of one":      `function g($h) { yield from i($h); } function i($h) { yield curl_exec($h); } foreach (g($h) as $v) { eval($v); }`,
	"generator method":      `class C { function g($h) { $d = curl_exec($h); yield $d; } } foreach ((new C)->g($h) as $v) { eval($v); }`,
	"generator in an index": `function g($h) { $t = curl_exec($h); yield $b[yield $t] = 1; } foreach (g($h) as $v) { eval($v); }`,
	"generator in a return": `function g($h) { $t = curl_exec($h); return $b[yield $t] = 1; } foreach (g($h) as $v) { eval($v); }`,
	"generator deep inside": `function g($h) { $t = curl_exec($h); yield $b[yield $b[yield $t] = 1] = 1; } foreach (g($h) as $v) { eval($v); }`,
	"generator key inside":  `function g($h) { $t = curl_exec($h); yield $b[yield $t => 1] = 1; } foreach (g($h) as $k => $v) { eval($k); }`,
	"generator loop":        `function g($h) { foreach ([curl_exec($h)] as $d) { yield $d; } } foreach (g($h) as $v) { eval($v); }`,
}

func TestForeachCarriesRemoteContent(t *testing.T) {
	for name, src := range remoteLoops {
		t.Run(name, func(t *testing.T) {
			if n := evalFlows(t, src); n != 1 {
				t.Errorf("%d flows, want 1 for:\n%s", n, src)
			}
			r := Analyze(context.Background(), []byte("<?php\n"+src))
			if slices.Contains(r.PrecisionLoss, "unresolvable-assign-target") {
				t.Error("a followed loop is recorded as a loss")
			}
		})
	}
}

func TestForeachCarriesNothingElse(t *testing.T) {
	for name, src := range map[string]string{
		"clean array":         `$b = curl_exec($h); foreach ([1, 2] as $v) { eval($v); }`,
		"body is not looped":  `foreach ([1] as $v) { $b = curl_exec($h); } eval($v);`,
		"by value":            `$a = ['x']; foreach ($a as $v) { $v = curl_exec($h); } eval($a[0]);`,
		"other list item":     `$a = [['x']]; foreach ($a as [&$x, $y]) { $y = curl_exec($h); } eval($a[0][0]);`,
		"other property":      `$o->a = [curl_exec($h)]; foreach ($o->b as $v) { eval($v); }`,
		"longer name":         `$o->ab->c = curl_exec($h); foreach ($o->a as $v) { eval($v); }`,
		"longer variable":     `$ob->c = curl_exec($h); foreach ($o as $v) { eval($v); }`,
		"method of an object": `$this->a = curl_exec($h); foreach ($this->b() as $v) { eval($v); }`,
		"other object":        `$p->code = curl_exec($h); foreach ($o as $v) { eval($v); }`,
		"other function":      `function f($h) { foreach ([curl_exec($h)] as $v) {} } function g($v) { eval($v); }`,
		"closure's own loop":  `$f = function ($h) { foreach ([curl_exec($h)] as $v) {} }; eval($v);`,
		"closure's reference": `$f = function ($b) { foreach ($b as &$v) {} }; $v = curl_exec($h); eval($b);`,
		"write in a yield":    `function g($h) { yield $b[yield $t = 1] = 1; $t = curl_exec($h); } foreach (g($h) as $v) { eval($v); }`,
		"index in a yield":    `function g($h) { $t = curl_exec($h); yield $b[$t] = 1; } foreach (g($h) as $v) { eval($v); }`,
		"generator in one":    `function g($h) { $f = function ($h) { yield curl_exec($h); }; return 'x'; } eval(g($h));`,
		"target index":        `$i = curl_exec($h); foreach ([1] as $b[$i]) {} eval($b);`,
	} {
		t.Run(name, func(t *testing.T) {
			if n := evalFlows(t, src); n != 0 {
				t.Errorf("%d flows, want none for:\n%s", n, src)
			}
		})
	}
}

func TestForeachRaisesDecodedContent(t *testing.T) {
	for name, tc := range map[string]struct {
		src  string
		want Confidence
	}{
		"plain":         {`foreach ([curl_exec($h)] as $v) { eval($v); }`, ConfidenceHigh},
		"decoded head":  {`foreach (unserialize(curl_exec($h)) as $v) { eval($v); }`, ConfidenceCertain},
		"decoded value": {`foreach ([curl_exec($h)] as $v) { eval(base64_decode($v)); }`, ConfidenceCertain},
		"decoded yield": {`function g($h) { yield gzinflate(curl_exec($h)); } foreach (g($h) as $v) { eval($v); }`, ConfidenceCertain},
	} {
		t.Run(name, func(t *testing.T) {
			r := Analyze(context.Background(), []byte("<?php\n"+tc.src))
			if len(r.Results) != 1 || r.Results[0].Confidence != tc.want {
				t.Errorf("results = %+v, want one of confidence %v", r.Results, tc.want)
			}
		})
	}
}

// A loop that cannot be followed says so, but only when it drops something.
func TestForeachTargetWithoutNameMarksLoss(t *testing.T) {
	for name, form := range map[string]string{
		"static property":     `foreach ([VALUE] as Foo::$x) {}`,
		"static key":          `foreach ([VALUE => 1] as Foo::$x => $v) {}`,
		"static in a list":    `foreach ([[1, VALUE]] as [$a, Foo::$x]) {}`,
		"variable variable":   `foreach ([VALUE] as $$n) {}`,
		"property of a call":  `foreach ([VALUE] as $o->b()->c) {}`,
		"static by reference": `foreach (Foo::$x as &$v) { $v = VALUE; }`,
		"list by reference":   `foreach (Foo::$x as [&$v]) { $v = VALUE; }`,
	} {
		t.Run(name, func(t *testing.T) {
			if !hasDroppedTaint(t, "<?php "+strings.Replace(form, "VALUE", "curl_exec($h)", 1)) {
				t.Error("want the marker for remote content")
			}
			if hasDroppedTaint(t, "<?php "+strings.Replace(form, "VALUE", "'x'", 1)) {
				t.Error("want no marker for a literal")
			}
		})
	}
	// PHP discards the write when the loop runs over a call's result.
	if hasDroppedTaint(t, `<?php foreach (items() as &$v) { $v = curl_exec($h); }`) {
		t.Error("want no marker for a temporary value")
	}
}

// The solver and its fallback must agree on every form.
func TestForeachFallbackAgrees(t *testing.T) {
	for name, src := range remoteLoops {
		f := mustParse(t, "<?php "+src)
		if got, want := taintedLocalsFallback(f, summaryTables{}), taintedLocals(f, summaryTables{}); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: fallback = %v, solver = %v", name, got, want)
		}
	}
}

// Many loops over one object with many properties must not multiply.
func TestForeachOverLargeObjectStaysLinear(t *testing.T) {
	const n = 20000
	var src strings.Builder
	src.WriteString("<?php ")
	for i := range n {
		fmt.Fprintf(&src, "$o->p%d = curl_exec($h);", i)
	}
	for i := range n {
		fmt.Fprintf(&src, "foreach ($o as $v%d);", i)
	}
	f := mustParse(t, src.String())
	compiled, ok := compileAssignments(f, summaryTables{})
	if !ok {
		t.Fatal("assignments did not compile")
	}
	origins := 0
	for _, a := range compiled.assignments {
		origins += len(a.origins)
	}
	if origins > 10*n {
		t.Errorf("%d origins for %d statements", origins, 2*n)
	}
	start := time.Now()
	if st := solveAssignments(compiled); len(st) != 2*n {
		t.Errorf("%d tainted names, want %d", len(st), 2*n)
	}
	t.Logf("solved in %s", time.Since(start))
}

// The looped name can be long, so its references must share one copy.
func TestForeachReferencesShareTheirTarget(t *testing.T) {
	const n = 2000
	f := mustParse(t, "<?php foreach ($o->a as ["+strings.Repeat("&$v,", n)+"]) {}")
	compiled, ok := compileAssignments(f, summaryTables{})
	if !ok {
		t.Fatal("assignments did not compile")
	}
	writers := 0
	for _, a := range compiled.assignments {
		if a.target == "o->a" {
			writers++
		}
	}
	if writers != 1 {
		t.Errorf("%d assignments write the looped name, want 1", writers)
	}
}
