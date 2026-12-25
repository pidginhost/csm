package phptaint

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// resolveWithin resolves the file's fetches within the given limits and
// returns what it used of each.
func resolveWithin(ctx context.Context, t *testing.T, src string, maxState, maxSteps int) (state, steps int, err error) {
	t.Helper()
	root, status, reason := parseSource([]byte(src))
	if status != StatusAnalyzed {
		t.Fatalf("parse status %v: %s", status, reason)
	}
	all := collectScope(root)
	tree, calls := all.declarationTree(), newResolvedCallIndex(all)
	g := newPathGraph(ctx, indexDefinitions(root, tree, calls), tree, calls)
	g.maxState, g.maxSteps = maxState, maxSteps
	for _, call := range undecidedFetches(all) {
		path, _ := boundArg(call.Args, 0, "filename")
		g.expr(path[0], g.unbound(nil))
	}
	err = g.solve()
	return g.state, g.steps, err
}

func TestLocalityStepsAreBounded(t *testing.T) {
	const src = "<?php $a = 'ht'; $a .= 'tp://x'; $b = [$a]; foreach ($b as $u) { eval(file_get_contents($u)); }"
	ctx := context.Background()
	state, steps, err := resolveWithin(ctx, t, src, maxLocalityState, maxLocalitySteps)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = resolveWithin(ctx, t, src, state, steps); err != nil {
		t.Errorf("exactly at both limits: %v", err)
	}
	// Every smaller budget must end in the limit error, never in a partial
	// answer or a panic.
	for limit := 10; limit < steps; limit++ {
		if _, _, err = resolveWithin(ctx, t, src, state, limit); !errors.Is(err, errLocalityState) {
			t.Fatalf("%d of %d steps: err = %v, want %v", limit, steps, err, errLocalityState)
		}
	}
	for limit := 10; limit < state; limit++ {
		if _, _, err = resolveWithin(ctx, t, src, limit, steps); !errors.Is(err, errLocalityState) {
			t.Fatalf("%d of %d stored: err = %v, want %v", limit, state, err, errLocalityState)
		}
	}
	report := incomplete(errLocalityState)
	if report.Status != StatusResourceLimit || report.Reason != "locality-state-limit" {
		t.Errorf("report = %+v", report)
	}
}

func TestLocalityStopsWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := resolveWithin(ctx, t, "<?php eval(file_get_contents($u));", maxLocalityState, maxLocalitySteps); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want canceled", err)
	}
	// A long resolution must notice on the way, not only at its end.
	src := "<?php $u='a'" + strings.Repeat(".'a'", 20_000) + "; eval(file_get_contents($u));"
	if _, steps, err := resolveWithin(ctx, t, src, maxLocalityState, maxLocalitySteps); !errors.Is(err, context.Canceled) || steps > 10_000 {
		t.Errorf("err = %v after %d steps, want canceled early", err, steps)
	}
}

// Text around the address, however much of it, must not lower the grade.
func TestLongPathsStillResolve(t *testing.T) {
	const n = 20_000
	var chain, reversed, elements, writes, calls strings.Builder
	for i := range n {
		fmt.Fprintf(&chain, "$v%d=$v%d;", i, i+1)
		fmt.Fprintf(&reversed, "$v%d=$v%d;", i+1, i)
		fmt.Fprintf(&writes, "$a['k%d']=$a['m%d'].'/x';", i, i)
		fmt.Fprintf(&elements, "'k%d'=>'/x%d',", i, i)
		fmt.Fprintf(&calls, "$p%d=file_get_contents($q%d);", i, i)
	}
	for name, src := range map[string]string{
		"concatenation":       "$u='http://x'" + strings.Repeat(".'a'", 10*n) + ";",
		"scheme at the end":   "$u='a'" + strings.Repeat(".'a'", 10*n) + ".'http://x';",
		"nested parentheses":  "$u=" + strings.Repeat("(", n) + "'http://x'" + strings.Repeat(")", n) + ";",
		"nested ternaries":    "$u=" + strings.Repeat("$c?'/x':(", n) + "'http://x'" + strings.Repeat(")", n) + ";",
		"nested assignments":  strings.Repeat("$u=", n) + "'http://x';",
		"copy chain":          strings.Replace(chain.String(), "$v0", "$u", 1) + fmt.Sprintf("$v%d='http://x';", n),
		"copy chain reversed": "$v0='http://x';" + reversed.String() + fmt.Sprintf("$u=$v%d;", n),
		"large array":         "$a=[" + elements.String() + "'u'=>'http://x']; $u=$a[$k];",
		"many element writes": writes.String() + "$a['u']='http://x'; $u=$a['u'];",
		"long text":           "$u='" + strings.Repeat("a", 1<<20) + "http://x';",
		"nested array":        "$a=" + strings.Repeat("[", n) + "'http://x'" + strings.Repeat("]", n) + "; $u=$a" + strings.Repeat("[0]", n) + ";",
		"unrelated code":      calls.String() + "$u='http://x';",
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			got := analyzedFlow(t, "<?php "+src+" eval(file_get_contents($u));")
			if got.Confidence != ConfidenceHigh || got.Basis != BasisLiteral {
				t.Errorf("confidence=%v basis=%s, want high literal", got.Confidence, got.Basis)
			}
			t.Logf("%v", time.Since(start))
		})
	}
}

// Files built to make resolution expensive must end quickly and in little
// memory, as an answer or as a visible gap.
func TestHostileFetchPathsStayCheap(t *testing.T) {
	const n = 3000
	var dense, appends, arrays strings.Builder
	for i := range n {
		fmt.Fprintf(&dense, "$a%d=$a%d.$a%d;$a%d=$a%d;", i, (i*7+1)%n, (i*13+5)%n, i, (i*31+2)%n)
		fmt.Fprintf(&appends, "$u.=$c?'%s':$u;", []string{"h", "t", "p", "s", ":", "f", "d", "a", "i", "n", "u"}[i%11])
		fmt.Fprintf(&arrays, "$a%d=[$a%d,$a%d];$a%d=$a%d[$k];", i, (i*7+1)%n, (i*13+5)%n, i, (i*31+2)%n)
	}
	for name, src := range map[string]string{
		"dense copies":       dense.String() + "$a0='h';$a1='tt';$a2='p:/';$u=$a5;",
		"mixed appends":      appends.String(),
		"arrays of arrays":   arrays.String() + "$a0='x';$u=$a5;",
		"growing references": strings.Repeat("$a=[$a,$b];$b=[$b,$a];$a=&$b[$k];", n) + "$u=$a;",
	} {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			start := time.Now()
			report := Analyze(context.Background(), []byte("<?php "+src+" eval(file_get_contents($u));"))
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			t.Logf("%v %s in %v, %d MiB allocated", report.Status, report.Reason, elapsed, (after.TotalAlloc-before.TotalAlloc)>>20)
			if report.Status != StatusAnalyzed && report.Reason != "resource_limit: locality-state-limit" {
				t.Errorf("status=%v reason=%q", report.Status, report.Reason)
			}
		})
	}
}

// exhaustingPath is code whose path resolution hits a limit.
func exhaustingPath() string {
	const n = 3000
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "$a%d=[$a%d,$a%d];$a%d=$a%d[$k];", i, (i*7+1)%n, (i*13+5)%n, i, (i*31+2)%n)
	}
	return b.String() + "$u=$a5;"
}

// Running out of budget must not hide what the rest of the analysis proves,
// or padding a file would silence it.
func TestLimitsKeepProvenFlows(t *testing.T) {
	deep := "'/tmp/x'" + strings.Repeat(".''", maxAnalysisDepth)
	for name, test := range map[string]struct{ src, marker string }{
		"state":                        {exhaustingPath() + "$x=file_get_contents($u); eval(curl_exec($c));", "locality-state-limit"},
		"state, sorted":                {exhaustingPath() + "$x=file_get_contents($u); $$q=1; eval(curl_exec($c));", "locality-state-limit"},
		"state, in a method":           {exhaustingPath() + "$x=file_get_contents($u); class C { function f() { eval(curl_exec($c)); } }", "locality-state-limit"},
		"depth, write":                 {"$c=curl_exec($h); file_put_contents(" + deep + ",$c); eval($c);", "locality-depth-limit"},
		"depth, include":               {"$c=curl_exec($h); file_put_contents('/tmp/x',$c); include " + deep + "; eval($c);", "locality-depth-limit"},
		"depth, after a dropped value": {"C::$x=curl_exec($h); function f() { $c=curl_exec($h); file_put_contents(" + deep + ",$c); include '/x'; } function g() { eval(curl_exec($h)); }", "locality-depth-limit"},
		"depth, elsewhere":             {"function f() { $c=curl_exec($h); file_put_contents(" + deep + ",$c); include '/x'; } function g() { eval(curl_exec($h)); }", "locality-depth-limit"},
	} {
		report := Analyze(context.Background(), []byte("<?php "+test.src))
		if report.Status != StatusAnalyzed || len(report.Results) != 1 || report.Results[0].Confidence != ConfidenceHigh {
			t.Errorf("%s: status=%v reason=%q results=%+v, want the proven flow", name, report.Status, report.Reason, report.Results)
			continue
		}
		if !slices.Contains(report.PrecisionLoss, test.marker) || !slices.IsSorted(report.PrecisionLoss) {
			t.Errorf("%s: precision loss = %v, want sorted with %s", name, report.PrecisionLoss, test.marker)
		}
	}
	// With nothing proven the file is a gap: a Low flow could be a hidden High.
	report := Analyze(context.Background(), []byte("<?php "+exhaustingPath()+"eval(file_get_contents($u));"))
	if report.Status != StatusResourceLimit || report.Reason != "resource_limit: locality-state-limit" {
		t.Errorf("unproven: status=%v reason=%q", report.Status, report.Reason)
	}
}

// Names and class lists are shared by many reads, so the cost of combining
// them has to be bounded apart from the file size.
func TestHostileNamesStayCheap(t *testing.T) {
	const n = 20_000
	long := strings.Repeat("a", 200_000)
	var consts, reads, classes, parents strings.Builder
	for i := range n {
		fmt.Fprintf(&consts, "const C%d=1;", i)
		fmt.Fprintf(&reads, "$u=$c?D\\C%d:$u;", i)
		parents.WriteString("A,")
		if i < n/3 { // below maxDeclarations
			classes.WriteString("class A extends A{}")
		}
	}
	const fetch = "eval(file_get_contents($u));"
	for name, src := range map[string]string{
		"long namespace":        "namespace " + long + ";" + consts.String() + "$u=C1;" + fetch,
		"long namespace, reads": "namespace " + long + ";" + strings.ReplaceAll(reads.String(), "D\\", "") + fetch,
		"long import":           "use " + long + " as D;" + reads.String() + fetch,
		"one class many times":  classes.String() + "$u=A::X;" + fetch,
		"static on the same":    classes.String() + "class B extends A { function f() { $u=static::X; " + fetch + " } }",
		"one parent many times": classes.String() + "class B extends A implements " + parents.String() + "A { function f() { $u=parent::X; " + fetch + " } }",
	} {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			report := Analyze(context.Background(), []byte("<?php "+src))
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			allocated := (after.TotalAlloc - before.TotalAlloc) >> 20
			t.Logf("%v %s in %v, %d MiB allocated", report.Status, report.Reason, elapsed, allocated)
			if report.Status != StatusAnalyzed && report.Reason != "resource_limit: locality-state-limit" {
				t.Errorf("status=%v reason=%q", report.Status, report.Reason)
			}
			// Names that could not be built must not read as unknown ones.
			if strings.HasPrefix(name, "long") && report.Status != StatusResourceLimit {
				t.Errorf("status=%v, want a visible gap", report.Status)
			}
			if allocated > 400 {
				t.Errorf("%d MiB allocated for a %d KiB file", allocated, len(src)>>10)
			}
		})
	}
}

// A path too deep to compare must be a gap when it decides whether a download
// is executed, and cost nothing otherwise.
func TestDeepWritePathIsAVisibleGap(t *testing.T) {
	deep := "'/tmp/x'" + strings.Repeat(".''", maxAnalysisDepth)
	for name, src := range map[string]string{
		"both":    "$c=curl_exec($h); file_put_contents(" + deep + ",$c); include " + deep + ";",
		"write":   "$c=curl_exec($h); file_put_contents(" + deep + ",$c); include '/tmp/x';",
		"include": "$c=curl_exec($h); file_put_contents('/tmp/x',$c); include " + deep + ";",
	} {
		report := Analyze(context.Background(), []byte("<?php "+src))
		if report.Status != StatusResourceLimit || report.Reason != "resource_limit: locality-depth-limit" {
			t.Errorf("%s: status=%v reason=%q, want the depth gap", name, report.Status, report.Reason)
		}
	}
	report := Analyze(context.Background(), []byte("<?php file_put_contents("+deep+",'x'); include "+deep+"; echo curl_exec($h);"))
	if report.Status != StatusAnalyzed || len(report.Results) != 0 {
		t.Errorf("no download written: %+v, want analyzed without a flow", report)
	}
}

// Every call of a helper runs its body again. Long names and keys in it must
// not be copied each time, and must not hide what is proven without them.
func TestLongNamesInHelpersStayCheap(t *testing.T) {
	long := strings.Repeat("k", 300_000)
	for name, decl := range map[string]string{
		"key read":     "function get($o) { return file_get_contents($o['" + long + "']); }",
		"key written":  "function get($u) { $a['" + long + "']=$u; return file_get_contents($a['" + long + "']); }",
		"key in list":  "function get($u) { ['" + long + "'=>$v]=$u; return file_get_contents($v); }",
		"variable":     "function get($u) { $" + long + "=$u; return file_get_contents($" + long + "); }",
		"reference":    "function get($u) { $" + long + "=&$u[1]; return file_get_contents($" + long + "); }",
		"parameter":    "function get($" + long + ") { return file_get_contents($" + long + "); }",
		"named":        "function f($" + long + ") { return file_get_contents($" + long + "); } function get($u) { return f(" + long + ": $u); }",
		"spread names": "function f($a='/l') { return file_get_contents($a); } function get($u) { return f(...['" + long + "'=>$u]); }",
		"text":         "function get($u) { return file_get_contents('" + long + "'.$u); }",
		"escaped text": `function get($u) { return file_get_contents("\x61` + long + `".$u); }`,
		"interpolated": `function get($u) { return file_get_contents("\x61` + long + `$u"); }`,
		"heredoc":      "function get($u) { return file_get_contents(<<<TXT\n  " + long + "$u\n  TXT); }",
		"constant":     "function get($u) { return file_get_contents(" + long + ".$u); }",
		"class":        "function get($u) { return file_get_contents(C::" + long + ".$u); }",
	} {
		t.Run(name, func(t *testing.T) {
			src := "<?php " + decl + strings.Repeat("eval(get($x));", 3000) + "eval(curl_exec($c));"
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			report := Analyze(context.Background(), []byte(src))
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			allocated := (after.TotalAlloc - before.TotalAlloc) >> 20
			t.Logf("%v %v in %v, %d MiB allocated", report.Status, report.PrecisionLoss, elapsed, allocated)
			if allocated > 200 {
				t.Errorf("%d MiB allocated for a %d KiB file", allocated, len(src)>>10)
			}
			if !slices.ContainsFunc(report.Results, func(r Result) bool { return r.Source == "curl_exec" && r.Confidence == ConfidenceHigh }) {
				t.Errorf("status=%v results=%+v, want the proven flow", report.Status, report.Results)
			}
		})
	}
}
