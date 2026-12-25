package phptaint

import (
	"context"
	"errors"
	"fmt"
	"runtime"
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
		g.expr(path[0], nil)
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
