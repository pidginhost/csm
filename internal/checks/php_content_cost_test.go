package checks

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// phpContentFloodSize is half the analysis window. With race detection the
// coverage counters slow the scan about 50 times, so there it is smaller, but
// still past the scan budget.
func phpContentFloodSize() int {
	if testing.CoverMode() != "" {
		return phpContentReadSize / 8
	}
	return phpContentReadSize / 2
}

// A tenant can repeat any of these shapes through the whole analysis window.
// Reading the rest of the file again for each one takes minutes there.
func TestPHPContentAnalysisCostIsBounded(t *testing.T) {
	// With race detection CI needs about 10 seconds for the slowest shape.
	// Before the cost was bounded, over half of them took 20 to over 100
	// seconds on a machine five times faster.
	limit := 20 * time.Second
	if testing.CoverMode() != "" {
		limit = time.Minute
	}
	const gates = "<?php base64_decode($x); call_user_func($x);\n"
	for _, shape := range []string{
		"call_user_func('gzinflate',",
		"preg_replace('/a/e',$a,$b);",
		"call_user_func(",
		"call_user_func_array($a,",
		"$a=",
		"$a.=($b.",
		"$a=\"\\x41\".(",
		"$a=1;call_user_func($a);",
		"call_user_func(<<<A\n(\nA);",
		"$GLOBALS[#[",
		"\"${/*",
		"\"${#\n#",
		"<<<A\n${",
		"$_GET[a](",
		"$a=$_GET[",
		"$a=$a?$a:",
		"$a=(((",
		"($a)(",
		"$a[$a",
		"$a.=$_GET[1].",
		"foreach($_GET as $a)$a(",
		"function(){$a=",
		"`{$a[`$a",
		"array_map($a?",
	} {
		src := gates + strings.Repeat(shape, phpContentFloodSize()/len(shape))
		start := time.Now()
		PHPContentIndicators([]byte(src))
		took := time.Since(start)
		t.Logf("%q: %v", shape, took)
		if took > limit {
			t.Errorf("%q: %v for %d bytes", shape, took, len(src))
		}
	}
}

// Past the scan budget the detectors must report more, never less.
func TestPHPContentFloodHidesNothing(t *testing.T) {
	parallelWithoutCoverage(t)
	size := phpContentFloodSize()
	flood := func(shape string) string { return strings.Repeat(shape, size/len(shape)) }
	nested := func(open, inner string) string {
		n := size / (len(open) + 1)
		return strings.Repeat(open, n) + inner + strings.Repeat(")", n)
	}
	const (
		callback = "exec/decoder function name passed as a callback"
		preg     = "preg_replace with /e modifier (code execution)"
		target   = "call_user_func with obfuscated function names"
		hidden   = `call_user_func("\x65"."\x78"."\x65", 1);`
	)
	// Only the first argument counts towards the budget. Nest the calls
	// there so the detector must use the whole line to see the last target.
	targets := nested("call_user_func(", "$a") + ";" + hidden
	if !slices.Contains(phpCallUserFuncTargetArgs(targets), targets) {
		t.Error("call targets did not exhaust the scan budget and fall back to the whole line")
	}
	for name, tc := range map[string]struct{ code, want string }{
		"unclosed decoders":  {flood("call_user_func('gzinflate',") + "$_POST['x']", callback},
		"nested decoders":    {nested("call_user_func('gzinflate',", "$_POST['x']"), callback},
		"request after them": {nested("call_user_func('gzinflate',", "1") + ";array_map('gzinflate', $_POST);", callback},
		"exec after them":    {flood("call_user_func('gzinflate',") + "array_map('system', $x);", callback},
		"many preg_replace":  {flood("preg_replace('/a/e','b',1);") + "$z=$_POST['x'];preg_replace('/a/e',$z,1);", preg},
		"call targets":       {hidden + flood("call_user_func_array($a,"), target},
		"nested targets":     {targets, target},
		// These indirect inputs need the conservative checks after the budget runs out.
		"callback variable": {nested("call_user_func('gzinflate',", "1") + ";$z=$_POST;array_map('gzinflate', $z);", callback},
		"preg variable":     {flood("preg_replace('/a/e','b',1);") + "extract($_POST);preg_replace('/a/e',$z,1);", preg},
	} {
		if got := PHPContentIndicators([]byte("<?php " + tc.code)); !slices.Contains(got, tc.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
	for name, code := range map[string]string{
		"decoders without request input":     nested("call_user_func('gzinflate',", "1"),
		"preg_replace without request input": flood("preg_replace('/a/e',$a,$b);"),
	} {
		if got := PHPContentIndicators([]byte("<?php " + code)); len(got) != 0 {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestHexNameAssignmentsInNestedExpressions(t *testing.T) {
	const hidden = `"\x65"."\x78"."\x65"`
	for code, want := range map[string]bool{
		`$a = $b = ` + hidden + `; call_user_func($a, 1);`:             true,
		`$a = $b = ` + hidden + `; call_user_func($b, 1);`:             true,
		`$a = f($b = "x", ` + hidden + `); call_user_func($a);`:        true,
		`$a = f($b = "x", ` + hidden + `); call_user_func($b);`:        false,
		`$a = "\x65"; $a .= "\x78"; $a .= "\x65"; call_user_func($a);`: true,
		`$a = ` + hidden + `; $a = "x"; call_user_func($a);`:           false,
		`call_user_func($a); $a = ` + hidden + `;`:                     false,
	} {
		if got := phpExpressionsIn(code).hasCallUserFuncHexNameBuild(); got != want {
			t.Errorf("%s: %t, want %t", code, got, want)
		}
	}
}

func TestHeredocIndexMatchesTheScan(t *testing.T) {
	const code = "<<<A\nx\n  A;\n<<<'B'\r\nAB\n\tB)\n<<<A\nA1\nBA\rA\n<<<D\n{$a[\"\nD\"][<<<E\nD\nE]}\nD;<<<C\nnever"
	ends := indexPHPHeredocEnds(code)
	opened := 0
	for i := range code {
		if label, body, ok := phpHeredocOpen(code, i); ok {
			opened++
			if got, want := ends.find(code, body), phpHeredocEnd(code, body, label); got != want {
				t.Errorf("heredoc at %d ends at %d, want %d", i, got, want)
			}
		}
	}
	if opened != 6 {
		t.Errorf("%d heredocs, want 6", opened)
	}
}
