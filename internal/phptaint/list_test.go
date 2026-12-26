package phptaint

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Every program here runs what $h fetched, by way of a list assignment.
var remoteLists = map[string]string{
	"long":                    `list($a, $v) = [1, curl_exec($h)]; eval($v);`,
	"short":                   `[$a, $v] = [1, curl_exec($h)]; eval($v);`,
	"first":                   `[$v, $a] = [curl_exec($h), 1]; eval($v);`,
	"skipped":                 `list(, , $v) = [1, 2, curl_exec($h)]; eval($v);`,
	"keyed":                   `['c' => $v] = ['c' => curl_exec($h)]; eval($v);`,
	"nested":                  `[$a, [$b, $v]] = [1, [2, curl_exec($h)]]; eval($v);`,
	"mixed nesting":           `list($a, list('c' => $v)) = [1, ['c' => curl_exec($h)]]; eval($v);`,
	"from a call":             `list($a, $v) = explode('|', curl_exec($h)); eval($v);`,
	"from a variable":         `$r = curl_exec($h); $p = explode('|', $r); [$a, $v] = $p; eval($v);`,
	"set after its read":      `eval($v); [$v] = [curl_exec($h)];`,
	"element":                 `[$b['x']] = [curl_exec($h)]; eval($b['x']);`,
	"appended element":        `[$b[]] = [curl_exec($h)]; eval($b[0]);`,
	"property":                `[$o->code] = [curl_exec($h)]; eval($o->code);`,
	"swap":                    `$a = curl_exec($h); $b = 'x'; [$a, $b] = [$b, $a]; eval($b);`,
	"value of the list":       `$x = [$a] = [curl_exec($h)]; eval($x[0]);`,
	"chained":                 `[$a] = [$v] = [curl_exec($h)]; eval($v);`,
	"chained outer":           `[$v] = [$a] = [curl_exec($h)]; eval($v);`,
	"inside an expression":    `eval(([$a] = [curl_exec($h)])[0]);`,
	"in a condition":          `if ([$v] = [curl_exec($h)]) { eval($v); }`,
	"assigned on the right":   `[$a] = [$v = curl_exec($h)]; eval($v);`,
	"passed on by a loop":     `foreach ([[curl_exec($h)]] as $r) { [$v] = $r; eval($v); }`,
	"passed on to a loop":     `[$r] = [[curl_exec($h)]]; foreach ($r as $v) { eval($v); }`,
	"reference":               `$a = ['x']; [&$v] = $a; $v = curl_exec($h); eval($a[0]);`,
	"nested reference":        `$a = [['x']]; [[&$v]] = $a; $v = curl_exec($h); eval($a[0][0]);`,
	"reference to an element": `$o->a = ['x']; [&$v] = $o->a; $v = curl_exec($h); eval($o->a[0]);`,
	"object as array":         `$o->code = curl_exec($h); ['code' => $v] = (array) $o; eval($v);`,
	"returned":                `function f($h) { [$v] = [curl_exec($h)]; return $v; } eval(f($h));`,
	"in a method":             `class C { function f($h) { [$v] = [curl_exec($h)]; eval($v); } }`,
	"in a closure":            `$f = function ($h) { [$v] = [curl_exec($h)]; eval($v); };`,
	"included file":           `[$v] = [curl_exec($h)]; file_put_contents('/tmp/x', $v); include '/tmp/x';`,
}

func TestListCarriesRemoteContent(t *testing.T) {
	for name, src := range remoteLists {
		t.Run(name, func(t *testing.T) {
			if n := evalFlows(t, src); n != 1 {
				t.Errorf("%d flows, want 1 for:\n%s", n, src)
			}
			r := Analyze(context.Background(), []byte("<?php\n"+src))
			if slices.Contains(r.PrecisionLoss, "unresolvable-assign-target") {
				t.Error("a followed list is recorded as a loss")
			}
		})
	}
}

func TestListCarriesNothingElse(t *testing.T) {
	for name, src := range map[string]string{
		"clean array":         `$b = curl_exec($h); [$a, $v] = ['x', 'y']; eval($v);`,
		"by value":            `$a = ['x']; [$v] = $a; $v = curl_exec($h); eval($a[0]);`,
		"other list item":     `$a = ['x', 'y']; [&$x, $y] = $a; $y = curl_exec($h); eval($a[0]);`,
		"right side reads it": `[$a] = [$v]; $a = curl_exec($h); eval($v);`,
		"target index":        `$i = curl_exec($h); [$b[$i]] = ['x']; eval($b);`,
		"list key":            `$k = curl_exec($h); [$k => $v] = ['x' => 'y']; eval($v);`,
		"other function":      `function f($h) { [$v] = [curl_exec($h)]; } function g($v) { eval($v); }`,
		"closure's reference": `$f = function ($b) { [&$v] = $b; }; $v = curl_exec($h); eval($b);`,
		"other object":        `$p->code = curl_exec($h); [$v] = (array) $o; eval($v);`,
	} {
		t.Run(name, func(t *testing.T) {
			if n := evalFlows(t, src); n != 0 {
				t.Errorf("%d flows, want none for:\n%s", n, src)
			}
		})
	}
}

func TestListRaisesDecodedContent(t *testing.T) {
	for name, tc := range map[string]struct {
		src  string
		want Confidence
	}{
		"plain":            {`[$v] = [curl_exec($h)]; eval($v);`, ConfidenceHigh},
		"decoded right":    {`[$v] = unserialize(curl_exec($h)); eval($v);`, ConfidenceCertain},
		"decoded value":    {`[$v] = [curl_exec($h)]; eval(base64_decode($v));`, ConfidenceCertain},
		"decoded list":     {`$v = base64_decode(([$a] = [curl_exec($h)])[0]); eval($v);`, ConfidenceCertain},
		"decoded outside":  {`$b = base64_decode(([$v] = [curl_exec($h)])[0]); eval($v);`, ConfidenceHigh},
		"decoded sideways": {`[$v, $a] = [curl_exec($h), base64_decode('eA==')]; eval($v);`, ConfidenceHigh},
	} {
		t.Run(name, func(t *testing.T) {
			r := Analyze(context.Background(), []byte("<?php\n"+tc.src))
			if len(r.Results) != 1 || r.Results[0].Confidence != tc.want {
				t.Errorf("results = %+v, want one of confidence %v", r.Results, tc.want)
			}
		})
	}
}

// A target without a name says so, but only when it drops something.
func TestListTargetWithoutNameMarksLoss(t *testing.T) {
	for name, form := range map[string]string{
		"static property":     `list($a, Foo::$x) = [1, VALUE];`,
		"nested static":       `[[$a, Foo::$x]] = [[1, VALUE]];`,
		"variable variable":   `[$$n] = [VALUE];`,
		"property of a call":  `[$o->b()->c] = [VALUE];`,
		"static by reference": `[&$v] = Foo::$x; $v = VALUE;`,
		"nested reference":    `[$a, [&$v]] = Foo::$x; $v = VALUE;`,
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
}

// The solver and its fallback must agree on every form.
func TestListFallbackAgrees(t *testing.T) {
	for name, src := range remoteLists {
		f := mustParse(t, "<?php "+src)
		if got, want := taintedLocalsFallback(f, summaryTables{}), taintedLocals(f, summaryTables{}); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: fallback = %v, solver = %v", name, got, want)
		}
	}
}
