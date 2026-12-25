package phptaint

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestWritePathDistinctConstants(t *testing.T) {
	for name, src := range map[string]string{
		"unknown relative binding": `namespace A; file_put_contents(P,curl_exec($c)); include namespace\P;`,
		"namespace shadows global": `namespace A; define('P','/a'); const P='/b'; file_put_contents(P,curl_exec($c)); include \P;`,
		"global write":             `namespace A; define('A\P','/a'); file_put_contents(\P,curl_exec($c)); include P;`,
		"qualified name":           `namespace A; file_put_contents(B\P,curl_exec($c)); include \B\P;`,
		"constant import":          `use const Lib\P; file_put_contents(\P,curl_exec($c)); include P;`,
		"namespace alias":          `use Lib as B; file_put_contents(B\P,curl_exec($c)); include \B\P;`,
		"separate blocks":          `namespace A { const P='/a'; file_put_contents(P,curl_exec($c)); } namespace B { const P='/b'; include P; }`,
		"before import":            `file_put_contents(P,curl_exec($c)); use const Lib\P; include P;`,
		"relative name":            `namespace A {file_put_contents(namespace\P,curl_exec($c));} namespace B {include namespace\P;}`,
		"constant case":            `namespace A; file_put_contents(\A\P,curl_exec($c)); include namespace\p;`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := Analyze(context.Background(), []byte("<?php "+src)); got.Status != StatusAnalyzed || len(got.Results) != 0 {
				t.Fatalf("unexpected report %+v", got)
			}
		})
	}
}

func TestWritePathSameConstant(t *testing.T) {
	for name, src := range map[string]string{
		"undefined falls back":        `namespace A; file_put_contents(ABSPATH.'x.php',curl_exec($c)); include \ABSPATH.'x.php';`,
		"undefined, two namespaces":   `namespace A {file_put_contents(P,curl_exec($c));} namespace B {include P;}`,
		"same unresolved binding":     `namespace A; file_put_contents(P,curl_exec($c)); include P;`,
		"global relative":             `file_put_contents(namespace\P,curl_exec($c)); include \P;`,
		"global fallback":             `namespace A; define('P','/a'); file_put_contents(P,curl_exec($c)); include \P;`,
		"namespace relative":          `namespace A; const P='/a'; file_put_contents(P,curl_exec($c)); include namespace\P;`,
		"qualified name":              `namespace A; file_put_contents(B\P,curl_exec($c)); include \a\b\P;`,
		"constant import in function": `namespace A; use const Lib\{P as Q}; function f(){ file_put_contents(Q.'.php',curl_exec($c)); include \lib\P.'.php'; }`,
		"namespace alias in call":     `use Lib as B; file_put_contents(f(b\P),curl_exec($c)); include f(\lib\P);`,
		"across blocks":               `namespace A {const P='/a'; file_put_contents(P,curl_exec($c));} namespace B {use const A\P; include P;}`,
	} {
		t.Run(name, func(t *testing.T) {
			got := analyzedFlow(t, "<?php "+src)
			if got.Source != "curl_exec" || got.Sink != "include" || got.Confidence != ConfidenceHigh || got.Basis != BasisAlwaysRemote {
				t.Fatalf("unexpected evidence %+v", got)
			}
		})
	}
}

func TestWritePathNameBudget(t *testing.T) {
	for prefix, path := range map[string]string{
		"namespace LONG;":      "P",
		"use const LONG as P;": "P",
		"use LONG as A;":       `A\P`,
	} {
		src := "<?php " + strings.Replace(prefix, "LONG", strings.Repeat("x", 100_000), 1) +
			strings.Repeat("file_put_contents("+path+",curl_exec($c));", 200) + "include 'other';"
		got := Analyze(context.Background(), []byte(src))
		if got.Status != StatusResourceLimit || got.Reason != "resource_limit: locality-state-limit" {
			t.Errorf("%s: expected gap, got %+v", prefix, got)
		}
		got = Analyze(context.Background(), []byte(src+"eval(base64_decode(curl_exec($c)));"))
		if got.Status != StatusAnalyzed || len(got.Results) != 1 || got.Results[0].Confidence != ConfidenceCertain || !slices.Equal(got.PrecisionLoss, []string{"locality-state-limit"}) {
			t.Errorf("%s: expected confirmed flow with limit, got %+v", prefix, got)
		}
	}
}

func TestNameLimitKeepsIndependentPaths(t *testing.T) {
	long := strings.Repeat("x", 100_000)
	var declarations strings.Builder
	for i := range 200 {
		fmt.Fprintf(&declarations, "const K%d=1;", i)
	}
	for name, test := range map[string]struct{ src, source, sink string }{
		"incomplete declarations": {
			"namespace " + long + ";" + declarations.String() +
				"$u='" + testURL + "'; eval(file_get_contents($u));", "file_get_contents", "eval",
		},
		"fully qualified write": {
			"namespace " + long + ";" + strings.Repeat("file_put_contents(P,curl_exec($c));", 200) +
				`file_put_contents(\P,curl_exec($c)); include \P;`, "curl_exec", "include",
		},
		"resolved fetch before long names": {
			"use const " + long + " as P; $u='" + testURL + "'; eval(file_get_contents($u));" +
				strings.Repeat("$v=file_get_contents(P);", 200), "file_get_contents", "eval",
		},
		"resolved fetch": {
			"use const " + long + " as P;" + strings.Repeat("$v=file_get_contents(P);", 200) +
				"$u='" + testURL + "'; eval(file_get_contents($u));", "file_get_contents", "eval",
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(context.Background(), []byte("<?php "+test.src))
			if got.Status != StatusAnalyzed || len(got.Results) != 1 || got.Results[0].Source != test.source || got.Results[0].Sink != test.sink || got.Results[0].Confidence != ConfidenceHigh || !slices.Equal(got.PrecisionLoss, []string{"locality-state-limit"}) {
				t.Fatalf("expected confirmed flow with limit, got %+v", got)
			}
		})
	}
}

func TestNameLimitDoesNotSelectGlobalFallback(t *testing.T) {
	src := "<?php namespace " + strings.Repeat("x", 100_000) + ";" +
		"define('P','" + testURL + "'); const P='/local';" +
		"eval(file_get_contents(P));" + strings.Repeat("$v=file_get_contents(Q);", 200) +
		`file_put_contents(P,curl_exec($c)); include \P;`
	got := Analyze(context.Background(), []byte(src))
	if got.Status != StatusResourceLimit || got.Reason != "resource_limit: locality-state-limit" {
		t.Fatalf("failed name lookup selected the global constant: %+v", got)
	}
}
