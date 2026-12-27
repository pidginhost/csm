package phptaint

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func nested(open, inner, end string, depth int) string {
	return strings.Repeat(open, depth) + inner + strings.Repeat(end, depth)
}

// nestedSinkDepth is far past the limit. With race detection the coverage
// counters slow these tests about 200 times, so there it is just past it.
func nestedSinkDepth() int {
	if testing.CoverMode() != "" {
		return 1_500
	}
	return 12_000
}

// Each sink reads its whole argument, so sinks inside sinks cost the square
// of their depth unless something bounds them.
func TestNestedSinksStayBounded(t *testing.T) {
	depth := nestedSinkDepth()
	for name, src := range map[string]string{
		"assert":            `curl_exec($c); ` + nested("assert(", "$q", ")", depth) + ";",
		"file_put_contents": `curl_exec($c); include $z; ` + nested("file_put_contents('a',", "$q", ")", depth) + ";",
		"fwrite":            `curl_exec($c); include $z; ` + nested("fwrite($h,", "$q", ")", depth) + ";",
		"closures":          `curl_exec($c); ` + nested("eval((function(){", "$q;", "})());", depth),
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(context.Background(), []byte("<?php "+src))
			if got.Status != StatusResourceLimit || !strings.Contains(got.Reason, errNestedSinks.Error()) {
				t.Errorf("status=%v reason=%q results=%v, want the nesting limit", got.Status, got.Reason, got.Results)
			}
		})
	}
}

func TestNestedSinksDoNotHideAFlow(t *testing.T) {
	depth := nestedSinkDepth()
	junk := nested("assert(", "$q", ")", depth) + "; "
	for name, src := range map[string]string{
		"innermost":      nested("assert(", "curl_exec($c)", ")", depth) + ";",
		"beside":         junk + "eval(curl_exec($c));",
		"other scope":    junk + "function f($c) { eval(curl_exec($c)); }",
		"written beside": junk + "file_put_contents('a.php', curl_exec($c)); include 'a.php';",
	} {
		t.Run(name, func(t *testing.T) {
			got := analyzedFlowReport(t, "<?php "+src)
			if !slices.Contains(got.PrecisionLoss, errNestedSinks.Error()) || !slices.IsSorted(got.PrecisionLoss) {
				t.Errorf("precision loss = %v, want %s", got.PrecisionLoss, errNestedSinks)
			}
		})
	}
}

func analyzedFlowReport(t *testing.T, src string) Report {
	t.Helper()
	got := Analyze(context.Background(), []byte(src))
	if got.Status != StatusAnalyzed || len(got.Results) != 1 || got.Results[0].Confidence != ConfidenceHigh {
		t.Fatalf("status=%v reason=%q results=%+v, want one High flow", got.Status, got.Reason, got.Results)
	}
	return got
}

// Ordinary nesting and many large separate sinks are not limited.
func TestNestingLimitSparesOrdinaryFiles(t *testing.T) {
	text := "'" + strings.Repeat("a", 60_000) + "'"
	for name, src := range map[string]string{
		"separate": strings.Repeat("eval("+text+");", 30) + "eval(curl_exec($c));",
		"nested":   "eval((function ($c) { eval(" + text + "); eval(curl_exec($c)); })($c));",
	} {
		t.Run(name, func(t *testing.T) {
			if got := analyzedFlowReport(t, "<?php "+src); slices.Contains(got.PrecisionLoss, errNestedSinks.Error()) {
				t.Errorf("precision loss = %v", got.PrecisionLoss)
			}
		})
	}
}
