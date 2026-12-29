package phptaint

import (
	"context"
	"testing"
)

// The PHP 8 lexer in github.com/VKCOM/php-parser v0.8.2 reads stack[0]
// when a closing brace precedes the first stack allocation. An earlier
// balanced pair leaves that slot allocated even after the stack empties.
func TestUnbalancedCloseBracePanicsUpstream(t *testing.T) {
	panics := func(src string) (p bool) {
		defer func() {
			if r := recover(); r != nil {
				p = true
			}
		}()
		_, _, _ = parseSource([]byte(src))
		return false
	}

	// The minimal trigger, reduced from a 931 KB WooCommerce .mo catalogue.
	if !panics("<?}") {
		t.Error(`upstream parser no longer panics on "<?}" -- see the doc comment`)
	}
	for _, src := range []string{"<?php}", "<?=}", "<? }", "<?\n}", "<?php echo 1; }"} {
		if !panics(src) {
			t.Errorf("upstream parser no longer panics on %q -- see the doc comment", src)
		}
	}
	// Other unbalanced closers are handled cleanly; only "}" pops the state
	// stack. This bounds the defect so a future fix can be recognised.
	for _, src := range []string{"<?{", "<?)", "<?]"} {
		if panics(src) {
			t.Errorf("upstream parser now panics on %q, widening the known defect", src)
		}
	}
}

// TestPublicCorpusPHPBraceLimit covers the nine binary and source files
// listed in docs/src/clean-corpus.md. The keywords are outside the tag.
// Neither sample contains a PHP call.
func TestPublicCorpusPHPBraceLimit(t *testing.T) {
	for _, tc := range []struct {
		name, input string
	}{
		{"binary", "\x00fread\x00include\x00<?}"},
		{"source", "/* fread include <?} */"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := []byte(tc.input)
			report := Analyze(t.Context(), src)
			if report.Status != StatusPanic || report.Reason != "panic: recovered panic during analysis" {
				t.Fatalf("got %s, want the fixed panic diagnostic", report.Status)
			}
			if report.TotalResults != 0 || len(report.Results) != 0 {
				t.Fatal("an incomplete analysis returned findings")
			}
			var stats corpusGateStats
			stats.observe(tc.name, MayBePHPSource(src), report)
			if stats.phpSources != 1 || stats.gaps != 1 || len(stats.panics) != 1 || stats.panics[0] != tc.name {
				t.Fatalf("corpus gate missed the parser limit: %+v", stats)
			}
		})
	}

	const balanced = "fread include <?{}"
	if got := Analyze(t.Context(), []byte(balanced)); got.Status != StatusAnalyzed || got.TotalResults != 0 {
		t.Fatalf("balanced pair returned %s with %d findings", got.Status, got.TotalResults)
	}
	if got := Analyze(t.Context(), []byte(balanced+"}")); got.Status != StatusParseError && got.Status != StatusPartialParse {
		t.Fatalf("extra closer after a balanced pair returned %s, want a syntax gap", got.Status)
	}
}

// TestAnalyzeContainsTheUpstreamPanic proves the package boundary degrades the
// upstream defect to a reported coverage gap instead of propagating it.
func TestAnalyzeContainsTheUpstreamPanic(t *testing.T) {
	src := []byte("<?php $x = curl_exec($c); eval($x); }")
	report := Analyze(context.Background(), src)
	if report.Status != StatusPanic {
		t.Fatalf("status = %s, want %s", report.Status, StatusPanic)
	}
	if len(report.Results) != 0 {
		t.Errorf("a contained panic must carry no findings, got %d", len(report.Results))
	}
	// Exact equality proves that neither the panic value nor any source excerpt
	// can be reflected through this boundary.
	wantReason := StatusPanic.String() + ": recovered panic during analysis"
	if report.Reason != wantReason {
		t.Errorf("report reason = %q, want fixed text %q", report.Reason, wantReason)
	}
}
