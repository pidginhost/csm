package checks

import (
	"strings"
	"testing"
)

func TestSieveTestNestingIsBounded(t *testing.T) {
	negated := func(pairs int) []sieveToken { return tokenizeSieve(strings.Repeat("not ", 2*pairs) + "true") }
	if !sieveTestMatchesAll(negated(100)) {
		t.Error("200 negations are not evaluated")
	}
	// Past the limit the test counts as conditional, never as one that cannot match.
	budget := newFilterBudget()
	budget.steps = 1 << 40
	if got := budget.sieveExpressionTruth(negated(5000), 0); got != sieveConditional {
		t.Errorf("10000 negations gave %v", got)
	}
}

func TestTranslationCacheNestingIsBounded(t *testing.T) {
	nested := func(depth int) []byte {
		return []byte("<?php return " + strings.Repeat("[", depth) + strings.Repeat("]", depth) + ";")
	}
	if !IsWPTranslationCacheBytesComplete(nested(8), true) {
		t.Error("eight levels are refused")
	}
	if IsWPTranslationCacheBytesComplete(nested(1000), true) {
		t.Error("a thousand levels count as a harmless file")
	}
}
