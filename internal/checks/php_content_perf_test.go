package checks

import (
	"strings"
	"testing"
	"time"
)

// A file can wrap an assert() argument in tens of thousands of parentheses.
// The classifier must not spend quadratic time (or unbounded stack) peeling
// them: it terminates promptly and leaves a bare request read flagged.
func TestHasCodeEvalPrimitiveDeepParensTerminatesFast(t *testing.T) {
	const depth = 100000
	code := "assert(" + strings.Repeat("(", depth) + "$_GET['x']" + strings.Repeat(")", depth) + ");"

	flagged := runCodeEvalPrimitiveWithTimeout(t, code)
	if !flagged {
		t.Error("deeply paren-wrapped assert($_GET) must stay flagged (fail closed)")
	}
}

func TestHasCodeEvalPrimitiveDeepParensPreservesBoolClassification(t *testing.T) {
	const depth = 100000
	code := "assert(" + strings.Repeat("(", depth) + "is_file($_GET['x'])" + strings.Repeat(")", depth) + ");"

	flagged := runCodeEvalPrimitiveWithTimeout(t, code)
	if flagged {
		t.Error("deeply paren-wrapped assert(is_file($_GET)) wrongly flagged")
	}
}

func runCodeEvalPrimitiveWithTimeout(t *testing.T, code string) bool {
	t.Helper()
	done := make(chan bool, 1)
	go func() {
		done <- phpExpressionsIn(code).hasCodeEvalPrimitiveWithRequest()
	}()

	// The budget separates linear peeling from a runaway scan, and the gap is
	// enormous: a quadratic pass over 100k nesting levels is minutes of work and
	// unbounded recursion dies on the stack. It is deliberately not tight.
	// Wall clock here also pays for the harness, not just the function --
	// measured 0.01s bare against 0.52s under -race with -coverpkg=./internal/...,
	// which instruments the package under test -- and CI runs several package
	// binaries at once, so a few seconds of scheduling delay says nothing about
	// the algorithm.
	const budget = 60 * time.Second
	select {
	case flagged := <-done:
		return flagged
	case <-time.After(budget):
		t.Fatalf("hasCodeEvalPrimitiveWithRequest did not finish within %s on deeply nested parens (quadratic scan / unbounded recursion)", budget)
	}
	return false
}
