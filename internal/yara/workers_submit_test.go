//go:build yara

package yara_test

import (
	"slices"
	"strings"
	"testing"
)

// A verdict can come from another branch. Check the actual submission
// spans, since the rule measures distance from the start of each match.
func TestWorkersSubmitSpans(t *testing.T) {
	rules := shippedRule(t, "phishing_credential_exfil")
	defer rules.Destroy()

	type span struct{ offset, length uint64 }
	var want, got []span
	var page strings.Builder
	page.WriteString("\u00e9 <input type=password>\n")
	for _, branch := range []struct {
		start string
		gap   int
	}{
		{".workers.dev/q=' +", 120},
		{"fetch(", 300},
		{".src =", 200},
	} {
		prefix := branch.start + strings.Repeat(" ", branch.gap)
		for _, word := range []string{"PaSs", "PWD", ".kEy", ".Value", "val (", "FormData", "serialize"} {
			match := prefix + word
			want = append(want, span{uint64(page.Len()), uint64(len(match))})
			page.WriteString(match + ");\n")
		}
		for _, miss := range []string{"pas", "pw", ".keys", "key", "value", " pass"} {
			page.WriteString(prefix + miss + ");\n")
		}
	}

	results, err := rules.Scan([]byte(page.String()))
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range results.MatchingRules() {
		for _, pattern := range rule.Patterns() {
			if pattern.Identifier() == "$submit" {
				for _, match := range pattern.Matches() {
					got = append(got, span{match.Offset(), match.Length()})
				}
			}
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("submission spans = %v, want %v", got, want)
	}
}
