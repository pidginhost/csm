//go:build yara

package yara

import (
	"testing"

	csm "github.com/pidginhost/csm"
)

func TestScannerMarksOnlyShippedRules(t *testing.T) {
	name := RuleNames([]byte(csm.ShippedYARARules))[0]
	dir := writeRulesDir(t, map[string]string{
		"malware.yar": csm.ShippedYARARules,
		"local.yar":   "rule local_copy { meta: severity = \"critical\" category = \"webshell\" condition: true }",
	})
	s, err := NewScanner(dir)
	if err != nil {
		t.Fatal(err)
	}
	matches := s.ScanBytes([]byte("<?php eval($_POST['x']); system($_POST['x']);"))
	seen := map[bool]int{}
	for _, m := range matches {
		seen[m.Shipped]++
		if m.Shipped == (m.RuleName == "local_copy") {
			t.Errorf("rule %s: Shipped = %v", m.RuleName, m.Shipped)
		}
	}
	if seen[true] == 0 || seen[false] != 1 {
		t.Fatalf("matches = %+v, want shipped rules and one local rule", matches)
	}

	// Two rules of one name would make the name ambiguous. The compiler
	// refuses them, so the trusted set never covers a second file's rule.
	dup := writeRulesDir(t, map[string]string{
		"a.yar":       "rule " + name + " { condition: true }",
		"malware.yar": csm.ShippedYARARules,
	})
	if _, err := NewScanner(dup); err == nil {
		t.Fatal("a second rule with a shipped name compiled")
	}
}
