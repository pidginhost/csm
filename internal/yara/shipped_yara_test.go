//go:build yara

package yara

import (
	"os"
	"path/filepath"
	"testing"

	csm "github.com/pidginhost/csm"
	"github.com/pidginhost/csm/internal/phar/phartest"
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

func TestScannerIncludesCannotAddShippedRules(t *testing.T) {
	dir := writeRulesDir(t, map[string]string{"malware.yar": csm.ShippedYARARules})
	t.Chdir(dir)
	path := "extra.inc"
	if err := os.WriteFile(path, []byte("rule extra { condition: true }"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "local.yar"), []byte("include \""+path+"\""), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := NewScanner(dir)
	if err != nil {
		t.Fatal(err)
	}
	matches, err := s.ScanBytesChecked([]byte("text"))
	if err != nil || len(matches) != 1 || matches[0].RuleName != "extra" || matches[0].Shipped {
		t.Fatalf("unexpected included rule: %v, %v", matches, err)
	}
}

func TestScannerMarksShippedRulesInArchives(t *testing.T) {
	s, err := NewScanner(writeRulesDir(t, map[string]string{
		"malware.yar": csm.ShippedYARARules,
		"local.yar":   "rule local_copy { condition: true }",
	}))
	if err != nil {
		t.Fatal(err)
	}
	data := phartest.Archive{Members: []phartest.Member{{Name: "a.php", Data: phartest.ProxyHead + phartest.ProxyTail, Gzip: true}}}.Bytes()
	matches, err := ScanBytesChecked(s, "tool.phar", data)
	if err != nil {
		t.Fatal(err)
	}
	if m, hit := matchOf(matches, socksRule); !hit || !m.Shipped || m.Part != `member "a.php"` {
		t.Errorf("shipped rule: %+v", m)
	}
	if m, hit := matchOf(matches, "local_copy"); !hit || m.Shipped {
		t.Errorf("local rule: %+v", m)
	}
}
