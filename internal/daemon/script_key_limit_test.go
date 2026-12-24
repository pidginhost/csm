package daemon

import (
	"strings"
	"testing"
)

// Script keys stay in memory, and PATH_INFO can be of any length.
func TestScriptKeyIsBounded(t *testing.T) {
	long := "site.example/mail.php/" + strings.Repeat("a", 1<<20)
	key, ip := parseXPHPScript(long + "1 for 192.0.2.7")
	if len(key) > maxScriptKeyBytes+1 || !strings.HasPrefix(string(key), "site.example:/mail.php/aaa") || ip != "192.0.2.7" {
		t.Errorf("key of %d bytes, address %q", len(key), ip)
	}
	// Changing the tail does not make another script of it.
	if other, _ := parseXPHPScript(long + "2 for 192.0.2.8"); other != key {
		t.Error("two long paths of one script have different keys")
	}
	if key, _ = parseXPHPScript("site.example/mail.php for 192.0.2.7"); key != "site.example:/mail.php" {
		t.Errorf("key %q", key)
	}
}
