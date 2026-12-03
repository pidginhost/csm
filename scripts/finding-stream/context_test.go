package main

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

// Context is background text beside the details, such as an account's
// ModSecurity state, and carries the same identities.
func TestAnonymizerScrubsContext(t *testing.T) {
	input := alert.AuditEvent{Check: "webshell", Severity: "CRITICAL", TenantID: "alice", Context: "ModSecurity is off for alice on shop.example.org"}
	a := NewAnonymizer(testSalt())
	a.Learn([]alert.AuditEvent{input})
	out := a.Event(input)
	if strings.Contains(out.Context, "alice") || strings.Contains(out.Context, "shop.example.org") || !strings.Contains(out.Context, out.TenantID) {
		t.Errorf("context = %q, want identities replaced by their pseudonyms", out.Context)
	}
	if leaks := a.Verify([]alert.AuditEvent{out}); len(leaks) != 0 {
		t.Errorf("anonymized context still leaks: %v", leaks)
	}
	if len(a.Verify([]alert.AuditEvent{{Context: "ModSecurity is off for alice"}})) == 0 {
		t.Error("leak check ignored a raw context")
	}
}
