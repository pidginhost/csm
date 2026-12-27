package firewall

import (
	"os"
	"path/filepath"
	"testing"
)

// A crash or a full disk can cut the last audit line short. The next record
// must start its own line, or both are lost.
func TestAuditSurvivesATornLine(t *testing.T) {
	statePath := t.TempDir()
	dir := filepath.Join(statePath, "firewall")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "audit.jsonl"), []byte(`{"action":"first"}`+"\n"+`{"action":"cu`), 0o600); err != nil {
		t.Fatal(err)
	}
	appendAudit(dir, "block", "192.0.2.1", "a", "cli", 0)
	appendAudit(dir, "unblock", "192.0.2.1", "b", "cli", 0)
	got := ReadAuditLog(statePath, 0)
	if len(got) != 3 || got[0].Action != "first" || got[1].Action != "block" || got[2].Action != "unblock" {
		t.Fatalf("entries = %+v, want the first and both new ones", got)
	}
}
