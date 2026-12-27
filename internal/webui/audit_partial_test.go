package webui

import (
	"os"
	"path/filepath"
	"testing"
)

// A crash or a full disk can cut the last audit line short. The next record
// must start its own line, or both are lost.
func TestUIAuditSurvivesATornLine(t *testing.T) {
	statePath := t.TempDir()
	if err := os.WriteFile(filepath.Join(statePath, uiAuditFile), []byte(`{"action":"first"}`+"\n"+`{"action":"cu`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"block", "unblock"} {
		if err := appendUIAudit(statePath, UIAuditEntry{Action: action}); err != nil {
			t.Fatal(err)
		}
	}
	got := readUIAuditLog(statePath, 0)
	if len(got) != 3 || got[0].Action != "unblock" || got[1].Action != "block" || got[2].Action != "first" {
		t.Fatalf("entries = %+v, want the first and both new ones", got)
	}
}
