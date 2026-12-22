package daemon

import (
	"errors"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// fakeFileWriters stands in for the audit log.
func fakeFileWriters(t *testing.T) {
	t.Helper()
	previous := attributeFileChanges
	t.Cleanup(func() { attributeFileChanges = previous })
	attributeFileChanges = func(findings []alert.Finding) {
		for i := range findings {
			findings[i].Context = "writer of " + findings[i].Check
		}
	}
}

// Live writes reach the operator only through the dispatcher.
func TestDispatchBatchNamesTheWriterOfALiveChange(t *testing.T) {
	previousActive := config.Active()
	config.SetActive(nil)
	t.Cleanup(func() { config.SetActive(previousActive) })
	fakeFileWriters(t)
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	previousStore := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() { store.SetGlobal(previousStore); _ = db.Close() })

	d := New(&config.Config{StatePath: t.TempDir()}, st, nil, "")
	d.dispatchBatch([]alert.Finding{{
		Severity: alert.High, Check: "sensitive_file_modified", FilePath: "/etc/passwd",
		Message: "Write to sensitive system file: /etc/passwd (uid=0)", Timestamp: time.Now(),
	}})

	history, _ := st.ReadHistory(10, 0)
	if len(history) != 1 || history[0].Context != "writer of sensitive_file_modified" {
		t.Fatalf("history = %+v, want the finding with its writer", history)
	}
}

func TestStartupTamperFindingNamesItsWriter(t *testing.T) {
	fakeFileWriters(t)
	findings := startupTamperFindings(errors.New("binary hash mismatch"))
	if len(findings) != 1 || findings[0].Check != "integrity" || findings[0].Severity != alert.Critical ||
		findings[0].Message != "BINARY/CONFIG TAMPER DETECTED: binary hash mismatch" {
		t.Fatalf("findings = %+v", findings)
	}
	if findings[0].Context != "writer of integrity" {
		t.Errorf("context = %q", findings[0].Context)
	}
}
