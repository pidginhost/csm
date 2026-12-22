package daemon

import (
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/integrity"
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
			findings[i].Context = "writer of " + findings[i].FilePath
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
	if len(history) != 1 || history[0].Context != "writer of /etc/passwd" {
		t.Fatalf("history = %+v, want the finding with its writer", history)
	}
}

func TestStartupTamperFindingNamesItsWriter(t *testing.T) {
	fakeFileWriters(t)
	d := &Daemon{binaryPath: "/opt/csm/csm", cfg: &config.Config{ConfigFile: "/opt/csm/csm.yaml"}}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{integrity.ErrBinaryHashMismatch, "writer of " + d.binaryPath},
		{fmt.Errorf("%w: changed", integrity.ErrConfigHashMismatch), "writer of " + d.cfg.ConfigFile},
		{integrity.ErrConfdHashMismatch, ""},
		{fmt.Errorf("hashing binary failed"), ""},
	} {
		got := d.tamperFinding(tc.err)
		if got.Check != "integrity" || got.Severity != alert.Critical || got.FilePath != "" ||
			got.Message != "BINARY/CONFIG TAMPER DETECTED: "+tc.err.Error() || got.Context != tc.want {
			t.Errorf("%v: finding = %+v, want context %q", tc.err, got, tc.want)
		}
	}
}

func TestTierRunAttributesOnlyTheVerifiedBinary(t *testing.T) {
	c := newListenerForTest(t)
	c.d.binaryPath = writeFakeBinary(t)
	c.d.cfg.Integrity.BinaryHash = "mismatch"
	fakeFileWriters(t)
	if _, err := c.handleTierRun([]byte(`{"tier":"critical","alerts":true}`)); err == nil {
		t.Fatal("expected verification failure")
	}
	select {
	case f := <-c.d.alertCh:
		if f.Context != "writer of "+c.d.binaryPath || f.FilePath != "" || f.Severity != alert.Critical {
			t.Fatalf("wrong integrity attribution: %+v", f)
		}
	default:
		t.Fatal("missing integrity finding")
	}
}
