package daemon

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/state"
)

func TestBlockedScanKeepsSharedFileAlerts(t *testing.T) {
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	d := &Daemon{store: st, alertCh: make(chan alert.Finding), stopCh: make(chan struct{})}
	f := alert.Finding{Check: "crond_change", FilePath: "/etc/cron.d/job", Severity: alert.High}
	d.enqueueScanAlertsWithin([]alert.Finding{{Check: "other"}, f}, "test", time.Millisecond)
	parked, err := st.TakePendingFindings()
	if err != nil || len(parked) != 1 || parked[0].FilePath != f.FilePath {
		t.Fatalf("parked %v, error %v", parked, err)
	}
}
