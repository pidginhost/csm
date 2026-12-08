package daemon

import (
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func TestWebUIFindingsReachTheAlertQueue(t *testing.T) {
	d := New(&config.Config{}, nil, nil, "")
	d.alertCh = make(chan alert.Finding, 1)

	d.enqueueWebUIFinding(alert.Finding{Check: "webui_mfa_failed"})
	if f := <-d.alertCh; f.Check != "webui_mfa_failed" {
		t.Fatalf("queued %q, want webui_mfa_failed", f.Check)
	}

	d.alertCh <- alert.Finding{Check: "placeholder"}
	before := d.DroppedAlerts()
	d.enqueueWebUIFinding(alert.Finding{Check: "webui_mfa_lockout"})
	if after := d.DroppedAlerts(); after != before+1 {
		t.Fatalf("a full queue must count the drop: before=%d after=%d", before, after)
	}
}
