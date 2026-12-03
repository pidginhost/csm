package daemon

import (
	"fmt"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// emailFailureInterval spaces reports during a relay outage.
const emailFailureInterval = time.Hour

// Keep admission and the timestamp together so concurrent failures queue one
// report. A full queue leaves the next failed send free to report the outage.
func (d *Daemon) noteEmailFailure(relay string, err error) {
	d.emailFailureMu.Lock()
	defer d.emailFailureMu.Unlock()
	now := time.Now()
	if now.Sub(d.lastEmailFailure) < emailFailureInterval {
		return
	}
	finding := alert.Finding{
		Severity:  alert.High,
		Check:     "alert_email_failed",
		Message:   fmt.Sprintf("alert email through %s failed: %v", relay, err),
		Details:   "Findings still reach the Web UI, history, webhooks and the audit log. Run csm doctor to check the relay.",
		DedupKey:  relay,
		Timestamp: now,
	}
	if !alert.TryEnqueue(d.alertCh, finding) {
		atomic.AddInt64(&d.droppedAlerts, 1)
		return
	}
	d.lastEmailFailure = now
}
