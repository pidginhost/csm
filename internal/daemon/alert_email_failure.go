package daemon

import (
	"fmt"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// emailFailureInterval spaces alert_email_failed findings. Each one is
// itself emailed through the failing relay, so without it every report
// would cause the next.
const emailFailureInterval = time.Hour

// noteEmailFailure receives every failed alert email, from finding dispatch
// and from the daily summary alike, and raises a High alert_email_failed
// finding. Email cannot deliver it, but history, webhooks, the audit log and
// the event stream do. The relay is its identity, so the dispatcher repeats
// it at most daily while the failure lasts.
func (d *Daemon) noteEmailFailure(relay string, err error) {
	d.emailFailureMu.Lock()
	if time.Since(d.lastEmailFailure) < emailFailureInterval {
		d.emailFailureMu.Unlock()
		return
	}
	d.lastEmailFailure = time.Now()
	d.emailFailureMu.Unlock()
	finding := alert.Finding{
		Severity:  alert.High,
		Check:     "alert_email_failed",
		Message:   fmt.Sprintf("alert email through %s failed: %v", relay, err),
		Details:   "Findings still reach the Web UI, history, webhooks and the audit log. Run csm doctor to check the relay.",
		DedupKey:  relay,
		Timestamp: time.Now(),
	}
	if !alert.TryEnqueue(d.alertCh, finding) {
		atomic.AddInt64(&d.droppedAlerts, 1)
	}
}
