// Package admissionowner is the daemon's owner of the admission ledger:
// the one handle on the state database's ledger, and the one
// goroutine that changes it.
package admissionowner

import (
	"os"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/bootclock"
)

// Credit downtime across a container restart only if the boot clock
// still has the same origin. The host boot ID alone cannot prove that.
func readClock(procRoot string, wall func() time.Time, sinceBoot func() (time.Duration, error)) (admission.ClockReading, error) {
	origin, since, err := bootclock.Read(procRoot, os.ReadFile, sinceBoot)
	if err != nil {
		return admission.ClockReading{}, err
	}
	// time.Now pairs the wall and monotonic readings in one sample.
	// Only the wall value survives the ledger's high-water calculation.
	sample := wall()
	return admission.ClockReading{Wall: sample, ReadAt: sample, BootID: origin.TimeID(), SinceBoot: since}, nil
}
