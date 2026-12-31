//go:build linux

package admissionowner

import (
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/bootclock"
)

// ReadClock reads the host clocks. Time since boot is the boot-time clock,
// which keeps counting while the host is suspended, so a same-boot restart
// resumes from where the ledger left off.
func ReadClock() (admission.ClockReading, error) {
	return readClock("/proc", time.Now, bootclock.SinceBoot)
}
