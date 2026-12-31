// Package admissionowner is the daemon's owner of the admission ledger:
// the one handle on the state database's ledger, and the one
// goroutine that changes it.
package admissionowner

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// bootIDPath names the kernel's identity of the current boot. The boot-time
// clock it is paired with belongs to the kernel too, so a container that shows
// its host's id is credited the time that really passed while it was down.
const bootIDPath = "/proc/sys/kernel/random/boot_id"

// readClock samples wall time, the boot identity at path and the time since
// that boot. The ledger validates the identity.
func readClock(path string, wall func() time.Time, sinceBoot func() (time.Duration, error)) (admission.ClockReading, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- a fixed procfs path; tests pass a temporary file.
	if err != nil {
		return admission.ClockReading{}, fmt.Errorf("reading the boot identity: %w", err)
	}
	since, err := sinceBoot()
	if err != nil {
		return admission.ClockReading{}, fmt.Errorf("reading the time since boot: %w", err)
	}
	// time.Now pairs the wall and monotonic readings in one sample.
	// Only the wall value survives the ledger's high-water calculation.
	sample := wall()
	return admission.ClockReading{Wall: sample, ReadAt: sample, BootID: strings.TrimSpace(string(data)), SinceBoot: since}, nil
}
