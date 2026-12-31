//go:build linux

package admissionowner

import (
	"os"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/bootclock"
	"golang.org/x/sys/unix"
)

// The host's own reading is one the ledger accepts, its time since boot is
// the kernel's uptime, and it moves forward between two readings.
func TestHostClockIsAdmissible(t *testing.T) {
	// /proc/uptime can belong to the container even with host clocks.
	origin, err := bootclock.ReadOrigin("/proc", os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	uptime := func() time.Duration {
		t.Helper()
		var ts unix.Timespec
		if clockErr := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); clockErr != nil {
			t.Fatal(clockErr)
		}
		since, uptimeErr := origin.Uptime(time.Duration(ts.Nano()))
		if uptimeErr != nil {
			t.Fatal(uptimeErr)
		}
		return since
	}
	before := uptime()
	first, err := ReadClock()
	if err != nil {
		t.Fatal(err)
	}
	second, err := ReadClock()
	if err != nil {
		t.Fatal(err)
	}
	if second.BootID != first.BootID || second.SinceBoot < first.SinceBoot || first.SinceBoot <= 0 {
		t.Fatalf("readings %+v then %+v", first, second)
	}
	if after := uptime(); first.SinceBoot < before || second.SinceBoot > after {
		t.Fatalf("readings %v and %v outside [%v, %v]", first.SinceBoot, second.SinceBoot, before, after)
	}
	var c admission.Clock
	if _, _, err = c.Advance(first); err != nil {
		t.Fatalf("the ledger refuses the host's reading: %v", err)
	}
}
