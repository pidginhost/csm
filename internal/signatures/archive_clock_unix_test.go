//go:build darwin || dragonfly || freebsd || linux || openbsd || solaris

package signatures

import (
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The scan runs on the calling goroutine. Pin it across both readings so
// time spent waiting for a busy machine's CPU does not count against it.
func timeArchiveScan(t *testing.T, scan func()) time.Duration {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cpu := func() time.Duration {
		var ts unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &ts); err != nil {
			t.Fatalf("reading thread CPU time: %v", err)
		}
		return time.Duration(ts.Nano())
	}
	start := cpu()
	scan()
	return cpu() - start
}
