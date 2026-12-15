//go:build linux

package crawlreplay

import (
	"syscall"
	"time"
)

// rusage reports this process's user and system CPU time and its peak
// resident set. Linux reports the peak in KiB.
func rusage() (user, sys time.Duration, peakRSS int64, err error) {
	var ru syscall.Rusage
	if err = syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, 0, 0, err
	}
	peakRSS, ok := mulInt64(int64(ru.Maxrss), 1024)
	if !ok {
		return 0, 0, 0, measurementError("peak_rss_bytes")
	}
	return time.Duration(ru.Utime.Nano()), time.Duration(ru.Stime.Nano()), peakRSS, nil
}
