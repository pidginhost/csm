//go:build darwin

package crawlreplay

import (
	"syscall"
	"time"
)

// rusage reports this process's user and system CPU time and its peak
// resident set. Darwin reports the peak in bytes.
func rusage() (user, sys time.Duration, peakRSS int64, err error) {
	var ru syscall.Rusage
	if err = syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, 0, 0, err
	}
	return time.Duration(ru.Utime.Nano()), time.Duration(ru.Stime.Nano()), ru.Maxrss, nil
}
