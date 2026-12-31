// Package bootclock reads the elapsed clock that Linux uses for process
// start times. A container can give /proc/uptime a different origin.
package bootclock

import (
	"time"

	"golang.org/x/sys/unix"
)

// SinceBoot includes time spent suspended.
func SinceBoot() (time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, err
	}
	return time.Duration(ts.Nano()), nil
}
