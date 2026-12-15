//go:build !linux && !darwin

package crawlreplay

import "time"

// rusage has no process resource source here.
func rusage() (user, sys time.Duration, peakRSS int64, err error) {
	return 0, 0, 0, ErrNoResourceSource
}
