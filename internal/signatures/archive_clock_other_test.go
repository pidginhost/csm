//go:build !(darwin || dragonfly || freebsd || linux || openbsd || solaris)

package signatures

import (
	"testing"
	"time"
)

// Keep the relative budget on platforms without a thread CPU clock.
func timeArchiveScan(_ *testing.T, scan func()) time.Duration {
	start := time.Now()
	scan()
	return time.Since(start)
}
