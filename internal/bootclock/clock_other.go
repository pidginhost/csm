//go:build !linux

package bootclock

import (
	"errors"
	"time"
)

func SinceBoot() (time.Duration, error) {
	return 0, errors.New("the boot clock requires Linux")
}
