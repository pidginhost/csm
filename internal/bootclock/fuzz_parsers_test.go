package bootclock

import (
	"fmt"
	"testing"
	"time"
)

func FuzzBootOffset(f *testing.F) {
	for _, line := range []string{
		"monotonic 100 0\nboottime   -60 500000000\n",
		"boottime 0 0", "boottime 0 -1", "boottime 9223372036 854775808",
	} {
		f.Add(line)
	}
	f.Fuzz(func(t *testing.T, data string) {
		offset, err := parseBootOffset([]byte(data))
		if err != nil {
			if offset != 0 {
				t.Fatal("invalid input returned a usable offset")
			}
			return
		}
		// Kernel offsets use signed seconds and a nonnegative fraction.
		at := time.Unix(0, int64(offset))
		line := fmt.Appendf(nil, "boottime %d %d\n", at.Unix(), at.Nanosecond())
		if again, err := parseBootOffset(line); err != nil || again != offset {
			t.Fatalf("offset %v re-read as %v, %v", offset, again, err)
		}
	})
}
