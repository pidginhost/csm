package bootclock

import (
	"errors"
	"os"
	"testing"
	"time"
)

func TestInvalidBoot(t *testing.T) {
	for _, id := range []string{"", "not-a-uuid", "0F5E3C2A-1B4D-4E6F-8A9B-0C1D2E3F4A5B"} {
		for _, offset := range []string{"0 0", "100 0"} {
			_, err := ReadOrigin("/proc", func(path string) ([]byte, error) {
				if path == "/proc/sys/kernel/random/boot_id" {
					return []byte(id), nil
				}
				return []byte("boottime " + offset), nil
			})
			if err == nil {
				t.Errorf("accepted boot ID %q at offset %s", id, offset)
			}
		}
	}
	if _, err := ReadOrigin("/proc", func(string) ([]byte, error) {
		return nil, os.ErrPermission
	}); !errors.Is(err, os.ErrPermission) {
		t.Errorf("reading an inaccessible ID: %v", err)
	}
}

func TestOrigin(t *testing.T) {
	const id = "0f5e3c2a-1b4d-4e6f-8a9b-0c1d2e3f4a5b"
	for _, tc := range []struct {
		name, offsets string
		err           error
		want          time.Duration
	}{
		{"old kernel", "", os.ErrNotExist, time.Hour},
		{"only monotonic shifted", "monotonic 100 0\nboottime   0  0\n", nil, time.Hour},
		{"fractional", "boottime -60 500000000\n", nil, time.Hour + 59500*time.Millisecond},
		{"positive", "boottime 3600 0\n", nil, 0},
		{"unreadable", "", os.ErrPermission, -1},
		{"missing clock", "monotonic 0 0\n", nil, -1},
		{"bad seconds", "boottime x 0\n", nil, -1},
		{"bad fraction", "boottime 0 -1\n", nil, -1},
		{"out of range", "boottime 0 1000000000\n", nil, -1},
		{"overflow", "boottime -9223372036854775808 0\n", nil, -1},
		{"negative uptime", "boottime 3600 1\n", nil, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin, err := ReadOrigin("/proc", func(path string) ([]byte, error) {
				switch path {
				case "/proc/sys/kernel/random/boot_id":
					return []byte(id + "\n"), nil
				case "/proc/self/timens_offsets":
					return []byte(tc.offsets), tc.err
				default:
					t.Fatalf("unexpected path %s", path)
					return nil, os.ErrNotExist
				}
			})
			if err != nil {
				if tc.want >= 0 {
					t.Fatal(err)
				}
				return
			}
			got, err := origin.Uptime(time.Hour)
			if tc.want < 0 {
				if err == nil {
					t.Fatalf("accepted invalid clock: %v", got)
				}
				return
			}
			if err != nil || got != tc.want || origin.BootID != id {
				t.Fatalf("boot %q, uptime %v, %v, want %q, %v", origin.BootID, got, err, id, tc.want)
			}
			if !validID.MatchString(origin.TimeID()) || (origin.TimeID() == id) != (tc.want == time.Hour) {
				t.Fatalf("clock identity %q", origin.TimeID())
			}
		})
	}
}
