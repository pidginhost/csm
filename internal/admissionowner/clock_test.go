package admissionowner

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

func clockProcRoot(t *testing.T, id string) string {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "sys/kernel/random/boot_id")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(id+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

// A reading carries wall time, the boot's identity and the time
// since that boot, which a same-boot restart keeps counting.
func TestReadClockNamesTheBoot(t *testing.T) {
	const boot = "0f5e3c2a-1b4d-4e6f-8a9b-0c1d2e3f4a5b"
	root := clockProcRoot(t, boot)
	wall := time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)
	r, err := readClock(root, func() time.Time { return wall }, func() (time.Duration, error) { return 90 * time.Minute, nil })
	if err != nil {
		t.Fatal(err)
	}
	if r != (admission.ClockReading{Wall: wall, ReadAt: wall, BootID: boot, SinceBoot: 90 * time.Minute}) {
		t.Fatalf("reading = %+v", r)
	}
	if _, err = readClock(t.TempDir(), func() time.Time { return wall }, func() (time.Duration, error) { return time.Minute, nil }); err == nil {
		t.Fatal("a reading without a boot identity was accepted")
	}
	if _, err = readClock(root, func() time.Time { return wall }, func() (time.Duration, error) { return 0, os.ErrPermission }); err == nil {
		t.Fatal("a reading without time since boot was accepted")
	}
}

// A Linux time namespace can move CLOCK_BOOTTIME independently of the
// host's boot ID. An offset change must neither grant elapsed credit nor
// stall admission until a previous namespace's uptime is reached.
func TestReadClockTimeNamespaceRestart(t *testing.T) {
	const id = "0f5e3c2a-1b4d-4e6f-8a9b-0c1d2e3f4a5b"
	at := time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)
	read := func(ns, shift string, wall time.Time, since time.Duration) admission.ClockReading {
		t.Helper()
		root := clockProcRoot(t, id)
		if err := os.MkdirAll(filepath.Join(root, "self/ns"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(ns, filepath.Join(root, "self/ns/time")); err != nil {
			t.Fatal(err)
		}
		offsets := "monotonic 0 0\nboottime    " + shift + "\n"
		if err := os.WriteFile(filepath.Join(root, "self/timens_offsets"), []byte(offsets), 0o600); err != nil {
			t.Fatal(err)
		}
		r, err := readClock(root, func() time.Time { return wall }, func() (time.Duration, error) { return since, nil })
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	first := read("time:[100]", "-60 0", at, time.Hour)
	saved, _, err := (admission.Clock{}).Advance(first)
	if err != nil {
		t.Fatal(err)
	}
	restart := at.Add(time.Minute)
	same := read("time:[200]", "-60 0", restart, time.Hour+time.Minute)
	if _, tick, advanceErr := saved.Advance(same); advanceErr != nil || tick.NewBoot || tick.Elapsed != time.Minute || tick.Degraded {
		t.Fatalf("same clock = %+v, %v", tick, advanceErr)
	}
	for shift, since := range map[string]time.Duration{"-3719 0": time.Second, "39480 0": 12 * time.Hour} {
		// The namespace inode can be reused. The clock offset is what matters.
		r := read("time:[100]", shift, restart, since)
		if _, tick, advanceErr := saved.Advance(r); advanceErr != nil || !tick.NewBoot || tick.Elapsed != 0 || tick.Degraded || !saved.Proven(r).Equal(at) {
			t.Errorf("replacement clock at %v = %+v, %v, proven %v", since, tick, advanceErr, saved.Proven(r))
		}
	}

	// A shell outside the service's time namespace can reset the clock.
	// Only the minute after the reset belongs above the new mark.
	reset := at.Add(-time.Hour)
	shell := read("time:[300]", "-3600 0", reset, 2*time.Minute)
	back, err := saved.SetBack(shell)
	if err != nil {
		t.Fatal(err)
	}
	daemon := read("time:[100]", "-60 0", reset.Add(time.Minute), time.Hour+2*time.Minute)
	if got := back.Proven(daemon); !got.Equal(daemon.Wall) {
		t.Errorf("after reset in another time namespace: proven %v, want %v", got, daemon.Wall)
	}
}
