package processctx

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A time namespace can put a reused PID at the same tick as its previous
// owner. A different btime alone is not a replacement, but a new clock is.
func TestStartIdentityContainerClocks(t *testing.T) {
	const id = "0f5e3c2a-1b4d-4e6f-8a9b-0c1d2e3f4a5b"
	read := func(btime int64, shift string, ticks int64) (string, time.Duration) {
		t.Helper()
		root := scanProcRoot(t, btime)
		writeScanProc(t, root, 10, "/usr/sbin/pure-ftpd", 0, ticks)
		for _, d := range []string{"sys/kernel/random", "self"} {
			if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(root, "sys/kernel/random/boot_id"), []byte(id), 0o600); err != nil {
			t.Fatal(err)
		}
		offsets := "monotonic 0 0\nboottime " + shift + "\n"
		if err := os.WriteFile(filepath.Join(root, "self/timens_offsets"), []byte(offsets), 0o600); err != nil {
			t.Fatal(err)
		}
		proc := NewProcReader(root, time.Second)
		started, ok := proc.ReadStartedAt(10)
		if !ok {
			t.Fatal("server start unavailable")
		}
		origin, offset := proc.StartIdentity(started)
		return origin.TimeID(), offset
	}
	first, offset := read(1700000000, "-30 0", 200)
	if first == "" || offset != 2*time.Second {
		t.Fatalf("first identity = %q, %v", first, offset)
	}
	if next, at := read(1700000001, "-30 0", 200); next != first || at != offset {
		t.Fatal("a different btime changed the identity of the same process")
	}
	if next, at := read(1700000001, "-30 0", 201); next != first || at != offset+10*time.Millisecond {
		t.Fatal("a later tick did not distinguish a reused pid")
	}
	if next, at := read(1700000300, "-330 0", 200); next == "" || next == first || at != offset {
		t.Fatal("a replacement server inherited an identity from another time namespace")
	}
}
