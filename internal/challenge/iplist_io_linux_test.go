package challenge

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMapRetryDoesNotBlockChallengeLookups(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nginx.map")
	list := NewIPList(filepath.Join(dir, "rewrite.txt"))
	list.Add("192.0.2.1", "test", time.Hour)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	list.SetNginxMap(path, func() error { return nil })
	if list.MapError() == nil {
		t.Fatal("expected a pending map retry")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// The retry reads the current map. Hold that read open until we
	// have checked the same lock used by every gate request.
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		list.CleanExpired()
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		writer, err := os.OpenFile(path, os.O_WRONLY|unix.O_NONBLOCK, 0)
		if errors.Is(err, unix.ENXIO) && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if list.mu.TryLock() {
			list.mu.Unlock()
		} else {
			t.Error("map retry holds the challenge lookup lock during I/O")
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		break
	}
	<-done
	if err := list.MapError(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "192.0.2.1 1;") {
		t.Fatalf("retried map missing address, read error %v", err)
	}
}
