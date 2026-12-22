//go:build linux

package checks

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// An account can exchange a reported file for a FIFO at any moment. Hashing
// it for the finding must never wait for a writer.
func TestFileContentSHA256NeverWaitsOnSwappedFIFO(t *testing.T) {
	dir := t.TempDir()
	path, fifo := filepath.Join(dir, "a.php"), filepath.Join(dir, "fifo")
	if err := os.WriteFile(path, []byte("<?php"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := FileContentSHA256(path)
	if want == "" {
		t.Fatal("regular file was not hashed")
	}
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	stop, swapped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(swapped)
		for {
			select {
			case <-stop:
				return
			default:
				_ = unix.Renameat2(unix.AT_FDCWD, path, unix.AT_FDCWD, fifo, unix.RENAME_EXCHANGE)
			}
		}
	}()
	done := make(chan string, 1)
	go func() {
		for range 20000 {
			if got := FileContentSHA256(path); got != "" && got != want {
				done <- "hashed something else: " + got
				return
			}
		}
		done <- ""
	}()
	var failure string
	select {
	case failure = <-done:
	case <-time.After(10 * time.Second):
		failure = "hash waits for a FIFO writer"
	}
	close(stop)
	<-swapped
	if failure != "" {
		// Give a blocked reader its writer so it does not outlive the test.
		for _, p := range []string{path, fifo} {
			if fd, err := unix.Open(p, unix.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
				_ = unix.Close(fd)
			}
		}
		t.Fatal(failure)
	}
}
