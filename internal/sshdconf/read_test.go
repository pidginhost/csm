package sshdconf

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
)

func TestReadLineKeepsReadFailureAfterData(t *testing.T) {
	for _, n := range []int{20, maxLineBytes + 1} {
		src := io.MultiReader(strings.NewReader(strings.Repeat("x", n)), iotest.ErrReader(syscall.EIO))
		if _, _, err := readLine(bufio.NewReader(src)); !errors.Is(err, syscall.EIO) {
			t.Errorf("%d bytes followed by a read failure returned %v", n, err)
		}
	}
}

func TestReadLineLimitExcludesTerminator(t *testing.T) {
	want := strings.Repeat("x", maxLineBytes)
	for _, ending := range []string{"", "\n", "\r\n"} {
		for _, extra := range []string{"", "x"} {
			r := bufio.NewReader(strings.NewReader(want + extra + ending))
			got, more, err := readLine(r)
			var wantErr error
			if extra != "" {
				wantErr = bufio.ErrTooLong
			}
			if !more || got != want || err != wantErr {
				t.Errorf("extra %q, ending %q: got %d bytes, more=%t, err=%v", extra, ending, len(got), more, err)
			}
		}
	}
}

func TestDirectoryIsNotAReadableRoot(t *testing.T) {
	cfg := Parse(OSFS{}, t.TempDir())
	if cfg.Present() || !cfg.Partial() || !errors.Is(cfg.ReadError(), syscall.EISDIR) {
		t.Errorf("present=%t partial=%t err=%v", cfg.Present(), cfg.Partial(), cfg.ReadError())
	}
}

func TestPartialSSHConfigStillTracksChanges(t *testing.T) {
	for _, name := range []string{"long include", "deep include"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			body := "Include 0.conf\n"
			if name == "long include" {
				// The last pattern is valid only when read in full.
				prefix := "Include 0.conf "
				body = prefix + strings.Repeat(" ", maxLineBytes-len(prefix)-1) + "[ab].conf\n"
				writeConfig(t, dir, "0.conf", "Port 2222\n")
			} else {
				for i := 0; i <= maxIncludeDepth; i++ {
					writeConfig(t, dir, fmt.Sprintf("%d.conf", i), fmt.Sprintf("Include %d.conf\n", i+1))
				}
			}
			path := writeConfig(t, dir, "sshd_config", body)
			before := Parse(OSFS{}, path)
			writeConfig(t, dir, "sshd_config", body+"Port 2223\n")
			after := Parse(OSFS{}, path)
			for _, cfg := range []*Config{before, after} {
				if !cfg.Partial() || cfg.ReadError() != nil {
					t.Fatalf("partial = %t, read error = %v", cfg.Partial(), cfg.ReadError())
				}
				if cfg.FileDigests()[filepath.Join(dir, "0.conf")] == "" {
					t.Fatal("lost the complete Include argument")
				}
			}
			if before.Digest() == after.Digest() {
				t.Fatal("partial parse hid a change to the main file")
			}
		})
	}
}
