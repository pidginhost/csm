//go:build linux

package checks

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// scanWithin returns what scan found, failing when a FIFO holds it up.
func scanWithin(t *testing.T, fifo string, scan func() []string) []string {
	t.Helper()
	done := make(chan []string, 1)
	go func() { done <- scan() }()
	select {
	case got := <-done:
		return got
	case <-time.After(5 * time.Second):
		if fd, err := unix.Open(fifo, unix.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
			_ = unix.Close(fd)
		}
		<-done
		t.Fatal("scan waited for a FIFO writer")
		return nil
	}
}

func scheduledPHPScans(root string) map[string]func() []string {
	return map[string]func() []string{
		"content scan": func() []string {
			var findings []alert.Finding
			newPHPContentScan(&config.Config{}, nil, true).scanDir(context.Background(), root, 5, phpHandlerOverlay{}, &findings)
			var paths []string
			for _, f := range findings {
				paths = append(paths, f.FilePath)
			}
			return paths
		},
		"file index": func() []string {
			var entries []string
			ctx, incomplete := withIncompleteCheckCollector(context.Background())
			scanDirForPHPContext(ctx, root, 5, make(dirMtimeCache), nil, true, phpHandlerOverlay{}, &entries)
			if len(incomplete.names) != 0 {
				// The index of the whole host is not saved after a gap.
				return append(entries, "incomplete")
			}
			return entries
		},
	}
}

const scheduledPayload = "<?php eval(base64_decode($_POST['x']));"

// One account's .htaccess must not keep a scan from the accounts after it.
func TestScheduledScansPassFIFOHtaccess(t *testing.T) {
	root := t.TempDir()
	fifo := filepath.Join(root, "alice", ".htaccess")
	want := writeScanFixture(t, filepath.Join(root, "bob", "x.php"), scheduledPayload)
	inherited := writeScanFixture(t, filepath.Join(root, "alice", "sub", "x.dat"), scheduledPayload)
	if err := unix.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, scan := range scheduledPHPScans(root) {
		t.Run(name, func(t *testing.T) {
			got := scanWithin(t, fifo, scan)
			if !slices.Contains(got, inherited) || !slices.Contains(got, want) || slices.Contains(got, "incomplete") {
				t.Fatalf("found %v, want %s and %s without a coverage gap", got, inherited, want)
			}
		})
	}
}

// Padding .htaccess past the read limit must not hide files it runs as PHP.
func TestScheduledScansCoverOversizedHtaccess(t *testing.T) {
	root := t.TempDir()
	htaccess := append([]byte("AddHandler application/x-httpd-php .dat\n"), bytes.Repeat([]byte("# padding\n"), htaccessMaxFileBytes/10+1)...)
	writeScanFixture(t, filepath.Join(root, "alice", ".htaccess"), string(htaccess))
	want := writeScanFixture(t, filepath.Join(root, "alice", "sub", "x.dat"), scheduledPayload)
	if !ResolvePHPExecutionOverlay(root, filepath.Dir(want)).Executes("x.dat") {
		t.Error("incremental and realtime scans ignore an oversized .htaccess")
	}
	for name, scan := range scheduledPHPScans(root) {
		t.Run(name, func(t *testing.T) {
			if got := scan(); !slices.Contains(got, want) {
				t.Fatalf("found %v, want %s", got, want)
			}
		})
	}
}

func writeScanFixture(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// Every check opens files through the provider, often a name an account
// chose. Neither call may wait for a writer or read a device.
func TestProviderRefusesSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"link": fifo, "zero": "/dev/zero"} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"fifo", "link", "zero"} {
		scanWithin(t, fifo, func() []string {
			path := filepath.Join(dir, name)
			if f, err := (realOS{}).Open(path); err == nil {
				_ = f.Close()
				t.Errorf("Open accepted %s", name)
			} else if _, err := (realOS{}).ReadFile(path); err == nil {
				t.Errorf("ReadFile accepted %s", name)
			}
			return nil
		})
	}
}

func TestProviderKeepsOrdinaryOpens(t *testing.T) {
	dir := t.TempDir()
	path := writeScanFixture(t, filepath.Join(dir, "a"), "body")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, link} {
		if data, err := (realOS{}).ReadFile(p); err != nil || string(data) != "body" {
			t.Errorf("ReadFile(%s) = %q, %v", p, data, err)
		}
	}
	if data, err := (realOS{}).ReadFile("/proc/self/status"); err != nil || len(data) == 0 {
		t.Errorf("procfs read = %d bytes, %v", len(data), err)
	}
	d, err := (realOS{}).Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if names, listErr := d.Readdirnames(-1); listErr != nil || len(names) != 2 || d.Name() != dir {
		t.Errorf("directory %s lists %v, %v", d.Name(), names, listErr)
	}
	var pathErr *os.PathError
	missing := filepath.Join(dir, "missing")
	if _, err = (realOS{}).Open(missing); !os.IsNotExist(err) || !errors.As(err, &pathErr) || pathErr.Path != missing {
		t.Errorf("missing file error = %v", err)
	}
	// A lease must delay the open, as it always has, not refuse it: a refusal
	// would let an account keep its file out of every scan.
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	signal.Ignore(unix.SIGIO)
	defer signal.Reset(unix.SIGIO)
	if _, err := unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		t.Skipf("no lease support: %v", err)
	}
	fd, released := f.Fd(), make(chan struct{})
	go func() {
		defer close(released)
		time.Sleep(200 * time.Millisecond)
		_, _ = unix.FcntlInt(fd, unix.F_SETLEASE, unix.F_UNLCK)
	}()
	if data, err := (realOS{}).ReadFile(path); err != nil || string(data) != "body" {
		t.Errorf("leased file read = %q, %v", data, err)
	}
	<-released
}
