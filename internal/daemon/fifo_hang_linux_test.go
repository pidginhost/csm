//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/wpcheck"
)

// returnsWithoutWriter fails the test when fn waits for a writer on fifo.
func returnsWithoutWriter(t *testing.T, fifo string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); fn() }()
	for blocked := false; ; blocked = true {
		select {
		case <-done:
			if blocked {
				t.Fatal("waited for a FIFO writer")
			}
			return
		case <-time.After(3 * time.Second):
			if fd, err := unix.Open(fifo, unix.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
				_ = unix.Close(fd)
			}
		}
	}
}

// Overflow recovery opens every interesting name in a directory that lost
// events. A FIFO there must not end recovery for the whole host.
func TestReconcileSkipsFIFO(t *testing.T) {
	fm := newTestFileMonitor(t)
	path := filepath.Join(t.TempDir(), "a.php")
	if err := unix.Mkfifo(path, 0o644); err != nil {
		t.Fatal(err)
	}
	returnsWithoutWriter(t, path, func() { fm.reconcileFile(path) })
}

// The account can swap any reported file before its response runs. The
// dispatcher must go on delivering alerts.
func TestReportedFileSwappedForFIFODoesNotStallDispatch(t *testing.T) {
	for _, check := range []string{
		"webshell", "backdoor_binary", "new_webshell_file", "new_executable_in_config", "obfuscated_php",
		"suspicious_php_content", "new_php_in_languages", "new_php_in_upgrade", "phishing_page",
		"phishing_directory", "signature_match_realtime", checks.RemovedFileRestoredCheck,
	} {
		for _, name := range []string{"a.php", "wp-includes/a.php", "wp-content/plugins/p/p.php"} {
			t.Run(check+"/"+name, func(t *testing.T) {
				h := newHtaccessCleanHost(t)
				h.d.cfg.AutoResponse.QuarantineFiles = true
				path := filepath.Join(filepath.Dir(h.path), name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(path, 0o644); err != nil {
					t.Fatal(err)
				}
				finding := alert.Finding{
					Severity: alert.Critical, Check: check, FilePath: path, Timestamp: time.Now(),
					Message: "m: " + path, Details: "Category: webshell\nDescription: d\nMatched: m",
				}
				returnsWithoutWriter(t, path, func() { h.d.dispatchBatch([]alert.Finding{finding}) })
				if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
					t.Fatalf("the FIFO was removed: %v", err)
				}
			})
		}
	}
}

// Analyzing one file reads others the account controls: the WordPress version
// of the site and the .htaccess files above it.
func TestFIFOBesideAnalyzedFileDoesNotHoldWorker(t *testing.T) {
	for _, tc := range []struct{ fifo, file string }{
		{"wp-includes/version.php", "wp-includes/post.php"},
		{".htaccess", "wp-includes/post.php"},
	} {
		t.Run(tc.fifo, func(t *testing.T) {
			docroot := t.TempDir()
			fm := newDropperWiringTestMonitor(docroot, time.Minute)
			fm.wpCache = wpcheck.NewCache(t.TempDir())
			fifo, path := filepath.Join(docroot, tc.fifo), filepath.Join(docroot, tc.file)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("<?php echo 1;"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := unix.Mkfifo(fifo, 0o644); err != nil {
				t.Fatal(err)
			}
			returnsWithoutWriter(t, fifo, func() {
				fm.analyzeFile(fileEvent{path: path, fd: openRawFd(t, path), pid: writerPID})
				checks.ResolvePHPExecutionOverlay(docroot, filepath.Dir(path))
			})
		})
	}
}
