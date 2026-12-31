//go:build linux

package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/yara"
)

// returnsWithoutWriter fails the test when fn waits for a writer on fifo.
// unblock releases what else could keep a blocked reader waiting.
func returnsWithoutWriter(t *testing.T, fifo string, fn func(), unblock ...func()) {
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
			for _, f := range unblock {
				f()
			}
			if fd, err := unix.Open(fifo, unix.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
				_ = unix.Close(fd)
			}
		}
	}
}

// Overflow recovery opens every interesting name in a directory that lost
// events. A FIFO there must not end recovery for the whole host, whether or
// not a writer holds it open without sending anything.
func TestReconcileNeverWaitsOnFIFO(t *testing.T) {
	for _, writer := range []bool{false, true} {
		for _, name := range []string{
			"a.php", ".htaccess", ".user.ini", "worker", "a.html", "a.zip", "a.png", "wp-includes/post.php",
			"wp-content/plugins/p/p.php",
		} {
			t.Run(fmt.Sprintf("%s/writer=%v", name, writer), func(t *testing.T) {
				docroot := t.TempDir()
				fm := newDropperWiringTestMonitor(docroot, time.Minute)
				fm.wpCache = offlinePluginCache(t)
				alerts := make(chan alert.Finding, 8)
				fm.alertCh = alerts
				if name == "worker" {
					previous := tempRootPrefixes
					tempRootPrefixes = []string{docroot + "/"}
					t.Cleanup(func() { tempRootPrefixes = previous })
				}
				path := filepath.Join(docroot, name)
				if err := os.MkdirAll(filepath.Join(docroot, "wp-includes"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(docroot, "wp-includes", "version.php"), []byte("<?php $wp_version = '6.5';"), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(path, 0o755); err != nil {
					t.Fatal(err)
				}
				held := -1
				if writer {
					fd, err := unix.Open(path, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
					if err != nil {
						t.Fatal(err)
					}
					held = fd
				}
				release := func() {
					if held >= 0 {
						_ = unix.Close(held)
						held = -1
					}
				}
				t.Cleanup(release)
				dir := openReconcileDir(t, filepath.Dir(path))
				returnsWithoutWriter(t, path, func() {
					if !fm.reconcileFile(dir, path) {
						t.Error("recovery rejected the FIFO")
					}
				}, release)
				if name == "worker" {
					if _, ok := drainChecks(alerts)["executable_in_tmp_realtime"]; !ok {
						t.Error("recovery missed the executable mode finding")
					}
				}
			})
		}
	}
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
				h.d.cfg.AutoResponse.DryRun = new(false)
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
			fm.wpCache = offlinePluginCache(t)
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
			fd := openRawFd(t, path)
			returnsWithoutWriter(t, fifo, func() {
				fm.analyzeFile(fileEvent{path: path, fd: fd, pid: writerPID})
				checks.ResolvePHPExecutionOverlay(docroot, filepath.Dir(path))
			})
		})
	}
}

func TestRealtimeSignatureFingerprintFollowsEvent(t *testing.T) {
	useRealtimeRules(t, realtimeHighRule)
	old := yara.Active()
	yara.SetActive(matchingFanotifyYARABackend{})
	t.Cleanup(func() { yara.SetActive(old) })
	for _, size := range []int64{0, 1024, 17 << 20} {
		t.Run(fmt.Sprintf("size=%d", size), func(t *testing.T) {
			alerts := make(chan alert.Finding, 8)
			fm := &FileMonitor{cfg: &config.Config{}, alertCh: alerts}
			path := filepath.Join(t.TempDir(), "sample.php")
			data := []byte("<?php EVIL_MARKER_A; ?>")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if size != 0 {
				if err := os.Truncate(path, size); err != nil {
					t.Fatal(err)
				}
			}
			fd := openRawFd(t, path)
			want := checks.FileContentSHA256(path)
			if (want == "") != (size > 16<<20) {
				t.Fatal("unexpected fingerprint for original file")
			}
			if err := os.Rename(path, path+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
				t.Fatal(err)
			}
			if !fm.runEventSignatureScan(fd, data, len(data), path, ".php", "").matched {
				t.Fatal("missing signature match")
			}
			close(alerts)
			got := make(map[string]alert.Finding)
			for finding := range alerts {
				got[finding.Check] = finding
			}
			for _, check := range []string{"signature_match_realtime", "yara_match_realtime"} {
				if f := got[check]; f.ContentSHA256 != want || f.DetectLogic == "" {
					t.Errorf("%s fingerprint does not describe the event file", check)
				}
			}
		})
	}
}
