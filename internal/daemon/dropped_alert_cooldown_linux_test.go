//go:build linux

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// A dropped alert must not start a cooldown, or the next event of the same
// kind stays unreported after the queue has room again.
func TestDroppedAlertStartsNoCooldown(t *testing.T) {
	const php = "<?php EVIL_MARKER_A; ?>"
	for name, tc := range map[string]struct {
		check string
		raise func(t *testing.T, fm *FileMonitor, dir string)
	}{
		"file finding": {"webshell_realtime", func(_ *testing.T, fm *FileMonitor, dir string) {
			fm.sendAlertWithPath(alert.Critical, "webshell_realtime", "m", "", filepath.Join(dir, "a.php"), "")
		}},
		"finding with its own identity": {"php_in_sensitive_dir_realtime", func(_ *testing.T, fm *FileMonitor, dir string) {
			fm.sendFileFinding(alert.Finding{Check: "php_in_sensitive_dir_realtime", DedupKey: "package", FilePath: dir})
		}},
		"confirmed PHP": {"webshell_content_realtime", func(t *testing.T, fm *FileMonitor, dir string) {
			path := filepath.Join(dir, "a.php")
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			fm.sendConfirmedPHPFinding(openRawFd(t, path), []byte(php), info, "webshell_content_realtime", "m", "", path, "")
		}},
		"injected htaccess": {"htaccess_errordocument_hijack", func(t *testing.T, fm *FileMonitor, dir string) {
			path := filepath.Join(dir, ".htaccess")
			fm.checkHtaccess(openRawFd(t, path), path, "")
		}},
		"signature shared by a directory": {"signature_match_realtime", func(_ *testing.T, fm *FileMonitor, dir string) {
			fm.runSignatureScan([]byte(php), filepath.Join(dir, "a.php"), ".php", "")
		}},
		"unresolved placement": {placementUnresolvedCheck, func(_ *testing.T, fm *FileMonitor, _ string) {
			fm.reportUnresolvedOnDevice(1, func() string { return "" })
		}},
		"placement overflow": {"fanotify_kernel_overflow", func(_ *testing.T, fm *FileMonitor, _ string) {
			fm.reportPlacementOverflow()
		}},
		"YARA scan error": {"yara_realtime_scan_error", func(_ *testing.T, fm *FileMonitor, dir string) {
			fm.reportYARAScanError(filepath.Join(dir, "a.php"), errors.New("scan failed"))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			useRealtimeRules(t, realtimeHighRule)
			dir := t.TempDir()
			for file, body := range map[string]string{"a.php": php, ".htaccess": injectedHtaccess} {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ch := make(chan alert.Finding, 1)
			fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch, stopCh: make(chan struct{})}

			ch <- alert.Finding{Check: "filler"}
			tc.raise(t, fm, dir)
			if fm.droppedAlerts == 0 {
				t.Fatal("the full queue dropped nothing")
			}
			<-ch
			tc.raise(t, fm, dir)
			select {
			case f := <-ch:
				if f.Check != tc.check {
					t.Fatalf("reported %s, want %s", f.Check, tc.check)
				}
			default:
				t.Fatal("the dropped alert muted the next one")
			}
			tc.raise(t, fm, dir)
			if len(ch) != 0 {
				t.Fatal("a delivered alert started no cooldown")
			}
		})
	}
}

// A directory cooldown stands for a delivered alert. One that the file's own
// cooldown held back must not mute the rest of the directory.
func TestHeldBackSignatureStartsNoDirectoryCooldown(t *testing.T) {
	useRealtimeRules(t, realtimeHighRule)
	fm := newTestFileMonitor(t)
	dir := t.TempDir()
	body := []byte("<?php EVIL_MARKER_A; ?>")
	if !fm.shouldAlert("signature_match_realtime", filepath.Join(dir, "a.php")) {
		t.Fatal("fresh path already in cooldown")
	}
	fm.runSignatureScan(body, filepath.Join(dir, "a.php"), ".php", "")
	if len(fm.alertCh) != 0 {
		t.Fatal("file cooldown did not hold back the finding")
	}
	fm.runSignatureScan(body, filepath.Join(dir, "b.php"), ".php", "")
	if len(fm.alertCh) != 1 {
		t.Fatal("a finding nobody saw muted its directory")
	}
}

// A sender delayed past the cooldown must not release a newer claim.
func TestLateDropKeepsNewerCooldown(t *testing.T) {
	fm := newTestFileMonitor(t)
	old := time.Now().Add(-2 * alertDedupTTL)
	if !fm.shouldAlertAt("c", "/a.php", old) || !fm.shouldAlert("c", "/a.php") {
		t.Fatal("expired cooldown was not claimed again")
	}
	fm.releaseCooldown("c", "/a.php", old)
	if fm.shouldAlert("c", "/a.php") {
		t.Fatal("a late drop released a newer cooldown")
	}
}
