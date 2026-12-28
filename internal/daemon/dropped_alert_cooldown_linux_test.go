//go:build linux

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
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
			fm.sendConfirmedPHPFinding(openRawFd(t, path), []byte(php), info, alert.Finding{
				Severity: alert.Critical, Check: "webshell_content_realtime", Message: "m", FilePath: path,
			})
		}},
		"injected htaccess": {"htaccess_errordocument_hijack", func(t *testing.T, fm *FileMonitor, dir string) {
			path := filepath.Join(dir, ".htaccess")
			fm.checkHtaccess(openRawFd(t, path), path, "")
		}},
		"restored htaccess": {checks.RemovedFileRestoredCheck, func(t *testing.T, fm *FileMonitor, dir string) {
			path := filepath.Join(dir, ".htaccess")
			fm.checkRemovedFileRestored(fileEvent{path: path, fd: openRawFd(t, path), pid: writerPID}, "")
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
		"kernel overflow": {"fanotify_kernel_overflow", func(_ *testing.T, fm *FileMonitor, _ string) {
			fm.reportQueueOverflow()
		}},
		"scanner panic": {"realtime_scanner_panic", func(_ *testing.T, fm *FileMonitor, dir string) {
			fm.reportScannerPanic(filepath.Join(dir, "a.php"), "test panic")
		}},
		"YARA scan error": {"yara_realtime_scan_error", func(_ *testing.T, fm *FileMonitor, dir string) {
			fm.reportYARAScanError(filepath.Join(dir, "a.php"), errors.New("scan failed"))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			useRealtimeRules(t, realtimeHighRule)
			dir := t.TempDir()
			if tc.check == checks.RemovedFileRestoredCheck {
				path := filepath.Join(dir, ".htaccess")
				removed := removalOf(path, injectedHtaccess, 1)
				removed.Action = "clean"
				stubRemovedFileAt(t, map[string]checks.RemovedFile{path: removed})
			}
			for file, body := range map[string]string{"a.php": php, ".htaccess": injectedHtaccess} {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ch := make(chan alert.Finding, 1)
			fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch, stopCh: make(chan struct{})}

			ch <- alert.Finding{Check: "filler"}
			for i := int64(1); i <= 2; i++ {
				tc.raise(t, fm, dir)
				if fm.droppedAlerts != i {
					t.Fatalf("dropped %d alerts after %d attempts", fm.droppedAlerts, i)
				}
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

func TestAlertCooldownStartsAtEnqueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fm := newTestFileMonitor(t)
		fm.reportUnresolvedOnDevice(1, func() string {
			time.Sleep(alertDedupTTL / 2)
			return "first"
		})
		time.Sleep(alertDedupTTL / 2)
		fm.reportUnresolvedOnDevice(1, func() string { return "early" })
		if len(fm.alertCh) != 1 {
			t.Fatal("time spent preparing the alert shortened its cooldown")
		}
		time.Sleep(alertDedupTTL / 2)
		fm.reportUnresolvedOnDevice(1, func() string { return "due" })
		if len(fm.alertCh) != 2 {
			t.Fatal("cooldown did not expire after enqueue")
		}
	})
}

func TestAlertPreparationPanicReleasesClaim(t *testing.T) {
	fm := newTestFileMonitor(t)
	func() {
		defer func() {
			if recover() != "prepare" {
				t.Fatal("expected preparation panic to reach the worker")
			}
		}()
		fm.reportUnresolvedOnDevice(1, func() string { panic("prepare") })
	}()
	fm.reportUnresolvedOnDevice(1, func() string { return "retry" })
	if len(fm.alertCh) != 1 {
		t.Fatal("failed preparation muted the next report")
	}
}

func TestSlowAlertSurvivesCooldownSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fm := newTestFileMonitor(t)
		fm.stopCh = make(chan struct{})
		fm.wg.Add(1)
		go fm.overflowReporter()
		defer close(fm.stopCh)
		calls := 0
		fm.reportUnresolvedOnDevice(1, func() string {
			calls++
			time.Sleep(time.Minute + time.Second)
			return "slow"
		})
		if calls != 1 || len(fm.alertCh) != 1 {
			t.Fatalf("prepared %d times and queued %d alerts, want one of each", calls, len(fm.alertCh))
		}
		fm.reportUnresolvedOnDevice(1, func() string { return "duplicate" })
		if len(fm.alertCh) != 1 {
			t.Fatal("sweep prevented cooldown at enqueue")
		}
	})
}

func TestSlowAlertRespectsReplacementCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ch := make(chan alert.Finding, 2)
		fm := &FileMonitor{alertCh: ch}
		fm.reportUnresolvedOnDevice(1, func() string {
			time.Sleep(alertDedupTTL)
			fm.reportUnresolvedOnDevice(1, func() string { return "replacement" })
			return "slow"
		})
		if len(ch) != 1 || (<-ch).Details != "replacement" {
			t.Fatal("only the replacement should report during its cooldown")
		}
		fm.reportUnresolvedOnDevice(1, func() string { return "duplicate" })
		if len(ch) != 0 {
			t.Fatal("late sender released the replacement cooldown")
		}
	})
}

func TestDroppedDropperOverflowKeepsUnreportedLosses(t *testing.T) {
	fm := newDropperWiringTestMonitor(t.TempDir(), time.Minute)
	fm.dropper.tr.maxTracked = 0
	ch := make(chan alert.Finding, 1)
	fm.alertCh = ch
	ch <- alert.Finding{}
	for i := uint64(1); i <= 2; i++ {
		fm.dropper.tr.Observe(dropperCandidate{Path: "/x.php", Device: 1, Inode: i})
		fm.reportDropperOverflow()
	}
	if fm.droppedAlerts != 2 || fm.dropperOverflowReported != 0 {
		t.Fatalf("dropped %d warnings and marked %d losses reported", fm.droppedAlerts, fm.dropperOverflowReported)
	}
	<-ch
	fm.reportDropperOverflow()
	select {
	case f := <-ch:
		if f.Check != "self_deleting_dropper_overflow" || !strings.Contains(f.Details, "2 candidate(s)") {
			t.Fatalf("expected both losses in one warning, got %+v", f)
		}
	default:
		t.Fatal("lost the pending overflow warning")
	}
}

func TestDroppedConfirmedPHPUsesOriginalClaim(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.php")
	body := []byte("<?php echo 1;")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	fd := openRawFd(t, path)
	info := scannedIdentity(fd)
	old := inlineQuarantineConfirmedPHP
	t.Cleanup(func() { inlineQuarantineConfirmedPHP = old })
	stamp := time.Now().UTC()
	inlineQuarantineConfirmedPHP = func(_ *config.Config, f *alert.Finding, _ string, _ []byte, _ os.FileInfo, _ int) (string, bool, *alert.Finding) {
		f.Timestamp = stamp
		return "", false, nil
	}
	ch := make(chan alert.Finding, 1)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch}
	raise := func() {
		fm.sendConfirmedPHPFinding(fd, body, info, alert.Finding{
			Severity: alert.Critical, Check: "webshell_content_realtime", Message: "m", FilePath: path,
		})
	}
	ch <- alert.Finding{}
	raise()
	<-ch
	raise()
	if fm.droppedAlerts != 1 || len(ch) != 1 || (<-ch).Timestamp != stamp {
		t.Fatal("timestamp change during quarantine lost the retry or its updated timestamp")
	}
}

func TestConcurrentAlertsRecoverAfterDrops(t *testing.T) {
	ch := make(chan alert.Finding, 1)
	fm := &FileMonitor{alertCh: ch}
	burst := func() {
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 32 {
			wg.Go(func() {
				<-start
				fm.sendAlertWithPath(alert.High, "c", "m", "", "/a.php", "")
			})
		}
		close(start)
		wg.Wait()
	}
	ch <- alert.Finding{}
	burst()
	dropped := fm.droppedAlerts
	if dropped == 0 {
		t.Fatal("the full queue dropped nothing")
	}
	<-ch
	burst()
	if len(ch) != 1 || fm.droppedAlerts != dropped {
		t.Fatalf("after recovery queued %d and dropped %d more", len(ch), fm.droppedAlerts-dropped)
	}
}

// An account can make its own alerts slow to prepare. Workers that share the
// cooldown key must move on to other files instead of waiting for it.
func TestSlowAlertDoesNotHoldOtherWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fm := newTestFileMonitor(t)
		go fm.reportUnresolvedOnDevice(1, func() string {
			time.Sleep(alertDedupTTL / 2)
			return ""
		})
		synctest.Wait()
		start := time.Now()
		fm.reportUnresolvedOnDevice(1, func() string { return "" })
		if waited := time.Since(start); waited != 0 {
			t.Fatalf("worker waited %v for another worker's alert", waited)
		}
		time.Sleep(alertDedupTTL)
		if len(fm.alertCh) != 1 {
			t.Fatalf("queued %d alerts, want 1", len(fm.alertCh))
		}
	})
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
	fm.withAlertCooldown("c", alert.Critical, old, nil, func() bool {
		if !fm.shouldAlert("c", "/a.php") {
			t.Fatal("expired cooldown was not claimed again")
		}
		return false
	}, "/a.php")
	if fm.shouldAlert("c", "/a.php") {
		t.Fatal("a late drop released a newer cooldown")
	}
}

func (fm *FileMonitor) shouldAlertAt(check, path string, now time.Time) bool {
	return fm.withAlertCooldown(check, alert.Critical, now, nil, func() bool { return true }, path)
}
