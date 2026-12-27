package emailav

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const releaseID = "2jKPFm-000abc-1X"

func heldMail(t *testing.T) (*Quarantine, string, string) {
	t.Helper()
	spool := setupTestSpool(t, releaseID)
	q := NewQuarantine(t.TempDir())
	q.allowedSpoolDirs = []string{spool}
	if err := q.QuarantineMessage(releaseID, spool, &ScanResult{}, QuarantineEnvelope{}); err != nil {
		t.Fatal(err)
	}
	return q, filepath.Join(q.baseDir, releaseID, releaseID), filepath.Join(spool, releaseID)
}

func TestReleaseMissingFilePreservesOtherHalf(t *testing.T) {
	for _, missing := range []string{"-D", "-H"} {
		t.Run(missing, func(t *testing.T) {
			q, held, queued := heldMail(t)
			if err := os.Remove(held + missing); err != nil {
				t.Fatal(err)
			}
			if err := q.ReleaseMessage(releaseID); err == nil {
				t.Error("incomplete release succeeded")
			}
			other := "-D"
			if missing == other {
				other = "-H"
			}
			if _, err := os.Stat(held + other); err != nil {
				t.Errorf("other half lost: %v", err)
			}
			if _, err := os.Stat(queued + other); !os.IsNotExist(err) {
				t.Errorf("published incomplete message: %v", err)
			}
			if _, err := q.GetMessage(releaseID); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestReleaseMoveNotFoundIsNotSuccess(t *testing.T) {
	for _, suffix := range []string{"-H", "-D"} {
		t.Run(suffix, func(t *testing.T) {
			q, held, queued := heldMail(t)
			rename := moveFileRename
			t.Cleanup(func() { moveFileRename = rename })
			moveFileRename = func(src, dst string) error {
				if strings.HasSuffix(src, suffix) {
					return &os.LinkError{Op: "rename", Old: src, New: dst, Err: syscall.ENOENT}
				}
				return rename(src, dst)
			}
			if err := q.ReleaseMessage(releaseID); !errors.Is(err, syscall.ENOENT) {
				t.Errorf("release error %v", err)
			}
			if _, err := os.Stat(held + suffix); err != nil {
				t.Errorf("lost %s: %v", suffix, err)
			}
			if _, err := os.Stat(queued + "-H"); !os.IsNotExist(err) {
				t.Errorf("published header: %v", err)
			}
			moveFileRename = rename
			if err := q.ReleaseMessage(releaseID); err != nil {
				t.Errorf("retry: %v", err)
			}
		})
	}
}

func TestReleaseRetryChecksQueuedBody(t *testing.T) {
	q, held, queued := heldMail(t)
	rename := moveFileRename
	t.Cleanup(func() { moveFileRename = rename })
	moveFileRename = func(src, dst string) error {
		if strings.HasSuffix(src, "-H") {
			return syscall.EIO
		}
		return rename(src, dst)
	}
	if err := q.ReleaseMessage(releaseID); !errors.Is(err, syscall.EIO) {
		t.Fatal(err)
	}
	moveFileRename = rename
	if err := os.WriteFile(queued+"-D", []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := q.ReleaseMessage(releaseID); err == nil {
		t.Error("released a different body")
	}
	if _, err := os.Stat(held + "-H"); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseCannotRaceExpiry(t *testing.T) {
	q, _, queued := heldMail(t)
	rename := moveFileRename
	t.Cleanup(func() { moveFileRename = rename })
	moveFileRename = func(src, dst string) error {
		if strings.HasSuffix(src, "-D") {
			if count, err := q.CleanExpired(-time.Hour); count != 0 || err != nil {
				t.Errorf("cleanup during release: %d %v", count, err)
			}
		}
		return rename(src, dst)
	}
	if err := q.ReleaseMessage(releaseID); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-H", "-D"} {
		if _, err := os.Stat(queued + suffix); err != nil {
			t.Error(err)
		}
	}
}

func TestCrossDeviceReleasePublishesOnlyCompleteFiles(t *testing.T) {
	q, _, queued := heldMail(t)
	forceMoveFileEXDEV(t)
	hook := moveFileAfterCrossDeviceCopy
	t.Cleanup(func() { moveFileAfterCrossDeviceCopy = hook })
	moveFileAfterCrossDeviceCopy = func(src, dst string) error {
		if strings.HasSuffix(src, "-H") {
			if _, err := os.Stat(queued + "-H"); !os.IsNotExist(err) {
				t.Error("header visible before all copy checks finished")
			}
			return syscall.EIO
		}
		return nil
	}
	if err := q.ReleaseMessage(releaseID); !errors.Is(err, syscall.EIO) {
		t.Fatal(err)
	}
	moveFileAfterCrossDeviceCopy = hook
	if err := q.ReleaseMessage(releaseID); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseRetriesAfterPublicationSyncError(t *testing.T) {
	for name, step := range map[string]int{"body": 1, "header": 3} {
		t.Run(name, func(t *testing.T) {
			q, _, queued := heldMail(t)
			forceMoveFileEXDEV(t)
			old := moveFileSyncDir
			t.Cleanup(func() { moveFileSyncDir = old })
			calls := 0
			moveFileSyncDir = func(dir string) error {
				calls++
				if calls == step {
					return syscall.EIO
				}
				return old(dir)
			}
			if err := q.ReleaseMessage(releaseID); !errors.Is(err, syscall.EIO) {
				t.Fatal(err)
			}
			moveFileSyncDir = old
			if err := q.ReleaseMessage(releaseID); err != nil {
				t.Fatalf("retry: %v", err)
			}
			for suffix, want := range map[string]string{"-H": "test header data", "-D": "test body data"} {
				if data, err := os.ReadFile(queued + suffix); err != nil || string(data) != want {
					t.Errorf("%s: %q, %v", suffix, data, err)
				}
			}
		})
	}
}

func TestReleaseAfterInterruptedQuarantine(t *testing.T) {
	for _, change := range []bool{false, true} {
		q := NewQuarantine(t.TempDir())
		spool := setupTestSpool(t, releaseID)
		q.allowedSpoolDirs = []string{spool}
		syncDir := moveFileSyncDir
		moveFileSyncDir = func(string) error { return syscall.EIO }
		err := q.QuarantineMessage(releaseID, spool, &ScanResult{}, QuarantineEnvelope{})
		moveFileSyncDir = syncDir
		if !errors.Is(err, syscall.EIO) {
			t.Fatal(err)
		}
		queued := filepath.Join(spool, releaseID)
		if change {
			if err = os.WriteFile(queued+"-D", []byte("different"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		err = q.ReleaseMessage(releaseID)
		if change {
			if err == nil {
				t.Fatal("different queued body released")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(queued + "-D")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if !q.Released(releaseID, queued+"-H", f) {
			t.Error("original body was not released")
		}
	}
}

func TestQuarantineResumesAfterMetadataOnly(t *testing.T) {
	q, held, queued := heldMail(t)
	for _, suffix := range []string{"-D", "-H"} {
		if err := os.Rename(held+suffix, queued+suffix); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.QuarantineMessage(releaseID, filepath.Dir(queued), &ScanResult{}, QuarantineEnvelope{}); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-D", "-H"} {
		if _, err := os.Stat(held + suffix); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFailedReleaseSurvivesExpiryBeforeBodyMove(t *testing.T) {
	q, held, _ := heldMail(t)
	rename := moveFileRename
	t.Cleanup(func() { moveFileRename = rename })
	moveFileRename = func(string, string) error { return syscall.EIO }
	if err := q.ReleaseMessage(releaseID); !errors.Is(err, syscall.EIO) {
		t.Fatal(err)
	}
	moveFileRename = rename
	if n, err := q.CleanExpired(-time.Hour); n != 0 || err == nil {
		t.Errorf("incomplete release cleanup %d %v", n, err)
	}
	for _, suffix := range []string{"-D", "-H"} {
		if _, err := os.Stat(held + suffix); err != nil {
			t.Error(err)
		}
	}
	if err := q.ReleaseMessage(releaseID); err != nil {
		t.Fatal(err)
	}
}

// Exim rewrites the envelope part of the header file each time a delivery is
// put off, then opens the body again for the next attempt.
func TestReleaseSurvivesDeferredDelivery(t *testing.T) {
	spool := setupTestSpool(t, releaseID)
	queued := filepath.Join(spool, releaseID)
	q := NewQuarantine(t.TempDir())
	q.allowedSpoolDirs = []string{spool}
	const headers = "\n\n020  Subject: released\n"
	if err := os.WriteFile(queued+"-H", []byte(releaseID+"-H\nmailnull 47 12\n<a@example.com>\n1 0\n-N\nXX\n1\nb@example.com"+headers), 0600); err != nil {
		t.Fatal(err)
	}
	if err := q.QuarantineMessage(releaseID, spool, &ScanResult{}, QuarantineEnvelope{}); err != nil {
		t.Fatal(err)
	}
	if err := q.ReleaseMessage(releaseID); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(queued + "-D")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for _, tc := range []struct {
		name, header string
		want         bool
	}{
		{"deferred", releaseID + "-H\nmailnull 47 12\n<a@example.com>\n1 0\n-host_lookup_deferred\nYN b@example.com\nNN c@example.com\n1\nb@example.com" + headers, true},
		{"other headers", releaseID + "-H\nmailnull 47 12\n<a@example.com>\n1 0\nXX\n1\nb@example.com\n\n017  Subject: other\n", false},
	} {
		if err := os.WriteFile(queued+"-H", []byte(tc.header), 0600); err != nil {
			t.Fatal(err)
		}
		if got := q.Released(releaseID, queued+"-H", f); got != tc.want {
			t.Errorf("%s: released = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestReleaseAfterInterruptedHeaderCopy(t *testing.T) {
	for _, changed := range []bool{false, true} {
		q := NewQuarantine(t.TempDir())
		spool := setupTestSpool(t, releaseID)
		q.allowedSpoolDirs = []string{spool}
		forceMoveFileEXDEV(t)
		syncDir := moveFileSyncDir
		moveFileSyncDir = func(string) error { return syscall.EIO }
		err := q.QuarantineMessage(releaseID, spool, &ScanResult{}, QuarantineEnvelope{})
		moveFileSyncDir = syncDir
		if !errors.Is(err, syscall.EIO) {
			t.Fatal(err)
		}
		held := filepath.Join(q.baseDir, releaseID, releaseID)
		queued := filepath.Join(spool, releaseID)
		if changed {
			if err = os.WriteFile(held+"-H", []byte("different"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		err = q.ReleaseMessage(releaseID)
		body, openErr := os.Open(queued + "-D")
		if openErr != nil {
			t.Fatal(openErr)
		}
		defer func() { _ = body.Close() }()
		if (err != nil) != changed || q.Released(releaseID, queued+"-H", body) == changed {
			t.Errorf("changed=%t: release error %v, want only matching copies released", changed, err)
		}
	}
}

func TestReleaseRetryRenewsDecision(t *testing.T) {
	q, held, queued := heldMail(t)
	record := filepath.Join(q.baseDir, releasedDirName, releaseID)
	digest, err := releaseDigest(held+"-H", held+"-D")
	if err != nil {
		t.Fatal(err)
	}
	if err := recordRelease(record, digest); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(held+"-D", queued+"-D"); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(record, old, old); err != nil {
		t.Fatal(err)
	}
	if err := q.ReleaseMessage(releaseID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.CleanExpired(time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(record); err != nil {
		t.Errorf("successful retry lost its release record: %v", err)
	}
}

func TestReleaseChecksAllCopiesBeforeRemoval(t *testing.T) {
	q, held, queued := heldMail(t)
	digest, err := releaseDigest(held+"-H", held+"-D")
	if err != nil {
		t.Fatal(err)
	}
	if err := recordRelease(filepath.Join(q.baseDir, releasedDirName, releaseID), digest); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-D", "-H"} {
		if err := os.Link(held+suffix, queued+suffix); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(held + "-H"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(held+"-H", []byte("different"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := q.ReleaseMessage(releaseID); err == nil {
		t.Fatal("released despite mismatched copy")
	}
	if _, err := os.Stat(held + "-D"); err != nil {
		t.Errorf("removed recovery body: %v", err)
	}
}

func TestReleaseHeaderFraming(t *testing.T) {
	q, _, queued := heldMail(t)
	if err := q.ReleaseMessage(releaseID); err != nil {
		t.Fatal(err)
	}
	body, err := os.Open(queued + "-D")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = body.Close() }()
	header := queued + "-H"
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(header, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("id-H\nuser 1 1\n\ntest header data")
	if q.Released(releaseID, header, body) {
		t.Error("unframed header accepted as framed message")
	}
	const lines = "020  Subject: released\n"
	write("id-H\r\nuser 1 1\r\n1 0\r\n\r\n" + lines)
	if err := q.QuarantineMessage(releaseID, filepath.Dir(queued), &ScanResult{}, QuarantineEnvelope{}); err != nil {
		t.Fatal(err)
	}
	if err := q.ReleaseMessage(releaseID); err != nil {
		t.Fatal(err)
	}
	write("id-H\r\nuser 1 1\r\n2 1\r\n\r\n" + lines)
	if !q.Released(releaseID, header, body) {
		t.Error("envelope change invalidated release")
	}
}

func TestCrossDeviceReleasePreservesChangedSource(t *testing.T) {
	q, held, queued := heldMail(t)
	forceMoveFileEXDEV(t)
	hook := moveFileAfterCrossDeviceCopy
	t.Cleanup(func() { moveFileAfterCrossDeviceCopy = hook })
	moveFileAfterCrossDeviceCopy = func(src, dst string) error {
		return os.WriteFile(src, []byte("new body"), 0600)
	}
	if err := q.ReleaseMessage(releaseID); err == nil {
		t.Error("release succeeded after in-place write")
	}
	if data, err := os.ReadFile(held + "-D"); err != nil || string(data) != "new body" {
		t.Errorf("changed source lost: %q, %v", data, err)
	}
	if _, err := os.Stat(queued + "-H"); !os.IsNotExist(err) {
		t.Errorf("header published: %v", err)
	}
}

func TestQuarantineMoveNotFoundRollsBackPair(t *testing.T) {
	for _, suffix := range []string{"-D", "-H"} {
		t.Run(suffix, func(t *testing.T) {
			spool := setupTestSpool(t, releaseID)
			q := NewQuarantine(t.TempDir())
			rename := moveFileRename
			t.Cleanup(func() { moveFileRename = rename })
			moveFileRename = func(src, dst string) error {
				if strings.HasSuffix(src, suffix) {
					return &os.LinkError{Op: "rename", Old: src, New: dst, Err: syscall.ENOENT}
				}
				return rename(src, dst)
			}
			if err := q.QuarantineMessage(releaseID, spool, &ScanResult{}, QuarantineEnvelope{}); !errors.Is(err, syscall.ENOENT) {
				t.Errorf("missing move reported as %v", err)
			}
			for _, name := range []string{"-D", "-H"} {
				if _, err := os.Stat(filepath.Join(spool, releaseID+name)); err != nil {
					t.Errorf("missing queued file after rollback: %v", err)
				}
			}
		})
	}
}

func TestReleaseRecordFailureSurvivesExpiry(t *testing.T) {
	q, held, queued := heldMail(t)
	dir := filepath.Join(q.baseDir, releasedDirName)
	if err := os.WriteFile(dir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := q.ReleaseMessage(releaseID); err == nil {
		t.Fatal("expected record write error")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	restarted := NewQuarantine(q.baseDir)
	restarted.allowedSpoolDirs = q.allowedSpoolDirs
	if n, err := restarted.CleanExpired(-time.Hour); n != 0 || err == nil {
		t.Errorf("failed release expired: %d %v", n, err)
	}
	for _, suffix := range []string{"-H", "-D"} {
		if _, err := os.Stat(held + suffix); err != nil {
			t.Error(err)
		}
	}
	if err := restarted.ReleaseMessage(releaseID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(queued + "-H"); err != nil {
		t.Error(err)
	}
}

func TestCrossDeviceReleaseKeepsBodyUntilDurable(t *testing.T) {
	q, held, queued := heldMail(t)
	forceMoveFileEXDEV(t)
	syncDir := moveFileSyncDir
	t.Cleanup(func() { moveFileSyncDir = syncDir })
	moveFileSyncDir = func(dir string) error {
		if dir == filepath.Dir(queued) {
			if err := os.Remove(queued + "-D"); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		return syncDir(dir)
	}
	if err := q.ReleaseMessage(releaseID); err == nil {
		t.Error("release claimed success after the queue lost the destination")
	}
	for _, suffix := range []string{"-H", "-D"} {
		if _, err := os.Stat(held + suffix); err != nil {
			t.Error(err)
		}
	}
}
