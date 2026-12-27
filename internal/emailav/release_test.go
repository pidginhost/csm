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
