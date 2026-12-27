package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
)

func TestFailedApplySyncsDisarmBeforeDroppingSnapshots(t *testing.T) {
	_, confirm, snapshot, legacy, _ := setupFirewallDeadmanState(t)
	t.Cleanup(func() { syncFirewallStateDir = atomicio.SyncParentDir; setFirewallDeadmanOnRollback(nil) })
	failure := errors.New("directory sync failed")
	applied := false
	syncFirewallStateDir = func(dir string) error {
		if !applied {
			return nil
		}
		if dir != filepath.Dir(confirm) {
			t.Fatalf("sync of %s", dir)
		}
		requirePathMissing(t, confirm)
		requirePathExists(t, snapshot)
		return failure
	}
	err := applyFirewallDeadman(confirm, snapshot, legacy, time.Hour, func() error { applied = true; return errors.New("rejected") })
	if !errors.Is(err, failure) {
		t.Fatalf("missing disarm failure: %v", err)
	}
	requirePathExists(t, snapshot)
	requirePathExists(t, firewallStateSnapshotPath(snapshot))
}

func TestNewWindowCannotReplaceUnsyncedSnapshots(t *testing.T) {
	_, confirm, snapshot, legacy, _ := setupFirewallDeadmanState(t)
	t.Cleanup(func() { syncFirewallStateDir = atomicio.SyncParentDir; setFirewallDeadmanOnRollback(nil) })
	writeTestFile(t, snapshot, "prior snapshot")
	failure := errors.New("directory sync failed")
	syncFirewallStateDir = func(dir string) error {
		if dir == filepath.Dir(confirm) {
			return failure
		}
		return nil
	}
	err := applyFirewallDeadman(confirm, snapshot, legacy, time.Minute, func() error { t.Error("applied over uncertain window"); return nil })
	if !errors.Is(err, failure) {
		t.Fatalf("expected sync failure, got %v", err)
	}
	requireFileContent(t, snapshot, "prior snapshot")
	requirePathMissing(t, confirm)
}

func TestNewWindowSyncsFirewallDirectoryEntry(t *testing.T) {
	_, confirm, snapshot, legacy, _ := setupFirewallDeadmanState(t)
	if err := os.Remove(filepath.Dir(confirm)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syncFirewallStateDir = atomicio.SyncParentDir; setFirewallDeadmanOnRollback(nil) })
	failure := errors.New("parent sync failed")
	syncFirewallStateDir = func(dir string) error {
		if dir == filepath.Dir(filepath.Dir(confirm)) {
			return failure
		}
		return nil
	}
	err := applyFirewallDeadman(confirm, snapshot, legacy, time.Minute, func() error { t.Error("applied before directory durable"); return nil })
	if !errors.Is(err, failure) {
		t.Fatalf("expected parent sync failure, got %v", err)
	}
	requirePathMissing(t, confirm)
}
