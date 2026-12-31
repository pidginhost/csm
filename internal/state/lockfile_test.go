package state

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/store"
)

func TestAcquireLockHasOneHolderAcrossReleases(t *testing.T) {
	dir := t.TempDir()
	var holders, acquired atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 3000 {
				lock, err := AcquireLock(dir)
				if err != nil {
					continue
				}
				if holders.Add(1) > 1 {
					t.Error("two holders have the state lock")
					return
				}
				acquired.Add(1)
				time.Sleep(20 * time.Microsecond)
				holders.Add(-1)
				lock.Release()
			}
		})
	}
	wg.Wait()
	if acquired.Load() < 2 {
		t.Fatalf("lock acquired %d times, want repeated handovers", acquired.Load())
	}
}

func TestReleaseTwiceKeepsAnotherHoldersFile(t *testing.T) {
	dir := t.TempDir()
	first, err := AcquireLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	first.Release()
	second, err := AcquireLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Release()
	first.Release()
	if third, err := AcquireLock(dir); err == nil {
		third.Release()
		t.Fatal("a repeated release let a second holder in")
	}
}

// Whoever takes the lock reads files of one archive, not of two.
func TestAcquireLockFinishesARestore(t *testing.T) {
	dir := t.TempDir()
	file := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file("csm.db", "old")
	file(".csm-restore-new-1", "new")
	if err := store.SaveReplaceList(dir, []store.ReplaceStep{{To: filepath.Join(dir, "csm.db"), From: ".csm-restore-new-1"}}); err != nil {
		t.Fatal(err)
	}
	lock, err := AcquireLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if data, readErr := os.ReadFile(filepath.Join(dir, "csm.db")); readErr != nil || string(data) != "new" {
		t.Fatalf("database = %q, %v", data, readErr)
	}
	lock.Release()

	file("replace_list.json", "{")
	var unfinished *UnfinishedRestoreError
	if _, err = AcquireLock(dir); !errors.As(err, &unfinished) {
		t.Fatalf("lock beside an unreadable list = %v", err)
	}
	if err = os.Remove(filepath.Join(dir, "replace_list.json")); err != nil {
		t.Fatal(err)
	}
	if lock, err = AcquireLock(dir); err != nil {
		t.Fatalf("the refusal kept the lock: %v", err)
	}
	lock.Release()
}
