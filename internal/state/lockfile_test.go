package state

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
