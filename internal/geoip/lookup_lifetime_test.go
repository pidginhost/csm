package geoip

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestCloseDuringGeoIPReload(t *testing.T) {
	r := &lookupReader{}
	db := Open(r, countryDir(t, "RO"))
	started, finish := make(chan *os.File), make(chan struct{})
	r.answer = func(_ context.Context, city *os.File, _ []netip.Addr) ([]Info, error) {
		started <- city
		<-finish
		return nil, nil
	}
	done := make(chan error)
	go func() { done <- db.Reload() }()
	replacement := <-started
	db.Close()
	close(finish)
	if err := <-done; !errors.Is(err, os.ErrClosed) {
		t.Errorf("reload after close: %v", err)
	}
	if _, err := replacement.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("reload left its new file open: %v", err)
	}
	r.answer = nil
	before := r.calls.Load()
	if err := db.Reload(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("reopened a closed DB: %v", err)
	}
	if got := db.Lookup("192.0.2.1"); got != (Info{IP: "192.0.2.1"}) || before != r.calls.Load() {
		t.Errorf("closed DB still in use: %+v", got)
	}
	db.Close()
}

func TestCloseDuringGeoIPLookup(t *testing.T) {
	r := &lookupReader{}
	db := Open(r, countryDir(t, "RO"))
	db.Lookup("192.0.2.1")
	started, finish := make(chan *os.File), make(chan struct{})
	r.answer = func(_ context.Context, city *os.File, addrs []netip.Addr) ([]Info, error) {
		started <- city
		<-finish
		return r.InProcess.Lookup(t.Context(), city, nil, addrs)
	}
	done := make(chan Info)
	go func() { done <- db.Lookup("192.0.2.2") }()
	inUse := <-started
	db.Close()
	if _, err := inUse.Stat(); err != nil {
		t.Errorf("closed the reader's descriptor during a lookup: %v", err)
	}
	close(finish)
	if info := <-done; info != (Info{IP: "192.0.2.2", Country: "RO", Network: "192.0.2.0/24"}) {
		t.Errorf("in-flight lookup: %+v", info)
	}
	if _, err := inUse.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("reader descriptor still open: %v", err)
	}
	if len(db.cache) != 0 {
		t.Errorf("closed DB cached %d answers", len(db.cache))
	}
}

func TestReloadIgnoresOldLookupFailure(t *testing.T) {
	dir := countryDir(t, "RO")
	r := &lookupReader{}
	db := Open(r, dir)
	defer db.Close()
	started, finish := make(chan struct{}), make(chan struct{})
	r.answer = func(ctx context.Context, city *os.File, addrs []netip.Addr) ([]Info, error) {
		if len(addrs) == 0 {
			return r.InProcess.Lookup(ctx, city, nil, addrs)
		}
		close(started)
		<-finish
		return nil, errors.New("old database failed")
	}
	done := make(chan Info)
	go func() { done <- db.Lookup("192.0.2.1") }()
	<-started
	writeCountry(t, dir, "DE")
	if err := db.Reload(); err != nil {
		t.Fatal(err)
	}
	close(finish)
	if got := <-done; !got.Unavailable {
		t.Errorf("old lookup: %+v", got)
	}
	r.answer = nil
	if got := db.Lookup("192.0.2.1"); got.Country != "DE" {
		t.Errorf("late failure paused the new database: %+v", got)
	}
}

func TestCloseStopsGeoIPWarmUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lookupReader{}
		db := Open(r, countryDir(t, "RO"))
		var warm *os.File
		r.answer = func(ctx context.Context, city *os.File, addrs []netip.Addr) ([]Info, error) {
			if len(addrs) == 0 {
				warm = city
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if got := db.Lookup("192.0.2.1"); !got.Unavailable {
			t.Fatalf("hung lookup: %+v", got)
		}
		synctest.Wait()
		if warm == nil {
			t.Fatal("warm-up did not start")
		}
		db.Close()
		synctest.Wait()
		if _, err := warm.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Errorf("warm-up still running after close: %v", err)
			time.Sleep(openTimeout)
		}
	})
}

// Stopping a worker can take longer than the lookup's entire budget.
func TestGeoIPLookupDoesNotWaitForCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lookupReader{}
		db := Open(r, countryDir(t, "RO"))
		defer db.Close()
		var inUse *os.File
		r.answer = func(ctx context.Context, city *os.File, addrs []netip.Addr) ([]Info, error) {
			if len(addrs) == 0 {
				return nil, errors.New("no worker")
			}
			inUse = city
			<-ctx.Done()
			time.Sleep(3 * time.Second)
			if _, err := city.Stat(); err != nil {
				t.Errorf("descriptor closed before the reader returned: %v", err)
			}
			return nil, ctx.Err()
		}
		began := time.Now()
		if got := db.Lookup("192.0.2.1"); !got.Unavailable || time.Since(began) != lookupWait {
			t.Errorf("lookup took %v, got %+v", time.Since(began), got)
		}
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if _, err := inUse.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Errorf("reader descriptor still open: %v", err)
		}
	})
}

func TestLookupAllKeepsOnlyCompletedBatches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lookupReader{}
		db := Open(r, countryDir(t, "RO"))
		defer db.Close()
		ips := make([]string, MaxLookupBatch+1)
		addr := netip.MustParseAddr("192.0.2.1")
		for i := range ips {
			ips[i], addr = addr.String(), addr.Next()
		}
		r.answer = func(ctx context.Context, city *os.File, addrs []netip.Addr) ([]Info, error) {
			switch len(addrs) {
			case MaxLookupBatch:
				return r.InProcess.Lookup(ctx, city, nil, addrs)
			case 1:
				<-ctx.Done()
				time.Sleep(time.Second)
				return r.InProcess.Lookup(ctx, city, nil, addrs)
			default:
				return nil, errors.New("worker unavailable")
			}
		}
		got := db.LookupAll(ips)
		time.Sleep(lookupPause)
		synctest.Wait()
		var missing string
		for i, info := range got {
			if info == (Info{IP: ips[i], Unavailable: true}) && missing == "" {
				missing = ips[i]
			} else if info != (Info{IP: ips[i], Country: "RO", Network: "192.0.2.0/24"}) {
				t.Fatalf("unexpected answer for %s: %+v", ips[i], info)
			}
		}
		if missing == "" || len(db.cache) != MaxLookupBatch {
			t.Fatalf("missing %q, cached %d", missing, len(db.cache))
		}
		r.answer = nil
		before := r.calls.Load()
		if retry := db.Lookup(missing); retry.Country != "RO" || r.calls.Load() != before+1 {
			t.Errorf("missing answer was not retried: %+v", retry)
		}
	})
}

func TestGeoIPConcurrentReloadsKeepNewestFiles(t *testing.T) {
	dir := countryDir(t, "RO")
	r := &lookupReader{}
	db := Open(r, dir)
	defer db.Close()
	writeCountry(t, dir, "DE")
	first, finish := make(chan *os.File, 1), make(chan struct{})
	r.answer = func(ctx context.Context, city *os.File, addrs []netip.Addr) ([]Info, error) {
		if r.calls.Load() == 2 {
			first <- city
			<-finish
		}
		return r.InProcess.Lookup(ctx, city, nil, addrs)
	}
	done := make(chan error)
	go func() { done <- db.Reload() }()
	older := <-first
	writeCountry(t, dir, "FR")
	if err := db.Reload(); err != nil {
		t.Fatal(err)
	}
	close(finish)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := older.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("superseded reload left its file open: %v", err)
	}
	if got := db.Lookup("192.0.2.1"); got.Country != "FR" {
		t.Errorf("superseded the latest update: %+v", got)
	}
}

func TestGeoIPWarmUpAloneDoesNotRestartRecoveryWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lookupReader{}
		db := Open(r, countryDir(t, "RO"))
		defer db.Close()
		r.answer = func(ctx context.Context, _ *os.File, addrs []netip.Addr) ([]Info, error) {
			if len(addrs) == 0 {
				return nil, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		for began := time.Now(); time.Since(began) <= recoveryWait+lookupPause; time.Sleep(lookupPause) {
			if got := db.Lookup("192.0.2.1"); !got.Unavailable {
				t.Fatalf("hung lookup: %+v", got)
			}
			synctest.Wait()
		}
		if db.Interrupted() {
			t.Error("successful open checks kept an outage short forever")
		}
	})
}
