package geoip

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/geoip/geoiptest"
)

// lookupReader counts lookups and fails or waits when told to.
type lookupReader struct {
	InProcess
	calls  atomic.Int32
	answer func(ctx context.Context, city *os.File, addrs []netip.Addr) ([]Info, error)
}

func (r *lookupReader) Lookup(ctx context.Context, city, asn *os.File, addrs []netip.Addr) ([]Info, error) {
	r.calls.Add(1)
	if len(addrs) > MaxLookupBatch {
		return nil, fmt.Errorf("%d addresses in one call", len(addrs))
	}
	if r.answer != nil {
		return r.answer(ctx, city, addrs)
	}
	return r.InProcess.Lookup(ctx, city, asn, addrs)
}

func countryDir(t *testing.T, code string) string {
	t.Helper()
	dir := t.TempDir()
	writeCountry(t, dir, code)
	return dir
}

func writeCountry(t *testing.T, dir, code string) {
	t.Helper()
	data := geoiptest.Database(t, map[string][]string{code: {"192.0.2.0/24", "2001:db8:1::/48"}})
	// A download is a new file. The open one keeps its content.
	path := filepath.Join(dir, "GeoLite2-City.mmdb")
	if err := errors.Join(os.WriteFile(path+".new", data, 0o600), os.Rename(path+".new", path)); err != nil {
		t.Fatal(err)
	}
}

func TestLookupsAreCachedUntilAReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := countryDir(t, "RO")
		r := &lookupReader{}
		db := Open(r, dir)
		defer db.Close()
		check := func(ip, want string, calls int32) {
			t.Helper()
			before := r.calls.Load()
			if got := db.Lookup(ip); got.Country != want || got.IP != ip || got.Unavailable {
				t.Errorf("%s = %+v, want %q", ip, got, want)
			}
			if n := r.calls.Load() - before; n != calls {
				t.Errorf("%s took %d calls, want %d", ip, n, calls)
			}
		}
		check("192.0.2.1", "RO", 1)
		check("192.0.2.1", "RO", 0)
		check("198.51.100.1", "", 1) // unknown is an answer too
		check("198.51.100.1", "", 0)
		check("2001:db8:1::1", "RO", 1)
		check("2001:db8:1::1%eth0", "RO", 0)
		writeCountry(t, dir, "DE")
		check("192.0.2.1", "RO", 0)
		if err := db.Reload(); err != nil {
			t.Fatal(err)
		}
		check("192.0.2.1", "DE", 1)
		time.Sleep(lookupTTL)
		check("192.0.2.1", "DE", 1)
	})
}

func TestLookupAllAsksInBatches(t *testing.T) {
	r := &lookupReader{}
	db := Open(r, countryDir(t, "RO"))
	defer db.Close()
	ips := []string{"bad", ""}
	for i := range 250 {
		ips = append(ips, fmt.Sprintf("192.0.2.%d", i), fmt.Sprintf("192.0.2.%d", i))
	}
	before := r.calls.Load()
	got := db.LookupAll(ips)
	if n := r.calls.Load() - before; n != 3 {
		t.Errorf("%d calls for 250 addresses, want 3", n)
	}
	for i, info := range got {
		want := Info{IP: ips[i], Country: "RO", Network: "192.0.2.0/24"}
		if i < 2 {
			want = Info{IP: ips[i]}
		}
		if info != want {
			t.Fatalf("%q = %+v, want %+v", ips[i], info, want)
		}
	}
}

func TestLookupCacheIsBounded(t *testing.T) {
	db := Open(&lookupReader{}, countryDir(t, "RO"))
	defer db.Close()
	ips := make([]string, maxCachedInfos+150)
	addr := netip.MustParseAddr("2001:db8::1")
	for i := range ips {
		ips[i], addr = addr.String(), addr.Next()
	}
	db.LookupAll(ips)
	if n := len(db.cache); n == 0 || n > maxCachedInfos {
		t.Errorf("%d cached answers", n)
	}
}

// A dead worker answers unknown at once, is not started for every line, and
// what is already known stays known.
func TestLookupBacksOffAFailingReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lookupReader{}
		db := Open(r, countryDir(t, "RO"))
		defer db.Close()
		db.Lookup("192.0.2.1")
		r.answer = func(context.Context, *os.File, []netip.Addr) ([]Info, error) { return nil, errors.New("worker died") }
		r.calls.Store(0)
		for i := range 50 {
			ip := fmt.Sprintf("192.0.2.%d", 100+i)
			if got := db.Lookup(ip); got != (Info{IP: ip, Unavailable: true}) {
				t.Fatalf("%+v", got)
			}
		}
		if n := r.calls.Load(); n != 1 {
			t.Errorf("%d calls for 50 lines, want 1", n)
		}
		if got := db.Lookup("192.0.2.1"); got.Country != "RO" || got.Unavailable {
			t.Errorf("a cached answer became %+v", got)
		}
		if !db.Interrupted() {
			t.Error("a new failure is not an interruption")
		}
		time.Sleep(recoveryWait)
		if db.Interrupted() {
			t.Error("an old failure is still an interruption")
		}
		r.answer = nil
		if got := db.Lookup("192.0.2.100"); got.Country != "RO" || got.Unavailable {
			t.Errorf("after the pause: %+v", got)
		}
		if !db.Interrupted() {
			t.Error("the next failure would not be an interruption")
		}
	})
}

// A worker that hangs or starts slowly holds a log reader up once, and one
// start without a caller ends the pause early.
func TestLookupWaitIsShort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lookupReader{}
		db := Open(r, countryDir(t, "RO"))
		defer db.Close()
		ready := time.Now().Add(5 * time.Second)
		r.answer = func(ctx context.Context, city *os.File, addrs []netip.Addr) ([]Info, error) {
			select {
			case <-time.After(time.Until(ready)):
				return r.InProcess.Lookup(ctx, city, nil, addrs)
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		began := time.Now()
		for range 100 {
			if got := db.Lookup("192.0.2.1"); !got.Unavailable {
				t.Fatalf("%+v", got)
			}
		}
		if waited := time.Since(began); waited != lookupWait {
			t.Errorf("100 lines waited %v, want %v", waited, lookupWait)
		}
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if got := db.Lookup("192.0.2.1"); got.Country != "RO" {
			t.Errorf("the started worker is not used: %+v", got)
		}
	})
}

func TestHungReaderIsNotStartedAgainAndAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lookupReader{}
		db := Open(r, countryDir(t, "RO"))
		defer db.Close()
		r.calls.Store(0)
		r.answer = func(ctx context.Context, _ *os.File, _ []netip.Addr) ([]Info, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		for range int(warmUpInterval / time.Second) {
			db.Lookup("192.0.2.1")
			time.Sleep(time.Second)
		}
		// One each lookupPause, and one start without a caller.
		if n := r.calls.Load(); n > int32(warmUpInterval/lookupPause)+2 {
			t.Errorf("%d calls in %v", n, warmUpInterval)
		}
		time.Sleep(openTimeout)
	})
}

// An answer of the old database must not be kept after a reload.
func TestReloadDuringALookup(t *testing.T) {
	dir := countryDir(t, "RO")
	r := &lookupReader{}
	db := Open(r, dir)
	defer db.Close()
	asked, reloaded := make(chan struct{}), make(chan struct{})
	r.answer = func(ctx context.Context, city *os.File, addrs []netip.Addr) ([]Info, error) {
		if len(addrs) > 0 {
			close(asked)
			<-reloaded
			// The reload closed the database this lookup began with.
		}
		return r.InProcess.Lookup(ctx, city, nil, addrs)
	}
	done := make(chan Info)
	go func() { done <- db.Lookup("192.0.2.1") }()
	<-asked
	writeCountry(t, dir, "DE")
	if err := db.Reload(); err != nil {
		t.Fatal(err)
	}
	close(reloaded)
	if got := <-done; got.Country != "RO" {
		t.Errorf("lookup during the reload = %+v", got)
	}
	r.answer = nil
	if got := db.Lookup("192.0.2.1"); got.Country != "DE" {
		t.Errorf("lookup after the reload = %+v", got)
	}
}

// A reader that is slow but never fails must not hold up a log reader line
// after line, and a normal start or many quick answers must not count as slow.
func TestSlowReaderDoesNotHoldUpEveryLine(t *testing.T) {
	for name, tc := range map[string]struct {
		took  func(call int) time.Duration
		lines int
		most  time.Duration
		all   bool // every line gets its answer
	}{
		"always slow": {func(int) time.Duration { return lookupWait - time.Millisecond }, 1000, maxSlowWait + lookupWait, false},
		"slow start": {func(call int) time.Duration {
			if call == 0 {
				return lookupWait - time.Millisecond
			}
			return time.Millisecond
		}, 1000, 3 * time.Second, true},
		"quick": {func(int) time.Duration { return 5 * time.Millisecond }, 2000, 10 * time.Second, true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := &lookupReader{}
				db := Open(r, countryDir(t, "RO"))
				defer db.Close()
				call := 0
				r.answer = func(ctx context.Context, _ *os.File, addrs []netip.Addr) ([]Info, error) {
					time.Sleep(tc.took(call))
					call++
					return []Info{{IP: addrs[0].String(), Country: "RO"}}, ctx.Err()
				}
				began, unknown := time.Now(), 0
				addr := netip.MustParseAddr("2001:db8::1")
				for range tc.lines {
					if db.Lookup(addr.String()).Unavailable {
						unknown++
					}
					addr = addr.Next()
				}
				if waited := time.Since(began); waited > tc.most {
					t.Errorf("%d lines waited %v, want at most %v", tc.lines, waited, tc.most)
				}
				if tc.all && unknown > 0 {
					t.Errorf("%d lines got no answer", unknown)
				}
				time.Sleep(lookupPause)
				if got := db.Lookup(addr.String()); got.Country != "RO" {
					t.Errorf("after the pause: %+v", got)
				}
			})
		})
	}
}

// A lookup that began before a pause says nothing about the reader since then.
func TestLateAnswerDoesNotEndAPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lookupReader{}
		db := Open(r, countryDir(t, "RO"))
		defer db.Close()
		r.answer = func(_ context.Context, _ *os.File, addrs []netip.Addr) ([]Info, error) {
			if addrs[0] != netip.MustParseAddr("192.0.2.1") {
				return nil, errors.New("worker died")
			}
			time.Sleep(time.Second)
			return []Info{{IP: addrs[0].String(), Country: "RO"}}, nil
		}
		late := make(chan Info)
		go func() { late <- db.Lookup("192.0.2.1") }()
		time.Sleep(time.Millisecond)
		db.Lookup("192.0.2.2")
		if got := <-late; got.Country != "RO" {
			t.Errorf("late answer: %+v", got)
		}
		r.answer = nil
		if got := db.Lookup("192.0.2.3"); !got.Unavailable {
			t.Errorf("%+v, want the pause to last", got)
		}
		time.Sleep(lookupPause)
		if got := db.Lookup("192.0.2.3"); got.Country != "RO" {
			t.Errorf("after the pause: %+v", got)
		}
	})
}

// Lookups that began together run out of time one after the other. The later
// ones must not outlast the worker start that the first one caused.
func TestWorkerStartEndsAPauseForAllCallers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lookupReader{}
		db := Open(r, countryDir(t, "RO"))
		defer db.Close()
		r.answer = func(ctx context.Context, _ *os.File, addrs []netip.Addr) ([]Info, error) {
			if len(addrs) == 0 {
				time.Sleep(3 * time.Second)
				return nil, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		go db.Lookup("192.0.2.1")
		time.Sleep(time.Second)
		db.Lookup("192.0.2.2")
		time.Sleep(3 * time.Second)
		synctest.Wait()
		r.answer = nil
		if got := db.Lookup("192.0.2.3"); got.Country != "RO" {
			t.Errorf("%+v, want an answer from the started worker", got)
		}
	})
}

// A reader that only gives slow answers is no better than one that fails: the
// host must not wait for it for ever.
func TestSlowReaderIsNotAnEndlessInterruption(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lookupReader{}
		db := Open(r, countryDir(t, "RO"))
		defer db.Close()
		took := lookupWait - time.Millisecond
		r.answer = func(_ context.Context, _ *os.File, addrs []netip.Addr) ([]Info, error) {
			time.Sleep(took)
			return []Info{{IP: addrs[0].String(), Country: "RO"}}, nil
		}
		addr := netip.MustParseAddr("2001:db8::1")
		lookUpFor := func(d time.Duration) {
			for began := time.Now(); time.Since(began) < d; time.Sleep(time.Second) {
				db.Lookup(addr.String())
				addr = addr.Next()
			}
		}
		lookUpFor(time.Minute)
		if !db.Interrupted() {
			t.Error("a short slowdown is no interruption")
		}
		lookUpFor(recoveryWait)
		if db.Interrupted() {
			t.Error("still an interruption after recoveryWait")
		}
		took = time.Millisecond
		lookUpFor(lookupPause + time.Second)
		if !db.Interrupted() {
			t.Error("quick answers did not end the slowdown")
		}
	})
}

// The old database may be what makes the reader fail. An update that cannot be
// asked about yet still replaces it, or it would stay until the next download.
func TestReloadWithoutAnAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := countryDir(t, "RO")
		r := &lookupReader{}
		db := Open(r, dir)
		defer db.Close()
		r.answer = func(context.Context, *os.File, []netip.Addr) ([]Info, error) { return nil, errors.New("worker died") }
		db.Lookup("192.0.2.1")
		writeCountry(t, dir, "DE")
		if err := db.Reload(); err != nil {
			t.Fatal(err)
		}
		r.answer = nil
		time.Sleep(lookupPause)
		if got := db.Lookup("192.0.2.1"); got.Country != "DE" {
			t.Errorf("%+v, want the country of the new database", got)
		}
	})
}

func TestReloadRefusesADamagedDatabase(t *testing.T) {
	dir := countryDir(t, "RO")
	db := Open(&lookupReader{}, dir)
	defer db.Close()
	path := filepath.Join(dir, "GeoLite2-City.mmdb")
	if err := errors.Join(os.WriteFile(path+".new", []byte("junk"), 0o600), os.Rename(path+".new", path)); err != nil {
		t.Fatal(err)
	}
	if err := db.Reload(); err == nil {
		t.Error("a damaged database replaced a working one")
	}
	if got := db.Lookup("192.0.2.1"); got.Country != "RO" {
		t.Errorf("%+v", got)
	}
}

// At startup the worker can be late. The database is used once it answers.
func TestOpenWithoutAnAnswer(t *testing.T) {
	dir := countryDir(t, "RO")
	r := &lookupReader{answer: func(context.Context, *os.File, []netip.Addr) ([]Info, error) { return nil, errors.New("no worker") }}
	db := Open(r, dir)
	if db == nil {
		t.Fatal("the database is not used")
	}
	defer db.Close()
	if got := db.Lookup("192.0.2.1"); !got.Unavailable || db.Interrupted() {
		t.Errorf("%+v, interrupted %v; want a host without a reader", got, db.Interrupted())
	}
	if Open(nil, dir) != nil {
		t.Error("a database opened without a reader")
	}
}

func TestCheckInfo(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	good := Info{IP: "192.0.2.1", Country: "RO", CountryName: "Romania", City: "Iasi", ASN: 64512, ASOrg: "Example", Network: "192.0.2.0/24"}
	for _, info := range []Info{good, {IP: "192.0.2.1"}} {
		if err := CheckInfo(addr, info); err != nil {
			t.Errorf("%+v: %v", info, err)
		}
	}
	for name, change := range map[string]func(*Info){
		"address":       func(i *Info) { i.IP = "192.0.2.2" },
		"country case":  func(i *Info) { i.Country = "ro" },
		"country size":  func(i *Info) { i.Country = "ROU" },
		"control":       func(i *Info) { i.City = "a\x1b[2J" },
		"long":          func(i *Info) { i.ASOrg = string(make([]byte, 10000)) },
		"not utf-8":     func(i *Info) { i.CountryName = "\xff" },
		"network":       func(i *Info) { i.Network = "198.51.100.0/24" },
		"network form":  func(i *Info) { i.Network = "192.0.2.1/24" },
		"network text":  func(i *Info) { i.Network = "x" },
		"network IPv6":  func(i *Info) { i.Network = "::/0" },
		"number":        func(i *Info) { i.ASN = 1 << 40 },
		"registry data": func(i *Info) { i.RDAPOrg = "x" },
		"state":         func(i *Info) { i.Unavailable = true },
	} {
		bad := good
		change(&bad)
		if CheckInfo(addr, bad) == nil {
			t.Errorf("%s: %+v passed", name, bad)
		}
	}
}

func FuzzLookupMMDB(f *testing.F) {
	db := geoiptest.Database(f, map[string][]string{"RO": {"192.0.2.0/24", "2001:db8:1::/48"}, "": {"198.51.100.0/24"}})
	f.Add(db, "192.0.2.1")
	f.Add(db[:len(db)/2], "2001:db8:1::1")
	f.Add([]byte{}, "::ffff:192.0.2.1")
	f.Fuzz(func(t *testing.T, data []byte, ip string) {
		addr, err := netip.ParseAddr(ip)
		if err != nil || addr.Zone() != "" {
			return
		}
		for _, dbs := range [][2][]byte{{data, nil}, {nil, data}, {data, data}} {
			infos, err := LookupMMDB(dbs[0], dbs[1], []netip.Addr{addr})
			if err != nil {
				continue
			}
			if len(infos) != 1 {
				t.Fatalf("%d answers", len(infos))
			}
			if err := CheckInfo(addr, infos[0]); err != nil {
				t.Fatalf("the daemon rejects %+v: %v", infos[0], err)
			}
		}
	})
}
