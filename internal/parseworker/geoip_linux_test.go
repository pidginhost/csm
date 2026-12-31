package parseworker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/geoip/geoiptest"
	"github.com/pidginhost/csm/internal/workerproc"
)

func geoipReader(t testing.TB, env ...string) *GeoIPReader {
	t.Helper()
	r, err := NewGeoIPReader(RemoteConfig{Launch: func(int) workerproc.Launcher {
		return workerproc.ExecLauncher(os.Args[0], []string{"-test.run=^TestGeoIPWorkerHelper$"},
			append(os.Environ(), append([]string{"CSM_TEST_GEOIP_WORKER=1"}, env...)...))
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Stop() })
	return r
}

// TestGeoIPWorkerHelper is not a real test: it is the worker process.
func TestGeoIPWorkerHelper(t *testing.T) {
	if os.Getenv("CSM_TEST_GEOIP_WORKER") != "1" {
		return
	}
	conn, err := workerproc.ChildConn()
	if err != nil {
		os.Exit(2)
	}
	if lie := os.Getenv("CSM_TEST_GEOIP_LIE"); lie != "" {
		err = workerproc.Serve(context.Background(), conn, WorkerLimits, lyingGeoIPHandler(lie))
	} else {
		err = Serve(context.Background(), conn)
	}
	if err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func lyingGeoIPHandler(lie string) workerproc.Handler {
	return func(_ context.Context, req workerproc.Frame, _ []*os.File) (workerproc.Frame, []*os.File) {
		if req.Op == workerproc.OpHello {
			return workerproc.HelloReply(ProtocolVersion), nil
		}
		switch lie {
		case "die":
			os.Exit(3)
		case "descriptor":
			return workerproc.Frame{Payload: json.RawMessage(`{}`)}, []*os.File{memfdWith([]byte("x"))}
		case "long error":
			return workerproc.Frame{Error: strings.Repeat("x", 4096)}, nil
		}
		return workerproc.Frame{Payload: json.RawMessage(lie)}, nil
	}
}

type tarMember struct {
	name string
	body []byte
}

func geoipArchive(t testing.TB, members ...tarMember) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, m := range members {
		if err := tw.WriteHeader(&tar.Header{Name: m.name, Size: int64(len(m.body)), Mode: 0o600, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(m.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func outFile(t testing.TB) *os.File {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(t.TempDir(), "out"), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func isRefusal(err error) bool {
	return errors.Is(err, geoip.ErrRefused) && !errors.Is(err, workerproc.ErrWorkerFailed)
}

func TestGeoIPArchiveIsUnpackedInAWorker(t *testing.T) {
	const edition = "GeoLite2-City"
	db := geoiptest.Database(t, map[string][]string{"RO": {"192.0.2.0/24"}})
	good := geoipArchive(t, tarMember{"x/README.txt", []byte("x")}, tarMember{"x/" + edition + ".mmdb", db})
	r := geoipReader(t)
	out := outFile(t)
	if err := r.Unpack(context.Background(), feedFile(t, good), out, edition); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(out.Name()); err != nil || !bytes.Equal(got, db) {
		t.Errorf("unpacked %d bytes, %v; want %d", len(got), err, len(db))
	}

	var oversized bytes.Buffer
	zw := gzip.NewWriter(&oversized)
	if err := tar.NewWriter(zw).WriteHeader(&tar.Header{Name: "x/" + edition + ".mmdb", Size: geoip.MaxDatabaseBytes + 1, Mode: 0o600, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	for name, archive := range map[string][]byte{
		"empty": nil, "not gzip": []byte("junk"), "cut": good[:len(good)/2],
		"other member": geoipArchive(t, tarMember{"x/GeoLite2-ASN.mmdb", db}), "bomb": oversized.Bytes(),
	} {
		t.Run(name, func(t *testing.T) {
			if err := r.Unpack(context.Background(), feedFile(t, archive), outFile(t), edition); !isRefusal(err) {
				t.Errorf("err = %v, want a refusal that is not a worker failure", err)
			}
		})
	}
}

func TestGeoIPDatabaseIsCheckedInAWorker(t *testing.T) {
	db := geoiptest.Database(t, map[string][]string{"RO": {"192.0.2.0/24", "2001:db8:1::/48"}})
	r := geoipReader(t)
	if err := r.Verify(context.Background(), feedFile(t, db)); err != nil {
		t.Fatal(err)
	}
	broken := bytes.Clone(db)
	broken[0] = 0xff // The tree points outside the file; the metadata is whole.
	for name, data := range map[string][]byte{"empty": nil, "junk": []byte("junk"), "cut": db[:len(db)/2], "broken tree": broken} {
		if err := r.Verify(context.Background(), feedFile(t, data)); !isRefusal(err) {
			t.Errorf("%s: err = %v, want a refusal that is not a worker failure", name, err)
		}
	}
}

// The process that read the archive must not vouch for what came out of it.
func TestGeoIPUpdateStepsDoNotShareAProcess(t *testing.T) {
	db := geoiptest.Database(t, map[string][]string{"RO": {"192.0.2.0/24", "198.51.100.0/24"}})
	r := geoipReader(t)
	if err := r.Unpack(context.Background(), feedFile(t, geoipArchive(t, tarMember{"GeoLite2-City.mmdb", db})), outFile(t), "GeoLite2-City"); err != nil {
		t.Fatal(err)
	}
	if err := r.Verify(context.Background(), feedFile(t, db)); err != nil {
		t.Fatal(err)
	}
	if got := r.pool.Stats()[geoipUpdateSlot]; got.Spawns != 2 || got.Running {
		t.Errorf("worker state %+v, want one process for each step", got)
	}
}

func TestGeoIPLyingWorkerIsRejected(t *testing.T) {
	for _, lie := range []string{"die", "descriptor", "long error", "null", "[]", `{"refused":null}`, `{"Refused":"x"}`,
		`{"refused":"a","refused":"b"}`, `{"refused":"\u001b[2J"}`, `{"path":"/etc"}`} {
		t.Run(lie, func(t *testing.T) {
			err := geoipReader(t, "CSM_TEST_GEOIP_LIE="+lie).Verify(context.Background(), feedFile(t, []byte("x")))
			if !errors.Is(err, workerproc.ErrWorkerFailed) || errors.Is(err, geoip.ErrRefused) {
				t.Errorf("err = %v, want ErrWorkerFailed", err)
			} else if len(err.Error()) > maxIncomplete {
				t.Errorf("worker error reached the caller with %d bytes", len(err.Error()))
			}
		})
	}
}

func TestGeoIPLookupInAWorker(t *testing.T) {
	city := feedFile(t, geoiptest.Database(t, map[string][]string{"RO": {"192.0.2.0/24", "2001:db8:1::/48"}}))
	junk, empty := feedFile(t, []byte("junk")), feedFile(t, nil)
	addrs := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8:1::1")}
	r := geoipReader(t)
	for name, asn := range map[string]*os.File{"one database": nil, "damaged second": junk, "empty second": empty} {
		got, err := r.Lookup(context.Background(), city, asn, addrs)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != 3 || got[0].Country != "RO" || got[0].Network != "192.0.2.0/24" || got[1].Country != "" || got[2].Country != "RO" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got, err := r.Lookup(context.Background(), city, nil, nil); err != nil || len(got) != 0 {
		t.Errorf("open check = %+v, %v", got, err)
	}
	for name, call := range map[string]func() ([]geoip.Info, error){
		"nothing usable": func() ([]geoip.Info, error) { return r.Lookup(context.Background(), junk, empty, addrs) },
		"open check":     func() ([]geoip.Info, error) { return r.Lookup(context.Background(), city, junk, nil) },
	} {
		if _, err := call(); !isRefusal(err) {
			t.Errorf("%s: err = %v, want a refusal", name, err)
		}
	}
	if got := r.pool.Stats()[geoipLookupSlot]; got.Spawns != 1 {
		t.Errorf("%d processes, want one for all lookups", got.Spawns)
	}
}

func TestGeoIPLyingLookupIsRejected(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	const good = `{"ip":"192.0.2.1","country":"RO","country_name":""}`
	if _, err := geoipReader(t, "CSM_TEST_GEOIP_LIE="+`{"infos":[`+good+`]}`).Lookup(context.Background(), feedFile(t, []byte("x")), nil, addrs); err != nil {
		t.Fatalf("a good answer: %v", err)
	}
	for _, lie := range []string{"die", "descriptor", `{}`, `{"infos":[]}`, `{"infos":[` + good + `,` + good + `]}`,
		`{"infos":[` + good + `],"refused":"x"}`,
		`{"infos":[{"ip":"192.0.2.2","country":"RO","country_name":""}]}`,
		`{"infos":[{"ip":"192.0.2.1","country":"ro","country_name":""}]}`,
		`{"infos":[{"ip":"192.0.2.1","country":"RO","country_name":"a\u001b[2J"}]}`,
		`{"infos":[{"ip":"192.0.2.1","country":"RO","country_name":"","network":"198.51.100.0/24"}]}`,
		`{"infos":[{"ip":"192.0.2.1","country":"RO","country_name":"","unavailable":true}]}`,
		`{"infos":[{"ip":"192.0.2.1","country":"RO","country_name":"` + strings.Repeat("x", 300) + `"}]}`,
		`{"infos":[{"ip":"192.0.2.1","country":"RO","country_name":"` + strings.Repeat("x", 100<<10) + `"}]}`,
	} {
		t.Run(lie[:min(len(lie), 90)], func(t *testing.T) {
			got, err := geoipReader(t, "CSM_TEST_GEOIP_LIE="+lie).Lookup(context.Background(), feedFile(t, []byte("x")), nil, addrs)
			if got != nil || !errors.Is(err, workerproc.ErrWorkerFailed) || errors.Is(err, geoip.ErrRefused) {
				t.Errorf("%+v, %v; want ErrWorkerFailed", got, err)
			} else if len(err.Error()) > maxIncomplete {
				t.Errorf("worker error reached the caller with %d bytes", len(err.Error()))
			}
		})
	}
}

func TestGeoIPLookupChecksFullBatchLength(t *testing.T) {
	db := feedFile(t, []byte("x"))
	addrs := make([]netip.Addr, geoip.MaxLookupBatch)
	infos := make([]geoip.Info, len(addrs)+1)
	addr := netip.MustParseAddr("192.0.2.1")
	for i := range infos {
		if i < len(addrs) {
			addrs[i] = addr
		}
		infos[i].IP = addr.String()
		addr = addr.Next()
	}
	for _, count := range []int{len(addrs) - 1, len(addrs), len(addrs) + 1} {
		payload, err := json.Marshal(GeoIPResult{Infos: infos[:count]})
		if err != nil {
			t.Fatal(err)
		}
		got, err := fuzzGeoIPReader(t, payload).Lookup(t.Context(), db, nil, addrs)
		if count == len(addrs) {
			if err != nil || !slices.Equal(got, infos[:count]) {
				t.Errorf("full batch returned %d answers: %v", len(got), err)
			}
		} else if got != nil || workerproc.FailureReason(err) != workerproc.ReasonProtocol {
			t.Errorf("%d answers for %d addresses: got %d, %v", count, len(addrs), len(got), err)
		}
	}
}

func TestGeoIPLookupOnlyAcceptsFieldsFromSuppliedDatabases(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	db := feedFile(t, []byte("x"))
	for name, tc := range map[string]struct {
		city, asn *os.File
		info      geoip.Info
	}{
		"country":      {nil, db, geoip.Info{Country: "RO"}},
		"country name": {nil, db, geoip.Info{CountryName: "Romania"}},
		"city":         {nil, db, geoip.Info{City: "Iasi"}},
		"prefix":       {nil, db, geoip.Info{Network: "192.0.2.0/24"}},
		"ASN":          {db, nil, geoip.Info{ASN: 64512}},
		"organization": {db, nil, geoip.Info{ASOrg: "Example"}},
	} {
		t.Run(name, func(t *testing.T) {
			tc.info.IP = addr.String()
			payload, err := json.Marshal(GeoIPResult{Infos: []geoip.Info{tc.info}})
			if err != nil {
				t.Fatal(err)
			}
			r := fuzzGeoIPReader(t, payload)
			got, err := r.Lookup(t.Context(), tc.city, tc.asn, []netip.Addr{addr})
			if got != nil || workerproc.FailureReason(err) != workerproc.ReasonProtocol {
				t.Errorf("accepted a field from a missing database: %+v, %v", got, err)
			}
			got, err = r.Lookup(t.Context(), db, db, []netip.Addr{addr})
			if err != nil || len(got) != 1 || got[0] != tc.info {
				t.Errorf("with both databases: %+v, %v", got, err)
			}
		})
	}
}

func TestGeoIPLookupRejectsImpossibleRequestsBeforeLaunch(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	db := feedFile(t, []byte("x"))
	tooMany := make([]netip.Addr, geoip.MaxLookupBatch+1)
	for i := range tooMany {
		tooMany[i] = addr
	}
	r := fuzzGeoIPReader(t, []byte(`{}`))
	for _, city := range []*os.File{nil, db} {
		addrs := tooMany
		if city == nil {
			addrs = nil
		}
		if _, err := r.Lookup(t.Context(), city, nil, addrs); err == nil {
			t.Errorf("accepted %d addresses with city %v", len(addrs), city != nil)
		}
	}
	if got := r.pool.Stats()[geoipLookupSlot].Spawns; got != 0 {
		t.Errorf("started %d workers for invalid requests", got)
	}
}

// Lookups go on with a new worker after one dies, and the database outlives
// a reload.
func TestGeoIPLookupsSurviveWorkerDeathAndReload(t *testing.T) {
	dir := t.TempDir()
	install := func(code string) {
		t.Helper()
		path := filepath.Join(dir, "GeoLite2-City.mmdb")
		data := geoiptest.Database(t, map[string][]string{code: {"192.0.2.0/24"}})
		if err := errors.Join(os.WriteFile(path+".new", data, 0o600), os.Rename(path+".new", path)); err != nil {
			t.Fatal(err)
		}
	}
	install("RO")
	r := geoipReader(t)
	db := geoip.Open(r, dir)
	if db == nil {
		t.Fatal("no database")
	}
	defer db.Close()
	if got := db.Lookup("192.0.2.1"); got.Country != "RO" {
		t.Fatalf("%+v", got)
	}
	if err := syscall.Kill(r.pool.Stats()[geoipLookupSlot].LastPID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if got := db.Lookup("192.0.2.2"); got.Country != "RO" && !got.Unavailable {
		t.Errorf("%+v, want the country or no answer", got)
	}
	install("DE")
	if err := db.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := db.LookupAll([]string{"192.0.2.1"})[0]; got.Country != "DE" && !got.Unavailable {
		t.Errorf("after the reload %+v", got)
	}
}

func TestGeoIPReaderStops(t *testing.T) {
	r := geoipReader(t)
	if q, ok := r.QueueStatuses(time.Now())["requests"]; !ok || q.InFlight != 0 || q.Capacity != GeoIPSlots {
		t.Errorf("requests row = %+v, present %v", q, ok)
	}
	_ = r.Stop()
	if err := r.Verify(context.Background(), feedFile(t, []byte("x"))); err == nil || errors.Is(err, geoip.ErrRefused) {
		t.Errorf("err = %v after Stop", err)
	}
}

func TestGeoIPReaderStopCancelsActiveAndQueuedCalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := feedFile(t, []byte("x"))
		r, err := NewGeoIPReader(RemoteConfig{Launch: func(int) workerproc.Launcher {
			return func(ctx context.Context) (workerproc.Process, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}
		}})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		done := make(chan error, 4)
		for range 2 {
			go func() { done <- r.Verify(ctx, db) }()
			go func() {
				_, err := r.Lookup(ctx, db, nil, nil)
				done <- err
			}()
		}
		synctest.Wait()
		if q := r.QueueStatuses(time.Now())["requests"]; q.InFlight != 2 || q.Depth != 2 {
			t.Errorf("before stop: %+v", q)
		}
		if err := r.Stop(); err != nil {
			t.Fatal(err)
		}
		for range 4 {
			if err := <-done; !errors.Is(err, context.Canceled) && !errors.Is(err, workerproc.ErrStopped) {
				t.Errorf("call after stop: %v", err)
			}
		}
		if q := r.QueueStatuses(time.Now())["requests"]; q.InFlight != 0 || q.Depth != 0 {
			t.Errorf("after stop: %+v", q)
		}
		if _, err := db.Stat(); err != nil {
			t.Errorf("reader closed the caller's file: %v", err)
		}
	})
}

func FuzzGeoIPRequest(f *testing.F) {
	db := geoiptest.Database(f, map[string][]string{"RO": {"192.0.2.0/24", "2001:db8:1::/48"}})
	f.Add([]byte(`{"edition":"GeoLite2-City"}`), geoipArchive(f, tarMember{"GeoLite2-City.mmdb", db}))
	f.Add([]byte(`{}`), db)
	f.Add([]byte(`{"city":true,"asn":false,"addrs":["192.0.2.1","2001:db8:1::1"]}`), db)
	f.Add([]byte(`{"city":true,"asn":true,"addrs":[""]}`), db)
	f.Add([]byte(`{}`), db[:len(db)/2])
	f.Add([]byte(`{"path":"/etc"}`), []byte{})
	f.Fuzz(func(t *testing.T, payload, data []byte) {
		if !json.Valid(payload) {
			return
		}
		for op, reply := range map[string]workerproc.Frame{
			OpUnpackGeoIP: unpackGeoIP(workerproc.Frame{Op: OpUnpackGeoIP, Payload: payload}, []*os.File{fuzzFile(t, "archive", data), outFile(t)}),
			OpVerifyGeoIP: verifyGeoIP(workerproc.Frame{Op: OpVerifyGeoIP, Payload: payload}, []*os.File{fuzzFile(t, "db", data)}),
			OpLookupGeoIP: lookupGeoIP(workerproc.Frame{Op: OpLookupGeoIP, Payload: payload}, []*os.File{fuzzFile(t, "db", data)}),
		} {
			var res GeoIPResult
			if reply.Error == "" && json.Unmarshal(reply.Payload, &res) != nil {
				t.Fatalf("%s: reply %+v", op, reply)
			}
			if err := checkText(res.Refused, maxIncomplete); err != nil {
				t.Fatalf("%s: the daemon rejects the reason %q: %v", op, res.Refused, err)
			}
		}
	})
}

// Whatever a worker sends is a refusal in its own words, a worker failure or
// the one canonical success.
func FuzzGeoIPReply(f *testing.F) {
	for _, seed := range []string{`{}`, `{} `, `{"infos":[{"ip":"192.0.2.1","country":"RO","country_name":""}]}`, `{"refused":"cut"}`, `{"refused":"a\u001b[2Jb"}`, `{"path":"/etc"}`, `null`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		if !json.Valid(payload) {
			return // No frame can carry it.
		}
		r := fuzzGeoIPReader(t, payload)
		err := r.Verify(context.Background(), fuzzFile(t, "db", nil))
		var sent bytes.Buffer
		_ = json.Compact(&sent, payload) // as a frame carries it
		if err == nil && sent.String() != "{}" {
			t.Fatalf("%q passed as a checked database", payload)
		}
		addr := netip.MustParseAddr("192.0.2.1")
		got, err := r.Lookup(context.Background(), fuzzFile(t, "db", nil), nil, []netip.Addr{addr})
		if err == nil && (len(got) != 1 || geoip.CheckInfo(addr, got[0]) != nil) {
			t.Fatalf("%q passed as an answer", payload)
		}
	})
}

func fuzzGeoIPReader(t *testing.T, payload []byte) *GeoIPReader {
	t.Helper()
	r, err := NewGeoIPReader(RemoteConfig{Launch: func(int) workerproc.Launcher {
		return func(context.Context) (workerproc.Process, error) {
			w := &fuzzWorker{done: make(chan struct{})}
			w.conn, w.peer = connPair(t)
			go func() {
				defer close(w.done)
				_ = workerproc.Serve(context.Background(), w.peer, WorkerLimits, func(context.Context, workerproc.Frame, []*os.File) (workerproc.Frame, []*os.File) {
					return workerproc.Frame{Payload: payload}, nil
				})
			}()
			return w, nil
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Stop() })
	return r
}
