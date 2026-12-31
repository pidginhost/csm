package parseworker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func FuzzGeoIPRequest(f *testing.F) {
	db := geoiptest.Database(f, map[string][]string{"RO": {"192.0.2.0/24", "2001:db8:1::/48"}})
	f.Add([]byte(`{"edition":"GeoLite2-City"}`), geoipArchive(f, tarMember{"GeoLite2-City.mmdb", db}))
	f.Add([]byte(`{}`), db)
	f.Add([]byte(`{}`), db[:len(db)/2])
	f.Add([]byte(`{"path":"/etc"}`), []byte{})
	f.Fuzz(func(t *testing.T, payload, data []byte) {
		if !json.Valid(payload) {
			return
		}
		for op, reply := range map[string]workerproc.Frame{
			OpUnpackGeoIP: unpackGeoIP(workerproc.Frame{Op: OpUnpackGeoIP, Payload: payload}, []*os.File{fuzzFile(t, "archive", data), outFile(t)}),
			OpVerifyGeoIP: verifyGeoIP(workerproc.Frame{Op: OpVerifyGeoIP, Payload: payload}, []*os.File{fuzzFile(t, "db", data)}),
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
	for _, seed := range []string{`{}`, `{"refused":"cut"}`, `{"refused":"a\u001b[2Jb"}`, `{"path":"/etc"}`, `null`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		if !json.Valid(payload) {
			return // No frame can carry it.
		}
		r := fuzzGeoIPReader(t, payload)
		err := r.Verify(context.Background(), fuzzFile(t, "db", nil))
		if err == nil && string(payload) != "{}" {
			t.Fatalf("%q passed as a checked database", payload)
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
