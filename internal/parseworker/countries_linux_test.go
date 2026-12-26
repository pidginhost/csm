package parseworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/geoip/geoiptest"
	"github.com/pidginhost/csm/internal/workerproc"
)

func readCountries(t *testing.T, db *os.File, codes []string, env ...string) (geoip.CountryRanges, error) {
	t.Helper()
	return ReadCountryRanges(context.Background(), ListerConfig{Launch: workerproc.ExecLauncher(os.Args[0],
		[]string{"-test.run=^TestCountryWorkerHelper$"}, append(os.Environ(), append([]string{"CSM_TEST_COUNTRY_WORKER=1"}, env...)...))}, db, codes)
}

// TestCountryWorkerHelper is not a real test: it is the worker process.
func TestCountryWorkerHelper(t *testing.T) {
	if os.Getenv("CSM_TEST_COUNTRY_WORKER") != "1" {
		return
	}
	conn, err := workerproc.ChildConn()
	if err != nil {
		os.Exit(2)
	}
	if mode := os.Getenv("CSM_TEST_COUNTRY_MODE"); mode != "" {
		err = workerproc.Serve(context.Background(), conn, Limits, lyingCountryHandler(mode, os.Getenv("CSM_TEST_COUNTRY_LIE")))
	} else {
		err = Serve(context.Background(), conn)
	}
	if err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func lyingCountryHandler(mode, lie string) workerproc.Handler {
	return func(_ context.Context, req workerproc.Frame, _ []*os.File) (workerproc.Frame, []*os.File) {
		if req.Op == workerproc.OpHello {
			return workerproc.HelloReply(ProtocolVersion), nil
		}
		ok := workerproc.Frame{Payload: json.RawMessage(`{"built":1790000000}`)}
		switch mode {
		case "duplicate timestamp":
			return workerproc.Frame{Payload: json.RawMessage(`{"built":0,"built":1790000000}`)}, []*os.File{memfdWith([]byte(lie))}
		case "null refusal":
			return workerproc.Frame{Payload: json.RawMessage(`{"built":1790000000,"refused":null}`)}, []*os.File{memfdWith([]byte(lie))}
		case "long error":
			return workerproc.Frame{Error: strings.Repeat("x", 4096)}, nil
		case "unsealed":
			return ok, []*os.File{memfdWithSeals([]byte(lie), 0)}
		case "no descriptor":
			return ok, nil
		case "refused with data":
			return workerproc.Frame{Payload: json.RawMessage(`{"refused":"x"}`)}, []*os.File{memfdWithSeals([]byte(lie), unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK)}
		case "control text":
			return workerproc.Frame{Payload: json.RawMessage(`{"refused":"\u001b[2J"}`)}, nil
		case "no timestamp", "zero time", "ambiguous", "null":
			payload := map[string]string{
				"no timestamp": "{}",
				"zero time":    `{"built":-62135596800}`,
				"ambiguous":    `{"built":1790000000,"refused":"x"}`,
				"null":         "null",
			}[mode]
			if mode == "ambiguous" {
				return workerproc.Frame{Payload: json.RawMessage(payload)}, nil
			}
			return workerproc.Frame{Payload: json.RawMessage(payload)}, []*os.File{memfdWith([]byte(lie))}
		case "unknown field":
			return workerproc.Frame{Payload: json.RawMessage(`{"built":1,"more":1}`)}, []*os.File{memfdWith([]byte(lie))}
		default:
			return ok, []*os.File{memfdWith([]byte(lie))}
		}
	}
}

func TestReadCountryRangesInWorker(t *testing.T) {
	db := geoiptest.Database(t, map[string][]string{"RO": {"192.0.2.0/24", "2001:db8:1::/48"}, "DE": {"198.51.100.0/24"}})
	got, err := readCountries(t, feedFile(t, db), []string{"RO", "FR"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Ranges) != 1 || len(got.Ranges["RO"]) != 2 || got.Built.Unix() != 1_790_000_000 {
		t.Errorf("got %+v", got)
	}
	for name, data := range map[string][]byte{"empty": nil, "junk": []byte("junk"), "cut": db[:len(db)/2]} {
		if _, err := readCountries(t, feedFile(t, data), []string{"RO"}); err == nil || errors.Is(err, workerproc.ErrWorkerFailed) ||
			!strings.Contains(err.Error(), "refused") {
			t.Errorf("%s: err = %v, want a refusal that is not a worker failure", name, err)
		}
	}
}

func TestReadCountryRangesRefusesALyingWorker(t *testing.T) {
	const good = "RO 192.0.2.0/24\n"
	for mode, lie := range map[string]string{
		"duplicate timestamp": good, "null refusal": good, "long error": good,
		"no timestamp": good, "zero time": good, "ambiguous": good, "null": good,
		"unsealed": good, "no descriptor": good, "refused with data": good, "control text": good, "unknown field": good,
		"other country": "DE 192.0.2.0/24\n", "everything": "RO 0.0.0.0/0\n", "cut": good[:len(good)-1],
	} {
		t.Run(mode, func(t *testing.T) {
			_, err := readCountries(t, feedFile(t, []byte("x")), []string{"RO"}, "CSM_TEST_COUNTRY_MODE="+mode, "CSM_TEST_COUNTRY_LIE="+lie)
			if !errors.Is(err, workerproc.ErrWorkerFailed) {
				t.Errorf("err = %v, want ErrWorkerFailed", err)
			} else if len(err.Error()) > maxIncomplete {
				t.Errorf("worker error reached the caller with %d bytes", len(err.Error()))
			}
		})
	}
}

func FuzzCountryRangesReply(f *testing.F) {
	f.Add([]byte(`{"built":1790000000}`), []byte("RO 192.0.2.0/24\nRO 2001:db8::/32\n"))
	f.Add([]byte(`{}`), []byte("RO 0.0.0.0/0\n"))
	f.Add([]byte(`{"refused":"not a database"}`), []byte{})
	f.Add([]byte(`{"refused":"a\u001b[2Jb"}`), []byte{})
	f.Add([]byte(`{"path":"/etc"}`), []byte("x"))
	f.Add([]byte(`null`), []byte{})
	f.Fuzz(func(t *testing.T, payload, reply []byte) {
		if !json.Valid(payload) {
			return // No frame can carry it.
		}
		got, err := ReadCountryRanges(context.Background(), ListerConfig{Launch: func(context.Context) (workerproc.Process, error) {
			w := &fuzzWorker{done: make(chan struct{})}
			w.conn, w.peer = connPair(t)
			go func() {
				defer close(w.done)
				_ = workerproc.Serve(context.Background(), w.peer, Limits, func(context.Context, workerproc.Frame, []*os.File) (workerproc.Frame, []*os.File) {
					var fds []*os.File
					if !bytes.Contains(payload, []byte("refused")) {
						fds = append(fds, memfdWith(reply))
					}
					return workerproc.Frame{Payload: payload}, fds
				})
			}()
			return w, nil
		}}, fuzzFile(t, "db", nil), []string{"RO"})
		if err != nil {
			if got.Ranges != nil {
				t.Fatalf("ranges of a refused reply: %v", err)
			}
			return
		}
		if want, err := geoip.ParseCountryRanges(reply, []string{"RO"}); err != nil || len(want["RO"]) != len(got.Ranges["RO"]) || len(got.Ranges) > 1 {
			t.Fatalf("accepted %v from %q: %v", got.Ranges, reply, err)
		}
	})
}

func FuzzCountryRangesRequest(f *testing.F) {
	db := geoiptest.Database(f, map[string][]string{"RO": {"192.0.2.0/24", "2001:db8:1::/48"}})
	f.Add([]byte(`{"codes":["RO"]}`), db)
	f.Add([]byte(`{"codes":["RO"]}`), db[:len(db)/2])
	f.Add([]byte(`{"codes":null}`), []byte{})
	f.Add([]byte(`{"path":"/etc"}`), db)
	f.Fuzz(func(t *testing.T, payload, data []byte) {
		if !json.Valid(payload) {
			return
		}
		reply, fds := countryRanges(workerproc.Frame{Op: OpCountryRanges, Payload: payload}, []*os.File{fuzzFile(t, "db", data)})
		defer func() {
			for _, fd := range fds {
				_ = fd.Close()
			}
		}()
		var res CountryRangesResult
		if reply.Error == "" && json.Unmarshal(reply.Payload, &res) != nil {
			t.Fatalf("reply %+v", reply)
		}
		if ok := reply.Error == "" && res.Refused == ""; ok != (len(fds) == 1) {
			t.Fatalf("%d descriptors with %+v", len(fds), reply)
		}
		if err := checkText(res.Refused, maxIncomplete); err != nil {
			t.Fatalf("the daemon rejects the reason %q: %v", res.Refused, err)
		}
	})
}
