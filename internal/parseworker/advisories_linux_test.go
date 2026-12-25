package parseworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/advisory"
	"github.com/pidginhost/csm/internal/workerproc"
)

func advisoryFeed() advisory.Feed {
	return advisory.Feed{
		Generated: time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC),
		Sources:   []advisory.Source{{Name: "Example", License: "CC0-1.0"}},
		Records: []advisory.Record{{Ecosystem: advisory.NPM, Package: "left-pad", ID: "GHSA-1", Severity: "high",
			Ranges: []advisory.Range{{To: "1.0.0"}}}},
	}
}

func installedFeed(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := advisory.WriteInstalled(&b, advisoryFeed()); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func feedFile(t *testing.T, data []byte) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "feed")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func advisoryReader(t *testing.T, env ...string) *AdvisoryReader {
	t.Helper()
	r, err := NewAdvisoryReader(ListerConfig{Launch: workerproc.ExecLauncher(os.Args[0],
		[]string{"-test.run=^TestAdvisoryWorkerHelper$"}, append(os.Environ(), append([]string{"CSM_TEST_ADVISORY_WORKER=1"}, env...)...))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Stop() })
	return r
}

// TestAdvisoryWorkerHelper is not a real test: it is the worker process.
func TestAdvisoryWorkerHelper(t *testing.T) {
	if os.Getenv("CSM_TEST_ADVISORY_WORKER") != "1" {
		return
	}
	conn, err := workerproc.ChildConn()
	if err != nil {
		os.Exit(2)
	}
	if path := os.Getenv("CSM_TEST_ADVISORY_LIE"); path != "" {
		err = workerproc.Serve(context.Background(), conn, Limits, lyingAdvisoryHandler(path, os.Getenv("CSM_TEST_ADVISORY_MODE")))
	} else {
		err = Serve(context.Background(), conn)
	}
	if err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func lyingAdvisoryHandler(path, mode string) workerproc.Handler {
	return func(_ context.Context, req workerproc.Frame, _ []*os.File) (workerproc.Frame, []*os.File) {
		if req.Op == workerproc.OpHello {
			return workerproc.HelloReply(ProtocolVersion), nil
		}
		data, _ := os.ReadFile(path)
		ok := workerproc.Frame{Payload: json.RawMessage(`{}`)}
		switch mode {
		case "unsealed":
			return ok, []*os.File{memfdWithSeals(data, 0)}
		case "no descriptor":
			return ok, nil
		case "refused with data":
			return workerproc.Frame{Payload: json.RawMessage(`{"refused":"x"}`)}, []*os.File{memfdWithSeals(data, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK)}
		default:
			return ok, []*os.File{memfdWith(data)}
		}
	}
}

func TestReadAdvisoriesInWorker(t *testing.T) {
	var feed bytes.Buffer
	if err := advisory.WriteFeed(&feed, advisoryFeed()); err != nil {
		t.Fatal(err)
	}
	r := advisoryReader(t)
	got, head, err := r.Read(context.Background(), feedFile(t, feed.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, installedFeed(t)) {
		t.Error("worker returned other data than the feed holds")
	}
	if head.Counts[advisory.NPM] != 1 || !head.Generated.Equal(advisoryFeed().Generated) {
		t.Errorf("header = %+v", head)
	}

	// The feed is to blame, not the worker, so the next feed still parses.
	if _, _, err := r.Read(context.Background(), feedFile(t, []byte("junk"))); err == nil || errors.Is(err, workerproc.ErrWorkerFailed) {
		t.Errorf("malformed feed err = %v, want a refusal that is not a worker failure", err)
	}
	if _, _, err := r.Read(context.Background(), feedFile(t, feed.Bytes())); err != nil {
		t.Errorf("after a refused feed: %v", err)
	}
}

func TestReadAdvisoriesRefusesALyingWorker(t *testing.T) {
	good := installedFeed(t)
	for mode, data := range map[string][]byte{
		"unsealed":          good,
		"no descriptor":     good,
		"refused with data": good,
		"damaged":           good[:len(good)-1],
		"not a feed":        []byte("junk"),
	} {
		t.Run(mode, func(t *testing.T) {
			lie := feedFile(t, data).Name()
			r := advisoryReader(t, "CSM_TEST_ADVISORY_LIE="+lie, "CSM_TEST_ADVISORY_MODE="+mode)
			if _, _, err := r.Read(context.Background(), feedFile(t, []byte("x"))); !errors.Is(err, workerproc.ErrWorkerFailed) {
				t.Errorf("err = %v, want ErrWorkerFailed", err)
			}
		})
	}
}

func FuzzAdvisoryReply(f *testing.F) {
	var installed bytes.Buffer
	if err := advisory.WriteInstalled(&installed, advisoryFeed()); err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(`{}`), installed.Bytes())
	f.Add([]byte(`{}`), installed.Bytes()[:installed.Len()-1])
	f.Add([]byte(`{"refused":"not a feed"}`), []byte{})
	f.Add([]byte(`{"refused":"a\u001b[2Jb"}`), []byte{})
	f.Add([]byte(`{"path":"/etc"}`), installed.Bytes())
	f.Add([]byte(`null`), []byte{})
	f.Fuzz(func(t *testing.T, payload, reply []byte) {
		if !json.Valid(payload) {
			return // No frame can carry it.
		}
		r, err := NewAdvisoryReader(ListerConfig{Launch: func(context.Context) (workerproc.Process, error) {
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
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Stop() }()
		got, _, err := r.Read(context.Background(), fuzzFile(t, "feed", nil))
		if err != nil {
			if got != nil {
				t.Fatalf("%d bytes of a refused reply: %v", len(got), err)
			}
			return
		}
		if _, err := advisory.ReadInstalled(bytes.NewReader(got), func(advisory.Record) {}); err != nil || !bytes.Equal(got, reply) {
			t.Fatalf("accepted %d bytes: %v", len(got), err)
		}
	})
}
