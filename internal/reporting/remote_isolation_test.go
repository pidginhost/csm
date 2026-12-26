package reporting

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/pidginhost/csm/internal/remotedata"
)

func init() { remotedata.SetReader(remotedata.InProcess{}) }

// readerFunc stands in for the worker.
type readerFunc func(remotedata.Request, io.Reader, func([]byte) error) error

func (f readerFunc) Read(_ context.Context, req remotedata.Request, body io.Reader, accept func([]byte) error) error {
	return f(req, body, accept)
}

func useReader(t *testing.T, r remotedata.Reader) {
	t.Helper()
	remotedata.SetReader(r)
	t.Cleanup(func() { remotedata.SetReader(remotedata.InProcess{}) })
}

func signedStore(t *testing.T, payload []byte, header http.Header) (*CentralStore, *[]*http.Request) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var seen []*http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r)
		for k, v := range header {
			w.Header()[k] = v
		}
		writeSigned(w, priv, payload, "snapshot")
	}))
	t.Cleanup(srv.Close)
	store := NewCentralStore(NewPuller(srv.Client(), srv.URL+"/decisions", hex.EncodeToString(pub)))
	held := ScoredSnapshot{Version: 1, Entries: []ScoredEntry{{IP: "203.0.113.77", Score: 60, Classes: []Class{ClassSpam}, LastSeen: setTS}}}
	store.state.Store(&centralState{snapshot: held, set: NewSet(held)})
	return store, &seen
}

// Whatever goes wrong with a pulled list, the node keeps the one it has.
func TestRefusedPullKeepsTheHeldList(t *testing.T) {
	payload, _ := MarshalScoredSnapshot(sampleSnapshot())
	for name, tc := range map[string]struct {
		reader  remotedata.Reader
		payload []byte
		header  http.Header
		want    error
	}{
		"no worker": {nil, payload, nil, remotedata.ErrNoReader},
		"worker lies about a score": {readerFunc(func(_ remotedata.Request, _ io.Reader, accept func([]byte) error) error {
			return accept([]byte("7 0 0\n= 203.0.113.5 99 2023-11-14T22:13:20Z bruteforce\n"))
		}), payload, nil, ErrSetInvalid},
		"worker hides the entries": {readerFunc(func(_ remotedata.Request, _ io.Reader, accept func([]byte) error) error {
			return accept([]byte("7 0 0\n"))
		}), payload, nil, ErrSetInvalid},
		"malformed":       {remotedata.InProcess{}, []byte(`{"version":7`), nil, ErrSetInvalid},
		"encoded":         {remotedata.InProcess{}, payload, http.Header{"Content-Encoding": {"gzip"}}, nil},
		"worker is stuck": {readerFunc(func(remotedata.Request, io.Reader, func([]byte) error) error { return context.DeadlineExceeded }), payload, nil, context.DeadlineExceeded},
	} {
		t.Run(name, func(t *testing.T) {
			useReader(t, tc.reader)
			store, _ := signedStore(t, tc.payload, tc.header)
			if err := store.Refresh(t.Context()); err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
			if _, ok := store.Lookup("203.0.113.77"); !ok || store.Version() != 1 {
				t.Errorf("the held list is gone (version %d)", store.Version())
			}
		})
	}
}

// Bytes nobody signed do not even reach the worker, and net/http is never
// left to unpack them.
func TestUnsignedListNeverReachesTheWorker(t *testing.T) {
	useReader(t, readerFunc(func(remotedata.Request, io.Reader, func([]byte) error) error {
		t.Error("a worker got the list")
		return nil
	}))
	payload, _ := MarshalScoredSnapshot(sampleSnapshot())
	store, seen := signedStore(t, payload, nil)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	store.puller.pubHex = hex.EncodeToString(other)
	if err := store.Refresh(t.Context()); !errors.Is(err, ErrSetSignature) {
		t.Errorf("err = %v, want ErrSetSignature", err)
	}
	if len(*seen) != 1 || (*seen)[0].Header.Get("Accept-Encoding") != "identity" {
		t.Errorf("requests %v did not ask for a plain body", *seen)
	}
}

func TestOnlyExactSignedRecordsAreAccepted(t *testing.T) {
	const entry = "= 203.0.113.5 80 2023-11-14T22:13:20Z bruteforce\n"
	const snapshot = "7 0 0\n" + entry
	const added = "+ 203.0.113.9 55 2023-11-14T22:13:20Z bruteforce,php_relay\n"
	const changed = "~ 203.0.113.5 90 2023-11-14T22:13:20Z bruteforce\n"
	const removed = "- 198.51.100.7\n"
	const diff = "0 1 2\n" + added + changed + removed
	for name, tc := range map[string]struct {
		payload, reply string
		valid          bool
	}{
		"snapshot":            {scoredSnapshotGolden, snapshot, true},
		"mapped address":      {scoredSnapshotGolden, "7 0 0\n= ::ffff:203.0.113.5 80 2023-11-14T22:13:20Z bruteforce\n", false},
		"time offset":         {scoredSnapshotGolden, "7 0 0\n= 203.0.113.5 80 2023-11-14T23:13:20+01:00 bruteforce\n", false},
		"extra removal":       {scoredSnapshotGolden, snapshot + removed, false},
		"extra diff versions": {scoredSnapshotGolden, "7 1 2\n" + entry, false},
		"diff":                {scoredDiffGolden, diff, true},
		"mapped removal":      {scoredDiffGolden, "0 1 2\n" + added + changed + "- ::ffff:198.51.100.7\n", false},
		"reordered classes":   {scoredDiffGolden, "0 1 2\n+ 203.0.113.9 55 2023-11-14T22:13:20Z php_relay,bruteforce\n" + changed + removed, false},
		"extra snapshot":      {scoredDiffGolden, diff + entry, false},
		"extra version":       {scoredDiffGolden, "7 1 2\n" + added + changed + removed, false},
	} {
		t.Run(name, func(t *testing.T) {
			useReader(t, readerFunc(func(_ remotedata.Request, _ io.Reader, accept func([]byte) error) error {
				return accept([]byte(tc.reply))
			}))
			payload := []byte(tc.payload)
			sig, pub := signRawSet(t, payload)
			var err error
			if tc.payload == scoredSnapshotGolden {
				_, err = OpenSnapshot(t.Context(), payload, sig, pub)
			} else {
				_, err = OpenDiff(t.Context(), payload, sig, pub)
			}
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, ErrSetInvalid) {
				t.Fatalf("valid = %v, got %v", tc.valid, err)
			}
		})
	}
}
