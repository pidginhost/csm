package reporting

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// A report an older version queued says nothing about where its address came
// from, so it can no longer be checked and must not reach a collector.
func TestSpoolDropsReportsQueuedUnderOlderRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reports.db")
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Update(func(tx *bolt.Tx) error {
		b, bucketErr := tx.CreateBucket([]byte("reports"))
		if bucketErr != nil {
			return bucketErr
		}
		for i := range byte(3) {
			if putErr := b.Put([]byte{0, 0, 0, 0, 0, 0, 0, i}, []byte(`{"t":"a","b":"e30="}`)); putErr != nil {
				return putErr
			}
		}
		if putErr := b.Put([]byte{0, 0, 0, 0, 0, 0, 0, 3}, []byte(`{"t":"a","b":"e30=","r":1}`)); putErr != nil {
			return putErr
		}
		return b.SetSequence(4)
	}); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, reopened := range []bool{false, true} {
		s, err := NewSpool(path, "reports", 10)
		if err != nil {
			t.Fatal(err)
		}
		if !reopened {
			if depth := s.QueueStatuses(time.Now())["spool"].Depth; depth != 0 {
				t.Errorf("depth = %d after dropping older reports, want 0", depth)
			}
			enqueueSpoolBody(t, s, "current")
		} else {
			// What this version queued survives its own restart.
			var got []string
			if _, err := s.Drain(func(_ string, body []byte) error { got = append(got, string(body)); return nil }); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || !strings.Contains(got[0], "current") {
				t.Errorf("delivered %q, want only the current report", got)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// Lists change while a collector is down: the answer that counts is the one
// just before the send. An unreadable list must cost no queued report.
func TestSpoolerChecksProtectionBeforeSending(t *testing.T) {
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var r Report
		if err := json.NewDecoder(req.Body).Decode(&r); err != nil {
			t.Error(err)
		}
		sent = append(sent, r.IP)
	}))
	defer srv.Close()
	spool, err := NewSpool(filepath.Join(t.TempDir(), "s.db"), "reports", 100)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = spool.Close() }()
	sp := NewSpooler(spool, NewSender(srv.Client(), nil), []Target{{Name: "a", URL: srv.URL, Transport: TransportHMAC, NodeID: "n", KeyID: "k", HMACSecret: []byte("example-secret")}}, time.Minute)
	sp.logf = func(string, ...any) {}
	readable, listed := false, false
	sp.CheckProtection = func(r Report) Protection { return ListProtection(listed && r.IP == "203.0.113.1", readable) }
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		if err := sp.Enqueue(Report{IP: ip, Class: ClassBruteforce, Count: 1}); err != nil {
			t.Fatal(err)
		}
	}
	for _, partial := range []bool{false, true} {
		listed = partial
		sp.DrainOnce(context.Background())
		if depth := spool.QueueStatuses(time.Now())["spool"].Depth; len(sent) != 0 || depth != 2 {
			t.Fatalf("lists unreadable: sent %v, depth %d, want nothing sent and both kept", sent, depth)
		}
	}
	listed, readable = true, true
	sp.DrainOnce(context.Background())
	got := spool.QueueStatuses(time.Now())["spool"]
	if len(sent) != 1 || sent[0] != "203.0.113.2" || got.Depth != 0 || got.DroppedTotal != 0 {
		t.Fatalf("lists readable: sent %v, status %+v, want only 203.0.113.2 sent", sent, got)
	}
}
