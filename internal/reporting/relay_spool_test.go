package reporting

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"
)

func TestSpoolerDiscardsQueuedPHPRelay(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv, records := ed25519RecordingServer(t, pub, nil)
	defer srv.Close()
	spool := newSpool(t, 10)
	target := Target{Name: "central", URL: srv.URL + "/report", Transport: TransportEd25519, NodeID: "node", KeyID: "key", Ed25519Key: priv}
	for _, class := range []Class{ClassPHPRelay, ClassBruteforce, ClassPHPRelay} {
		body, err := json.Marshal(Report{IP: "192.0.2.10", Class: class, Count: 1, FirstSeen: ts, LastSeen: ts})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := spool.Enqueue(target.Name, body); err != nil {
			t.Fatal(err)
		}
	}
	sp := NewSpooler(spool, NewSender(srv.Client(), fixedClock()), []Target{target}, time.Minute)
	sp.DrainOnce(context.Background())
	got := records()
	if len(got) != 1 || spool.Len() != 0 {
		t.Fatalf("sent %d, queued %d, want one sent and none queued", len(got), spool.Len())
	}
	var r Report
	if err := json.Unmarshal(got[0].body, &r); err != nil || r.Class != ClassBruteforce {
		t.Fatalf("delivered class %q, err %v", r.Class, err)
	}
}
