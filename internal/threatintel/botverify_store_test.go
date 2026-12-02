package threatintel_test

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/threatintel"
)

func TestBotNoPTRExpiredRecordCannotRenewGraceAfterRestart(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ip := net.ParseIP("192.0.2.31")
	if err := db.PutBotVerifyUnverifiable(ip, "facebookbot", time.Now().Add(-threatintel.NoPTRRecordTTL-time.Second)); err != nil {
		t.Fatal(err)
	}
	// Neither a new process nor repeated reads of a lapsed record may turn
	// an already attempted source into a first-time pending exemption.
	for range 2 {
		a := threatintel.NewAsyncBotVerifier(db.PutBotVerify, db)
		if !a.Enqueue(ip, "facebookbot") {
			t.Fatal("expired record prevented a DNS retry")
		}
		if a.Pending(ip, "facebookbot") {
			t.Error("expired no-PTR record granted fresh pending grace after restart")
		}
	}
}

func TestBotNoPTRRecordSuppressesDNSAfterRestart(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ip := net.ParseIP("192.0.2.30")

	first := threatintel.NewAsyncBotVerifier(db.PutBotVerify, db)
	firstLookups := first.UseNoPTRResolver()
	if !first.Enqueue(ip, "facebookbot") {
		t.Fatal("first claim was not queued")
	}
	first.ProcessNextTestJob()

	// A deploy restart loses in-memory retry history. Scan cycles after it
	// must not queue DNS again for a source with a live no-PTR record.
	restarted := threatintel.NewAsyncBotVerifier(db.PutBotVerify, db)
	restartedLookups := restarted.UseNoPTRResolver()
	for cycle := range 6 {
		if restarted.Enqueue(ip, "facebookbot") {
			t.Fatalf("scan cycle %d queued DNS for a recorded no-PTR source", cycle)
		}
		if restarted.Pending(ip, "facebookbot") {
			t.Fatalf("scan cycle %d gave a recorded no-PTR source pending treatment", cycle)
		}
	}
	if firstLookups() != 1 || restartedLookups() != 0 {
		t.Errorf("PTR lookups before and after restart = %d, %d; want 1, 0", firstLookups(), restartedLookups())
	}
	if status, ok := restarted.QueueStatuses(time.Now())["requests"]; !ok || status.DroppedTotal != 0 || status.Depth != 0 {
		t.Errorf("suppressed claims counted as queue work: %+v", status)
	}
	if _, valid := db.GetBotVerify(ip, "facebookbot"); valid {
		t.Error("no-PTR result was stored as a verification verdict")
	}
}

func BenchmarkBotNoPTRScan(b *testing.B) {
	db, err := store.Open(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = db.Close() })
	// Reuse a working set representative of a busy scan, without timing
	// DNS or initial persistence. Both are off the repeated-claim hot path.
	ips := make([]net.IP, 678)
	for i := range ips {
		ips[i] = net.ParseIP(fmt.Sprintf("2001:db8::%x", i+1))
		if err := db.PutBotVerifyUnverifiable(ips[i], "facebookbot", time.Now()); err != nil {
			b.Fatal(err)
		}
	}
	for _, enqueue := range []bool{false, true} {
		b.Run(fmt.Sprintf("enqueue=%t", enqueue), func(b *testing.B) {
			a := threatintel.NewAsyncBotVerifier(db.PutBotVerify, db)
			i := 0
			b.ReportAllocs()
			for b.Loop() {
				ip := ips[i%len(ips)]
				if _, valid := db.GetBotVerify(ip, "facebookbot"); valid {
					b.Fatal("no-PTR source has a verdict")
				}
				if enqueue && a.Enqueue(ip, "facebookbot") {
					b.Fatal("recorded source was queued again")
				}
				i++
			}
		})
	}
}
