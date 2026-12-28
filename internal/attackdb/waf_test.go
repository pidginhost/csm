package attackdb

import (
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/store"
)

func wafFinding(at time.Time, offset int64) alert.Finding {
	return alert.Finding{
		Check: "modsec_block_escalation", Severity: alert.Critical,
		SourceIP: "203.0.113.11", Timestamp: at,
		Observation: alert.Observation{
			Producer: "modsec_log", Stream: alert.FileStream(1, 2),
			Cursor: alert.RecordCursor(offset, "deny"), ObservedAt: at,
		},
	}
}

func TestWAFAccountComesOnlyFromSiteLookup(t *testing.T) {
	db := newTestDB(t)
	f := wafFinding(time.Now(), 0)
	f.Details = "URI: /home/alice/shop"
	db.RecordFinding(f)
	f = wafFinding(time.Now(), 50)
	f.Check = "modsec_csm_block_escalation"
	f.Details = "Message: Account: bob"
	db.RecordFinding(f)
	f = wafFinding(time.Now(), 100)
	f.TenantID = "shop"
	db.RecordFinding(f)
	rec := db.LookupIP(f.SourceIP)
	if rec == nil || rec.ThreatScore != 6 || len(rec.Accounts) != 1 || rec.Accounts["shop"] != 1 {
		t.Fatalf("want only the resolved site owner and no multi-account bonus, got %+v", rec)
	}
	if len(db.pendingEvents) != 3 || db.pendingEvents[0].Account != "" || db.pendingEvents[1].Account != "" || db.pendingEvents[2].Account != "shop" {
		t.Fatalf("unexpected event attribution: %+v", db.pendingEvents)
	}
}

func TestWAFStaleEvidence(t *testing.T) {
	now := time.Now()
	old := now.Add(-admission.RootFreshness)
	for name, change := range map[string]func(*alert.Finding){
		"backlog":     func(f *alert.Finding) { f.LogReplayAt = old },
		"delayed log": func(f *alert.Finding) { f.Observation.ObservedAt = old },
		"parked":      func(f *alert.Finding) { f.Observation = alert.Observation{}; f.Timestamp = old },
		"future":      func(f *alert.Finding) { f.Observation.ObservedAt = now.Add(time.Hour) },
		"carried":     func(f *alert.Finding) { f.ScanCarryForward = true },
	} {
		t.Run(name, func(t *testing.T) {
			db := newTestDB(t)
			f := wafFinding(now, 0)
			change(&f)
			db.RecordFinding(f)
			if db.TotalIPs() != 0 || len(db.pendingEvents) != 0 {
				t.Fatalf("stale escalation recorded: %+v", db.LookupIP(f.SourceIP))
			}
		})
	}
}

func TestWAFReplayAcrossRestart(t *testing.T) {
	for _, backend := range []string{"jsonl", "bbolt"} {
		t.Run(backend, func(t *testing.T) {
			previous := store.Global()
			store.SetGlobal(nil)
			t.Cleanup(func() { store.SetGlobal(previous) })
			if backend == "bbolt" {
				_, cleanup := setupBboltStore(t)
				t.Cleanup(cleanup)
			}
			db := newTestDB(t)
			now := time.Now().UTC()
			f := wafFinding(now.Add(-time.Minute), 0)
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() { db.RecordFinding(f) })
			}
			wg.Wait()
			next := wafFinding(now, 50)
			db.RecordFinding(next)
			if err := db.Flush(); err != nil {
				t.Fatal(err)
			}
			restarted := newTestDB(t)
			restarted.dbPath = db.dbPath
			restarted.load()
			f.LogReplayAt = f.Timestamp
			f.Timestamp = now
			restarted.RecordFinding(f)
			if err := restarted.Flush(); err != nil {
				t.Fatal(err)
			}
			stats := restarted.computeStats()
			if stats.TotalEvents != 2 || stats.ByType[AttackWAFBlock] != 2 || stats.ByType24h[AttackWAFBlock] != 2 ||
				len(stats.TopAttackers) != 1 || stats.TopAttackers[0].ThreatScore != 4 {
				t.Fatalf("want two distinct observations: %+v", stats)
			}
			data, err := json.Marshal(stats.TopAttackers)
			if err != nil || strings.Contains(string(data), f.Observation.Cursor) {
				t.Fatalf("private log position in top attackers or marshal failed: %s, %v", data, err)
			}
			removed := restarted.ForgetIP(net.ParseIP(f.SourceIP))
			if len(removed) != 1 || ComputeScore(removed[0]) != 4 || restarted.TotalIPs() != 0 || len(restarted.QueryEvents(f.SourceIP, 10)) != 2 {
				t.Fatal("forget must remove the score and keep both historical events")
			}
			newer := wafFinding(now, 100)
			restarted.RecordFinding(newer)
			late := wafFinding(now.Add(-time.Minute), 75)
			restarted.RecordFinding(late)
			restarted.pruneExpiredAt(now.Add(90*24*time.Hour - time.Second))
			if rec := restarted.LookupIP(f.SourceIP); rec == nil || rec.EventCount != 2 || !rec.LastSeen.Equal(now) || !rec.FirstSeen.Equal(late.Timestamp) {
				t.Fatalf("late observation changed retention: %+v", rec)
			}
			restarted.pruneExpiredAt(now.Add(90*24*time.Hour + time.Second))
			if restarted.TotalIPs() != 0 {
				t.Fatal("expired WAF record retained")
			}
		})
	}
}

func TestWAFUnpositionedReplay(t *testing.T) {
	db := newTestDB(t)
	f := wafFinding(time.Now(), 0)
	f.Observation = alert.Observation{}
	db.RecordFinding(f)
	db.RecordFinding(f)
	f.Timestamp = f.Timestamp.Add(-time.Minute)
	db.RecordFinding(f)
	if rec := db.LookupIP(f.SourceIP); rec == nil || rec.EventCount != 2 || !rec.FirstSeen.Equal(f.Timestamp) || !rec.LastSeen.After(rec.FirstSeen) {
		t.Fatalf("want two different raises in timestamp order: %+v", rec)
	}
}

func TestWAFPruneExpiresReplayStateBeforeScore(t *testing.T) {
	db := newTestDB(t)
	f := wafFinding(time.Now(), 0)
	db.RecordFinding(f)
	db.pruneExpiredAt(f.Timestamp.Add(admission.RootFreshness))
	rec := db.LookupIP(f.SourceIP)
	if rec == nil || rec.ThreatScore != 2 || len(rec.wafObservations) != 0 {
		t.Fatalf("want the score without expired log positions: %+v", rec)
	}
}

func TestWAFBlockDuringVerification(t *testing.T) {
	db := newTestDB(t)
	f := wafFinding(time.Now(), 1)
	live := db.TrackWAFBlock(f.SourceIP)
	replay := db.TrackWAFBlock(f.SourceIP)
	db.MarkBlocked(f.SourceIP)
	live()
	if db.TotalIPs() != 0 {
		t.Fatal("an unverified address created an attack record")
	}
	// A mail verdict can arrive while replay is checking the peer log.
	db.RecordMailVerdict(f.SourceIP, true, f.Timestamp)
	db.RecordFinding(f)
	replay()
	if rec := db.LookupIP(f.SourceIP); rec == nil || !rec.AutoBlocked || rec.EventCount != 1 || rec.ThreatScore != 50 {
		t.Fatalf("verified replay lost the applied block: %+v", rec)
	}
	if db.mailOnlyCount != 0 || len(db.pendingWAF) != 0 {
		t.Fatalf("mail-only count = %d, pending = %d, want both zero", db.mailOnlyCount, len(db.pendingWAF))
	}
}

func TestWAFRejectedObservationDropsEarlyMark(t *testing.T) {
	db := newTestDB(t)
	f := wafFinding(time.Now(), 1)
	reject := db.TrackWAFBlock(f.SourceIP)
	db.MarkBlocked(f.SourceIP)
	reject()
	if db.TotalIPs() != 0 || len(db.pendingWAF) != 0 {
		t.Fatal("rejected observation left attack state")
	}
	next := wafFinding(time.Now(), 2)
	db.RecordFinding(next)
	if rec := db.LookupIP(next.SourceIP); rec == nil || rec.AutoBlocked || rec.EventCount != 1 {
		t.Fatalf("unrelated observation inherited a block: %+v", rec)
	}
}
