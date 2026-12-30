package blockop_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/attackdb"
	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/blockop/blockoptest"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/incident"
	"github.com/pidginhost/csm/internal/metrics"
	"github.com/pidginhost/csm/internal/store"
)

func closedStore(t *testing.T) {
	t.Helper()
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	previous := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() { store.SetGlobal(previous) })
}

// Callers log what failed after an applied change, so each failure must
// reach them and name its record.
func TestFailedRecordsAreReported(t *testing.T) {
	closedStore(t)
	fw := &blockoptest.Firewall{}
	a := blockop.Begin(fw, incident.NewCorrelator(incident.CorrelatorConfig{}))
	defer a.End()
	res, err := a.BlockAddress(blockop.BlockRequest{IP: "192.0.2.10", Source: firewall.SourceCLI, IncidentID: "inc_gone"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Failures) != 2 || !strings.Contains(res.Failures[0].Error(), "undo") || !errors.Is(res.Failures[1], incident.ErrIncidentNotFound) {
		t.Errorf("block failures = %v, want the undo and incident records", res.Failures)
	}
	res, err = a.UnblockAddress(blockop.UnblockRequest{IP: "192.0.2.10", Source: firewall.SourceCLI})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Failures) != 1 || !strings.Contains(res.Failures[0].Error(), "threat record of 192.0.2.10") {
		t.Errorf("unblock failures = %v, want the threat record", res.Failures)
	}
}

func TestBlockReportsFailedThreatWrites(t *testing.T) {
	const ip = "192.0.2.10"
	for _, tc := range []struct {
		name     string
		ttl      time.Duration
		flatFile bool
	}{
		{"timed", time.Hour, false},
		{"permanent", 0, false},
		{"permanent file", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Cleanup(checks.SetGlobalThreatDBForTest(dir))
			if tc.flatFile {
				if err := os.Mkdir(filepath.Join(dir, "threat_db", "permanent.txt"), 0700); err != nil {
					t.Fatal(err)
				}
			} else {
				closedStore(t)
			}
			fw := &blockoptest.Firewall{}
			a := blockop.Begin(fw, nil)
			defer a.End()
			res, err := a.BlockAddress(blockop.BlockRequest{
				IP: ip, Reason: "operator", Source: firewall.SourceWebUI, TTL: tc.ttl, Evidence: true,
			})
			if err != nil || len(fw.Changes) != 1 || res.IP != ip || res.ThreatRecorded {
				t.Errorf("block = %+v, %v, changes = %+v", res, err, fw.Changes)
			}
			want := 2 // the closed store also rejects undo invalidation
			if tc.flatFile {
				want = 1
			}
			if len(res.Failures) != want || !strings.Contains(res.Failures[want-1].Error(), "threat record of "+ip) {
				t.Errorf("want %d failures ending with the threat write, got %v", want, res.Failures)
			}
			if got, ok := checks.GetThreatDB().Lookup(ip); !ok || got != "operator" {
				t.Errorf("live block lost in-memory evidence: %q, %t", got, ok)
			}
		})
	}
}

func TestBlockNamesOnlyRecordedEvidence(t *testing.T) {
	const ip = "192.0.2.10"
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
	previous := attackdb.Global()
	t.Cleanup(func() { attackdb.SetGlobal(previous) })
	attackdb.SetGlobal(attackdb.NewForTest(map[string]*attackdb.IPRecord{ip: {IP: ip}}))
	tdb := checks.GetThreatDB()
	tdb.AddPermanent(ip, "standing evidence")
	a := blockop.Begin(&blockoptest.Firewall{}, nil)
	defer a.End()
	req := blockop.BlockRequest{IP: ip, Reason: "operator", TTL: time.Hour, Source: firewall.SourceWebUI, Evidence: true}
	res, err := a.BlockAddress(req)
	if err != nil || len(res.Failures) != 0 || res.ThreatRecorded || !res.AttackRecorded {
		t.Errorf("with a stronger threat record and existing attack record: %+v, %v", res, err)
	}
	if got, ok := tdb.Lookup(ip); !ok || got != "standing evidence" {
		t.Errorf("stronger evidence missing: %q", got)
	}
	if rec := attackdb.Global().LookupIP(ip); rec == nil || !rec.AutoBlocked {
		t.Errorf("missing blocked flag on attack record: %+v", rec)
	}
	req.IP = "192.0.2.11"
	res, err = a.BlockAddress(req)
	if err != nil || len(res.Failures) != 0 || !res.ThreatRecorded || res.AttackRecorded || attackdb.Global().LookupIP(req.IP) != nil {
		t.Fatalf("without an attack record: %+v, %v", res, err)
	}
}

// The engine drops its lock before it runs a release hook. A new automatic
// block and its evidence can land before UnblockIP returns to the caller.
type renewedBlockFirewall struct {
	*blockoptest.Firewall
	renew   bool
	renewed string
}

func (f *renewedBlockFirewall) UnblockIP(ip string) error {
	if err := f.Firewall.UnblockIP(ip); err != nil {
		return err
	}
	if !f.renew {
		f.renewed = ""
		return nil
	}
	f.renewed = ip
	return checks.GetThreatDB().AddTemporaryUntil(ip, "new automatic block", time.Now().Add(time.Hour))
}

func (f *renewedBlockFirewall) IsBlocked(ip string) bool { return ip == f.renewed }

func TestUnblockKeepsEvidenceOfANewerBlock(t *testing.T) {
	const ip = "192.0.2.10"
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	previous := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() { store.SetGlobal(previous); _ = db.Close() })
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
	fw := &renewedBlockFirewall{Firewall: &blockoptest.Firewall{}, renew: true}
	a := blockop.Begin(fw, nil)
	defer a.End()
	res, err := a.UnblockAddress(blockop.UnblockRequest{IP: "::ffff:" + ip, Source: firewall.SourceCLI})
	if err != nil || len(res.Failures) != 0 || !fw.IsBlocked(ip) || len(fw.Changes) != 1 {
		t.Fatalf("release = %+v, %v, renewed = %q, changes = %+v", res, err, fw.renewed, fw.Changes)
	}
	row, saved, err := db.ReadPermanentBlock(ip)
	match, live := checks.GetThreatDB().LookupMatch(ip)
	if err != nil || !saved || !live || row.Reason != "new automatic block" || match.Source != row.Reason || !row.ExpiresAt.Equal(match.ExpiresAt) {
		t.Errorf("replacement evidence: stored=%t %+v, live=%t %+v, err=%v", saved, row, live, match, err)
	}
	fw.renew = false
	res, err = a.UnblockAddress(blockop.UnblockRequest{IP: ip, Source: firewall.SourceWebUI})
	if err != nil || len(res.Failures) != 0 || fw.IsBlocked(ip) || len(fw.Changes) != 2 {
		t.Fatalf("second release = %+v, %v, renewed = %q, changes = %+v", res, err, fw.renewed, fw.Changes)
	}
	_, saved, err = db.ReadPermanentBlock(ip)
	_, live = checks.GetThreatDB().LookupMatch(ip)
	if err != nil || saved || live {
		t.Errorf("second release left evidence: stored=%t, live=%t, err=%v", saved, live, err)
	}
}

// Settle the incident before another operator can act, but leave the lock
// free while the correlator waits for its turn to persist the snapshot.
func TestIncidentWriteRunsAfterOperatorUnlock(t *testing.T) {
	const ip, id = "192.0.2.10", "inc_operator"
	var saved []incident.Incident
	c := incident.NewCorrelator(incident.CorrelatorConfig{Persist: func(inc incident.Incident) error {
		if !blockop.ActionMutex().TryLock() {
			t.Error("incident persistence held the operator lock")
		} else {
			blockop.ActionMutex().Unlock()
		}
		saved = append(saved, inc)
		return nil
	}})
	c.Restore([]incident.Incident{{ID: id, Status: incident.StatusOpen, CorrelationKey: &incident.Key{RemoteIP: ip}}})
	fw := &blockoptest.Firewall{Err: firewall.ErrActionAuditPending}
	a := blockop.Begin(fw, c)
	defer a.End()
	res, err := a.BlockAddress(blockop.BlockRequest{IP: ip, Source: firewall.SourceWebUI, IncidentID: id})
	if err != nil || len(res.Failures) != 0 || !res.AuditPending {
		t.Fatalf("block = %+v, %v", res, err)
	}
	if current, ok := c.Get(id); !ok || len(current.Actions) != 1 || current.AutoBlock.Count != 1 {
		t.Fatalf("incident before releasing the action: %+v", current)
	}
	if len(saved) != 0 {
		t.Error("incident persisted before End")
	}
	if blockop.ActionMutex().TryLock() {
		blockop.ActionMutex().Unlock()
		t.Error("operator lock released before End")
	}
	a.End()
	a.End()
	if len(saved) != 1 || saved[0].ID != id || len(saved[0].Actions) != 1 || saved[0].Actions[0].Action != "operator_block" {
		t.Errorf("saved incidents = %+v", saved)
	}
}

// Each queued snapshot owns a place in the correlator's write order.
// Leaving one unstarted would block all future incident writes.
func TestIncidentWritePanicDoesNotStrandLaterSnapshots(t *testing.T) {
	const ip, id = "192.0.2.10", "inc_operator"
	var writes []int
	c := incident.NewCorrelator(incident.CorrelatorConfig{Persist: func(inc incident.Incident) error {
		writes = append(writes, len(inc.Actions))
		if len(writes) == 1 {
			panic("interrupted save")
		}
		return nil
	}})
	c.Restore([]incident.Incident{{ID: id, Status: incident.StatusOpen, CorrelationKey: &incident.Key{RemoteIP: ip}}})
	func() {
		defer func() {
			if got := recover(); got != "interrupted save" {
				t.Errorf("panic = %v, want the persistence panic", got)
			}
		}()
		a := blockop.Begin(&blockoptest.Firewall{}, c)
		defer a.End()
		for range 2 {
			res, err := a.BlockAddress(blockop.BlockRequest{IP: ip, Source: firewall.SourceWebUI, IncidentID: id})
			if err != nil || len(res.Failures) != 0 {
				t.Fatalf("block = %+v, %v", res, err)
			}
		}
	}()
	if len(writes) != 2 || writes[0] != 1 || writes[1] != 2 {
		t.Errorf("saved action counts = %v, want [1 2]", writes)
	}
}

func TestRequestsRefusedBeforeTheFirewall(t *testing.T) {
	fw := &blockoptest.Firewall{}
	a := blockop.Begin(fw, nil)
	defer a.End()
	for name, req := range map[string]blockop.BlockRequest{
		"negative lifetime":        {IP: "192.0.2.10", Source: firewall.SourceCLI, TTL: -time.Second},
		"private from the Web UI":  {IP: "10.1.2.3", Source: firewall.SourceWebUI},
		"loopback from the Web UI": {IP: "127.0.0.1", Source: firewall.SourceWebUI},
	} {
		var invalid *blockop.InvalidRequestError
		if _, err := a.BlockAddress(req); !errors.As(err, &invalid) {
			t.Errorf("%s = %v, want an invalid request", name, err)
		}
	}
	if len(fw.Changes) != 0 {
		t.Fatalf("the firewall saw %+v", fw.Changes)
	}
	// A private address recorded earlier can still be released.
	if _, err := a.UnblockAddress(blockop.UnblockRequest{IP: "10.1.2.3", Source: firewall.SourceWebUI}); err != nil {
		t.Errorf("release of a private address = %v", err)
	}
}

// A firewall that cannot keep the promise must refuse, not fall back to an
// operator release or a shorter block.
func TestMissingFirewallMethodsRefuse(t *testing.T) {
	fw := &blockoptest.Firewall{}
	a := blockop.Begin(fw, nil)
	defer a.End()
	if _, err := a.UnblockAddress(blockop.UnblockRequest{IP: "192.0.2.10", Source: firewall.SourceWebUI, SelfService: true}); !errors.Is(err, blockop.ErrSelfServiceUnsupported) {
		t.Errorf("self-service unban = %v", err)
	}
	if _, err := a.BlockAddress(blockop.BlockRequest{IP: "192.0.2.10", Source: firewall.SourceWebUI, TTL: time.Hour, KeepLonger: true}); err == nil {
		t.Error("a block that must keep a longer one was made without the check")
	}
	if len(fw.Changes) != 0 {
		t.Fatalf("the firewall saw %+v", fw.Changes)
	}
}

func TestBlockWithPendingAuditCountsAsLive(t *testing.T) {
	count := func() string {
		var buf bytes.Buffer
		if err := metrics.WriteOpenMetrics(&buf); err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(buf.String()) {
			if v, ok := strings.CutPrefix(line, `csm_firewall_block_outcome_total{outcome="live",source="cli"} `); ok {
				return strings.TrimSpace(v)
			}
		}
		return "0"
	}
	checks.ObserveOperatorBlock(nil, firewall.SourceCLI)
	before := count()
	fw := &blockoptest.Firewall{Err: fmt.Errorf("%w: disk full", firewall.ErrActionAuditPending)}
	if err := blockop.ForceBlock(fw, "192.0.2.10", "r", firewall.SourceCLI, 0, false); !errors.Is(err, firewall.ErrActionAuditPending) {
		t.Fatalf("ForceBlock = %v, want the pending audit passed on", err)
	}
	if after := count(); after == before {
		t.Fatalf("live blocks stayed at %s", before)
	}
}

type undoFirewall struct {
	*blockoptest.Firewall
	rec firewall.JournalRecord
	err error
}

func (f *undoFirewall) UndoJournaled(string) (firewall.JournalRecord, error) { return f.rec, f.err }
func (f *undoFirewall) IsBlocked(string) bool                                { return false }

// An address an undo unblocks must not be blocked again from its old
// threat record. One it leaves blocked keeps the record.
func TestUndoDropsTheEvidenceOfAReleasedBlock(t *testing.T) {
	const released, evicted = "192.0.2.10", "192.0.2.11"
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	previous := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() { store.SetGlobal(previous); _ = db.Close() })
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
	for _, ip := range []string{released, evicted} {
		if addErr := checks.GetThreatDB().AddTemporaryUntil(ip, "automatic block", time.Now().Add(time.Hour)); addErr != nil {
			t.Fatal(addErr)
		}
	}
	fw := &undoFirewall{Firewall: &blockoptest.Firewall{}, err: errors.Join(firewall.ErrActionAuditPending, errors.New("disk busy")), rec: firewall.JournalRecord{
		Request: firewall.ActionRequest{ID: "u1", Operation: "unblock", Target: released},
		Before:  firewall.JournalRows{Blocked: []firewall.BlockedEntry{{IP: released}}},
		After:   firewall.JournalRows{Blocked: []firewall.BlockedEntry{{IP: evicted}}},
	}}
	a := blockop.Begin(fw, nil)
	defer a.End()
	rec, res, err := a.UndoChange("a1")
	if err != nil || rec.Request.ID != "u1" || res.IP != released || !bool(res.AuditPending) || len(res.Failures) != 0 {
		t.Fatalf("%+v, %+v, %v", rec, res, err)
	}
	for ip, want := range map[string]bool{released: false, evicted: true} {
		if _, live := checks.GetThreatDB().LookupMatch(ip); live != want {
			t.Errorf("threat record of %s live = %t, want %t", ip, live, want)
		}
	}
	fw.err = firewall.ErrActionStale
	if _, _, err := a.UndoChange("a1"); !errors.Is(err, firewall.ErrActionStale) {
		t.Fatal(err)
	}
	limited := blockoptest.Firewall{}
	a.End()
	b := blockop.Begin(&limited, nil)
	defer b.End()
	if _, _, err := b.UndoChange("a1"); !errors.Is(err, blockop.ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestUndoInvalidatesEveryTouchedAddress(t *testing.T) {
	const target, victim, other = "192.0.2.10", "192.0.2.11", "192.0.2.12"
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	previous := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() { store.SetGlobal(previous); _ = db.Close() })
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
	blocks := func(ip string) firewall.JournalRows {
		return firewall.JournalRows{Blocked: []firewall.BlockedEntry{{IP: ip}}}
	}
	for _, tc := range []struct {
		op            string
		before, after firewall.JournalRows
		released      string
	}{
		{"unblock", blocks(target), blocks(victim), target},
		{"block", blocks(victim), blocks(target), victim},
		{"allow", firewall.JournalRows{}, firewall.JournalRows{Allowed: []firewall.AllowedEntry{{IP: target}}}, target},
		{"remove_port_allow", firewall.JournalRows{PortAllowed: []firewall.PortAllowEntry{{IP: target, Port: 443, Proto: "tcp"}}}, firewall.JournalRows{}, ""},
	} {
		t.Run(tc.op, func(t *testing.T) {
			for _, ip := range []string{target, victim, other} {
				if err := checks.GetThreatDB().AddTemporaryUntil(ip, "automatic", time.Now().Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
				if _, err := db.AppendUndoEntry(ip, store.UndoEntry{Targets: []string{ip}, Inverse: "release"}); err != nil {
					t.Fatal(err)
				}
			}
			req := firewall.ActionRequest{Operation: tc.op, Target: target}
			if tc.op == "remove_port_allow" {
				req.Target += ":443/tcp"
			}
			fw := &undoFirewall{Firewall: &blockoptest.Firewall{}, err: firewall.ErrActionAuditPending,
				rec: firewall.JournalRecord{Request: req, Before: tc.before, After: tc.after}}
			a := blockop.Begin(fw, nil)
			defer a.End()
			_, res, err := a.UndoChange("a")
			if err != nil || len(res.Failures) != 0 || !res.AuditPending {
				t.Fatalf("undo: %+v, %v", res, err)
			}
			if blockop.ActionMutex().TryLock() {
				blockop.ActionMutex().Unlock()
				t.Fatal("operator lock released before End")
			}
			for _, ip := range []string{target, victim, other} {
				wantUndo := ip == other || ip == victim && tc.op != "block" && tc.op != "unblock"
				if _, ok, err := db.LatestUndoEntry(ip); err != nil || ok != wantUndo {
					t.Errorf("Web UI undo entry for %s: %v, %v, want %v", ip, ok, err, wantUndo)
				}
				_, stored, err := db.ReadPermanentBlock(ip)
				_, live := checks.GetThreatDB().LookupMatch(ip)
				if err != nil || stored != live || live != (tc.released != ip) {
					t.Errorf("threat for %s: stored %t, live %t, %v", ip, stored, live, err)
				}
			}
		})
	}
}
