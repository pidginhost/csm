package store

import (
	"encoding/binary"
	"errors"
	"maps"
	"reflect"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	bolt "go.etcd.io/bbolt"
)

// mailRoot is a mail root of target, the check the test central producer
// wraps.
func mailRoot(target, cursor string) evidenceSpec {
	return evidenceSpec{check: "mail_takeover", target: target, cursor: cursor, severity: admission.SeverityCritical}
}

// centralRequest is a block of target central intelligence asked for,
// corroborated by a root of its own.
func (f *ledgerFixture) centralRequest(target, cursor string) admission.CandidateRequest {
	f.t.Helper()
	spec := mailRoot(target, cursor)
	spec.producer = f.mail
	req := f.request(target, f.published(spec))
	req.Entry = admission.EntryCentral
	return req
}

func TestAdmissionLedgerCentralArrivalSetsTheCentralFeature(t *testing.T) {
	f := liveLedgerFixture(t)
	before, _ := f.metaFeatures()
	local := mailRoot("192.0.2.30", "local-1")
	local.producer = f.mail
	if _, id := f.enqueue(f.request("192.0.2.30", f.published(local))); f.candidateOf(id).Central != 0 {
		t.Fatal("a local arrival was marked central")
	}
	if bits, _ := f.metaFeatures(); bits != before {
		t.Fatalf("a local arrival changed the features to %#x", bits)
	}
	c, id := f.enqueue(f.centralRequest("192.0.2.31", "central-1"))
	if c.Central != admission.CentralOnly || f.candidateOf(id).Central != admission.CentralOnly {
		t.Fatalf("central arrival = %+v, want the central mark", c)
	}
	if bits, _ := f.metaFeatures(); bits != before|1<<4 {
		t.Fatalf("features = %#x, want %#x", bits, before|1<<4)
	}
	f.reopen()
	if bits, _ := f.metaFeatures(); bits != before|1<<4 || f.candidateOf(id).Central != admission.CentralOnly {
		t.Fatalf("after reopen: features %#x, mark %v", bits, f.candidateOf(id).Central)
	}
}

func TestAdmissionLedgerCentralPreviewIsMarked(t *testing.T) {
	f := newLedgerFixture(t)
	f.begin()
	spec := mailRoot("192.0.2.32", "central-2")
	spec.producer = f.mail
	a := f.arrival(spec)
	a.Request.Entry, a.Request.Preview = admission.EntryCentral, true
	before := f.snapshot()
	f.failNext("group")
	if _, _, err := f.l.EnqueueGroup([]admission.Arrival{a}, nil); err == nil || !maps.Equal(before, f.snapshot()) {
		t.Fatal("aborted central preview changed the ledger or reported success")
	}
	r := f.arrive(a)[0]
	if r.Err != nil || !r.Created {
		t.Fatalf("preview arrival = %+v", r)
	}
	if bits, ok := f.metaFeatures(); !ok || bits != featurePreview|featureCentral {
		t.Fatalf("preview features = %#x, present %t", bits, ok)
	}
	f.reopen()
	if c := f.candidateOf(r.Candidate); c.Central != admission.CentralOnly || !c.Preview {
		t.Fatalf("central preview = %+v, want a marked preview", c)
	}
}

func TestAdmissionLedgerUpgradeChecksCentralMarkBeforePruning(t *testing.T) {
	t.Run("central only", func(t *testing.T) { checkUpgradeBeforePruning(t, false) })
	t.Run("preview claim", func(t *testing.T) { checkUpgradeBeforePruning(t, true) })
}

func checkUpgradeBeforePruning(t *testing.T, claimed bool) {
	t.Helper()
	f := newLedgerFixture(t)
	const addr = "192.0.2.34"
	central := f.centralRequest(addr, "oldest")
	_, id := f.enqueue(central)
	if claimed {
		local := f.request(addr, central.Primary)
		local.Preview = true
		if _, _, err := f.l.Enqueue(local); err != nil {
			t.Fatal(err)
		}
	}
	ended, err := f.l.Terminate(id, admission.ReasonProtected)
	if err != nil {
		t.Fatal(err)
	}
	if ended.PreviewClaimed != claimed {
		t.Fatalf("unexpected ownership before upgrade: %+v", ended)
	}
	f.schemaThree()
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, 0))
	// Only the oldest ending carries the unsupported mark. The upgrade
	// would discard it to make room for the newer endings.
	if err = f.db.bolt.Update(func(tx *bolt.Tx) error {
		c := ended
		c.Central, c.Entry, c.PreviewClaimed = 0, admission.EntryScan, false
		c.FirstQueued = c.FirstQueued.Add(time.Nanosecond)
		for range admission.MaxEndedCandidates {
			c.Key.Generation++
			if putErr := putCandidate(tx, c); putErr != nil {
				return putErr
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before := f.snapshot()
	if _, err = OpenAdmissionLedger(f.db, f.reg); !errors.Is(err, admission.ErrCorruptRecord) {
		t.Fatalf("upgrade with an unsupported ownership mark = %v", err)
	}
	if !maps.Equal(before, f.snapshot()) {
		t.Fatal("refused upgrade changed the ledger")
	}
}

func TestAdmissionLedgerRefusesUnmarkedCentralCandidate(t *testing.T) {
	f := liveLedgerFixture(t)
	f.enqueue(f.centralRequest("192.0.2.33", "central-3"))
	bits, _ := f.metaFeatures()
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits&^featureCentral))
	if _, err := OpenAdmissionLedger(f.db, f.reg); !errors.Is(err, admission.ErrCorruptRecord) {
		t.Fatalf("opened a central candidate without its feature: %v", err)
	}
}

// centralArrivalOf is an arrival of target central intelligence asked for.
func (f *ledgerFixture) centralArrivalOf(target, cursor string) admission.Arrival {
	f.t.Helper()
	spec := mailRoot(target, cursor)
	spec.producer = f.mail
	a := f.arrival(spec)
	a.Request.Entry = admission.EntryCentral
	return a
}

// longPolicyOn counts strikes, two to a long block.
func (f *ledgerFixture) longPolicyOn() {
	f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 2, Interval: 24 * time.Hour})
}

func (f *ledgerFixture) wantStrikes(addr string, n int) {
	f.t.Helper()
	r, found := f.longRecord(addr)
	if found != (n > 0) || r.Strikes != n {
		f.t.Fatalf("%s strikes = %d (record %v), want %d", addr, r.Strikes, found, n)
	}
}

func TestAdmissionLedgerLocalArrivalClaimsQueuedCentralBlock(t *testing.T) {
	f := liveLedgerFixture(t)
	const addr = "192.0.2.40"
	central := f.centralRequest(addr, "claim-1")
	root := central.Primary
	queued, id := f.enqueue(central)
	if _, created, err := f.l.Enqueue(f.request(addr, root)); err != nil || created {
		t.Fatalf("local arrival: created %v, %v", created, err)
	}
	if c := f.candidateOf(id); c.Central != 0 || c.Transitions != queued.Transitions {
		t.Fatalf("after a local arrival: mark %v, transitions %d (was %d)", c.Central, c.Transitions, queued.Transitions)
	}
	const other = "192.0.2.41"
	central = f.centralRequest(other, "claim-2")
	_, id = f.enqueue(f.request(other, central.Primary))
	if _, _, err := f.l.Enqueue(central); err != nil {
		t.Fatal(err)
	}
	if c := f.candidateOf(id); c.Central != 0 {
		t.Fatalf("a central arrival marked a local block: %v", c.Central)
	}
}

func TestAdmissionLedgerLocalArrivalClaimsInFlightCentralBlock(t *testing.T) {
	f := liveLedgerFixture(t)
	f.longPolicyOn()
	f.begin()
	const addr = "192.0.2.42"
	res := f.arrive(f.centralArrivalOf(addr, "central-1"))[0]
	if res.Err != nil || !res.Created {
		t.Fatalf("central arrival = %+v", res)
	}
	_, a, granted, err := f.l.Reserve(res.Candidate, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil || !granted {
		t.Fatalf("reserve = %v, %v", granted, err)
	}
	if _, _, granted, err = f.l.Execute(a.Attempt.ID); err != nil || !granted {
		t.Fatalf("execute = %v, %v", granted, err)
	}
	local := f.arrive(f.arrival(evidenceSpec{target: addr, cursor: "local-1"}))[0]
	wantLedgerReason(t, "local arrival", local.Err, admission.ReasonExistingEffect)
	if local.Claimed != nil {
		t.Fatal("an in-flight claim reported a verified one")
	}
	if c := f.candidateOf(res.Candidate); c.Central != 0 {
		t.Fatalf("in-flight mark = %v, want claimed", c.Central)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
		t.Fatal(err)
	}
	f.wantStrikes(addr, 1)
}

func TestAdmissionLedgerAnsweredLocalArrivalStrikesVerifiedCentralBlock(t *testing.T) {
	f := liveLedgerFixture(t)
	f.longPolicyOn()
	f.begin()
	const addr = "192.0.2.43"
	res := f.arrive(f.centralArrivalOf(addr, "central-1"))[0]
	_, a, _, err := f.l.Reserve(res.Candidate, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
		t.Fatal(err)
	}
	f.wantStrikes(addr, 0)
	first := f.arrive(f.arrival(evidenceSpec{target: addr, cursor: "local-1"}))[0]
	wantLedgerReason(t, "first local arrival", first.Err, admission.ReasonExistingEffect)
	want := admission.BlockClaim{IP: addr, EffectRef: admission.EffectRef{Action: a.Attempt.ID, ExpiresAt: a.ExpiresAt}}
	if first.Claimed == nil || *first.Claimed != want || f.candidateOf(res.Candidate).Central != 0 {
		t.Fatalf("first local arrival = %+v, mark %v; want a verified claim", first, f.candidateOf(res.Candidate).Central)
	}
	f.wantStrikes(addr, 1)
	f.ackAll()
	row := firewall.BlockedEntry{IP: addr, ActionID: string(a.Attempt.ID), ExpiresAt: a.ExpiresAt}
	pending, local := make(map[string]bool), make(map[string]bool)
	if err := f.db.AdmissionBlockOwnership(map[string]firewall.BlockedEntry{addr: row}, pending, local); err != nil || !local[addr] || pending[addr] {
		t.Fatalf("delivered claim = %v, pending = %v, error %v", local, pending, err)
	}
	second := f.arrive(f.arrival(evidenceSpec{target: addr, cursor: "local-2"}))[0]
	if second.Claimed != nil {
		t.Fatal("a second local arrival claimed again")
	}
	f.wantStrikes(addr, 1)
}

// A pending applied row reads its candidate's central ownership when it is
// delivered, so a row delivered after a local claim arrives local.
func TestAdmissionLedgerVerifiedRowCarriesCentral(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	const addr = "192.0.2.45"
	res := f.arrive(f.centralArrivalOf(addr, "central-1"))[0]
	_, a, _, err := f.l.Reserve(res.Candidate, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
		t.Fatal(err)
	}
	applied := func() admission.AuditRow {
		for _, r := range f.pendingAudit() {
			if r.Disposition == admission.DispositionApplied {
				return r
			}
		}
		t.Fatal("no applied row pending")
		return admission.AuditRow{}
	}
	if r := applied(); !r.CentralOnly {
		t.Fatalf("an unclaimed central block was delivered local: %+v", r)
	}
	if claim := f.arrive(f.arrival(evidenceSpec{target: addr, cursor: "local-1"}))[0]; claim.Claimed == nil {
		t.Fatalf("local arrival = %+v, want a claim", claim)
	}
	if r := applied(); r.CentralOnly {
		t.Fatalf("a claimed block was delivered central-only: %+v", r)
	}
}

func TestAdmissionLedgerCentralOnlyBlocksEarnNoStrike(t *testing.T) {
	for _, expired := range []bool{false, true} {
		f := liveLedgerFixture(t)
		f.longPolicyOn()
		f.begin()
		const addr = "192.0.2.44"
		res := f.arrive(f.centralArrivalOf(addr, "central-1"))[0]
		_, a, _, err := f.l.Reserve(res.Candidate, admission.LaneGeneral, f.wall.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
			t.Fatal(err)
		}
		if expired {
			f.tickAt(a.ExpiresAt)
		}
		if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
			t.Fatal(err)
		}
		f.wantStrikes(addr, 0)
	}
}

func TestAdmissionLedgerCentralOnlyGetsNoLongGrant(t *testing.T) {
	f := liveLedgerFixture(t)
	const addr = "192.0.2.60"
	f.dueBlocks(addr)
	central := f.centralRequest(addr, "central-due")
	_, id := f.enqueue(central)
	f.wantLongGrants([]bool{false}, id)
	f.refuseLong(id)
	stale := f.candidateOf(id)
	if _, _, err := f.l.Enqueue(f.request(addr, central.Primary)); err != nil {
		t.Fatal(err)
	}
	if got, err := f.l.LongGrants([]admission.Candidate{stale}); err != nil || !got[0] {
		t.Fatalf("grants from a stale copy = %v, %v; want the claimed block's grant", got, err)
	}
}

func TestAdmissionLedgerLocalPreviewClaims(t *testing.T) {
	f := liveLedgerFixture(t)
	const addr = "192.0.2.45"
	central := f.centralRequest(addr, "preview-claim")
	central.Preview = true
	_, id := f.enqueue(central)
	local := f.request(addr, central.Primary)
	local.Preview = true
	if _, _, err := f.l.Enqueue(local); err != nil {
		t.Fatal(err)
	}
	if c := f.candidateOf(id); c.Central != 0 || !c.Preview {
		t.Fatalf("after a local preview: mark %v, preview %v", c.Central, c.Preview)
	}
}

func TestAdmissionLedgerChargesCentralMarkOnce(t *testing.T) {
	f := liveLedgerFixture(t)
	c, id := f.enqueue(f.centralRequest("192.0.2.35", "charged"))
	bound, err := c.MaxBytes()
	if err != nil {
		t.Fatal(err)
	}
	_, a, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil || !granted {
		t.Fatalf("reserve = %t, %v", granted, err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if c, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
		t.Fatal(err)
	}
	f.reopen()
	h, found := f.historyEntry(id)
	if !found || f.candidateOf(id).Central != admission.CentralOnly || h.Charged() != f.cost(id) {
		t.Fatal("verified central block lost its mark or history charge")
	}
	// Both marks occupy one digit. Clearing the mark frees the whole
	// field, so neither change can outgrow the first reservation.
	if err = f.db.bolt.View(func(tx *bolt.Tx) error {
		for _, mark := range []admission.CentralMark{admission.CentralOnly, admission.CentralLifted, 0} {
			c.Central = mark
			saved := 0
			if mark == 0 {
				saved = len(`,"central":1`)
			}
			size, sizeErr := c.MaxBytes()
			if sizeErr != nil || size != bound-saved {
				t.Errorf("mark %d: bound %d, %v, want %d", mark, size, sizeErr, bound-saved)
			}
			cost, costErr := historyCostOf(tx, c)
			if costErr != nil || int(cost) != int(h.Charged())-saved {
				t.Errorf("mark %d: cost %d, %v, want %d", mark, cost, costErr, int(h.Charged())-saved)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCentralAdmissionKeepsLocalStrikeHistory(t *testing.T) {
	const ip = "192.0.2.83"
	f := liveLedgerFixture(t)
	f.dueBlocks(ip)
	before, _ := f.longRecord(ip)
	root := f.published(evidenceSpec{target: ip, producer: f.mail, check: "mail_takeover", severity: admission.SeverityCritical, cursor: "corroboration"})
	req := f.request(ip, root)
	req.Entry = admission.EntryCentral
	c, id := f.enqueue(req)
	grants, err := f.l.LongGrants([]admission.Candidate{c})
	if err != nil || len(grants) != 1 || grants[0] {
		t.Errorf("central request with a prior strike: grants %v, error %v", grants, err)
	}
	end := f.wall.Add(time.Hour)
	_, attempt, granted, err := f.l.Reserve(id, admission.LaneGeneral, end)
	if err != nil || !granted {
		t.Fatalf("short reservation = %v, %v", granted, err)
	}
	action := attempt.Attempt.ID
	rows := map[string]firewall.BlockedEntry{ip: {IP: ip, ActionID: string(action), ExpiresAt: end}}
	checkPending := func(want bool) {
		t.Helper()
		pending := make(map[string]bool)
		if err := f.db.AdmissionBlockOwnership(rows, pending, make(map[string]bool)); err != nil || pending[ip] != want {
			t.Fatalf("pending = %v, %v, want %v", pending, err, want)
		}
	}
	checkPending(false)
	if _, _, granted, err := f.l.Execute(action); err != nil || !granted {
		t.Fatalf("execute = %v, %v", granted, err)
	}
	checkPending(true)
	if _, _, err := f.l.Finish(action, admission.DispositionApplied); err != nil {
		t.Fatal(err)
	}
	checkPending(true)
	var found bool
	for _, row := range f.pendingAudit() {
		if row.Attempt.Candidate == id && row.Disposition == admission.DispositionApplied {
			found = row.CentralOnly
		}
	}
	if !found {
		t.Error("verified delivery lost the central entry")
	}
	f.ackAll()
	checkPending(false)
	after, _ := f.longRecord(ip)
	if before != after {
		t.Fatalf("central block changed prior strikes: before %+v, after %+v", before, after)
	}
}

func TestAdmissionLedgerClaimFollowsVerifiedRemovalGate(t *testing.T) {
	for _, state := range []string{"queued", "unresolved", "retired"} {
		t.Run(state, func(t *testing.T) {
			f := liveLedgerFixture(t)
			f.longPolicyOn()
			f.begin()
			const addr = "192.0.2.46"
			original := f.arrive(f.centralArrivalOf(addr, "original"))[0]
			f.finishArrival(original.Candidate, f.wall.Add(time.Hour), admission.DispositionApplied)
			asked, err := f.l.HeldEffects(1)
			if err != nil || len(asked) != 1 {
				t.Fatalf("held effects = %+v, %v", asked, err)
			}
			f.observeHeld(asked, false)
			gone := f.wall
			if n := f.observeHeld(asked, false); n != 1 {
				t.Fatalf("marked %d blocks gone", n)
			}
			next := f.arrive(f.centralArrivalOf(addr, "return"))[0]
			if !next.Created || next.Err != nil || next.Candidate == original.Candidate {
				t.Fatalf("return = %+v", next)
			}
			if state != "queued" {
				expiry := f.wall.Add(time.Minute)
				f.finishArrival(next.Candidate, expiry, admission.DispositionUnknown)
				if state == "retired" {
					f.ackAll()
					f.tickAt(expiry)
					attempt, err := admission.NewAttempt(next.Candidate, 1)
					if err != nil {
						t.Fatal(err)
					}
					if _, _, retired, err := f.l.RetireUnproven(attempt.ID); err != nil || !retired {
						t.Fatalf("retirement = %v, %v", retired, err)
					}
				}
			}
			// Until recovery retires it, an unknown return answers for itself.
			// Otherwise the verified block answers observations from before removal.
			verified := state != "unresolved"
			first := f.arrival(evidenceSpec{target: addr, cursor: "local", age: f.wall.Sub(gone)})
			first.Request.Preview = true
			wantOriginal := f.candidateOf(original.Candidate)
			wantReturn := f.candidateOf(next.Candidate)
			results := f.arrive(first, first)
			if len(results) != 2 {
				t.Fatalf("got %d results for two arrivals", len(results))
			}
			for i, r := range results {
				wantLedgerReason(t, "answered", r.Err, admission.ReasonExistingEffect)
				if (r.Claimed != nil) != (verified && i == 0) {
					t.Errorf("arrival %d reported claimed %v", i, r.Claimed)
				}
			}
			if verified {
				wantOriginal.Central = 0
				f.wantStrikes(addr, 1)
			} else {
				wantReturn.Central = 0
				f.wantStrikes(addr, 0)
			}
			if !reflect.DeepEqual(f.candidateOf(original.Candidate), wantOriginal) ||
				!reflect.DeepEqual(f.candidateOf(next.Candidate), wantReturn) {
				t.Fatal("claim changed the wrong block or changed more than ownership")
			}
		})
	}
}

func TestAdmissionLedgerClaimBeforeLiveClearsOnlyOwnership(t *testing.T) {
	for _, disposition := range []admission.Disposition{admission.DispositionApplied, admission.DispositionObserve} {
		f := newLedgerFixture(t)
		f.begin()
		f.longPolicyOn()
		const addr = "192.0.2.47"
		a := f.centralArrivalOf(addr, "central")
		id := f.arrive(a)[0].Candidate
		if disposition == admission.DispositionObserve {
			if _, _, granted, err := f.l.Observe(id, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil || !granted {
				t.Fatalf("observe = %v, %v", granted, err)
			}
		} else {
			f.finishArrival(id, f.wall.Add(time.Hour), disposition)
		}
		central := f.arrive(a)[0]
		wantLedgerReason(t, "central", central.Err, admission.ReasonExistingEffect)
		before := f.candidateOf(id)
		if central.Claimed != nil || before.Central != admission.CentralOnly {
			t.Fatalf("central arrival claimed a %v block", disposition)
		}
		local := f.arrive(f.arrival(evidenceSpec{target: addr, cursor: "local"}))[0]
		wantLedgerReason(t, "local", local.Err, admission.ReasonExistingEffect)
		before.Central = 0
		if local.Claimed != nil || !reflect.DeepEqual(f.candidateOf(id), before) {
			t.Errorf("pre-live %v claim = %v, stored mark %v", disposition, local.Claimed, f.candidateOf(id).Central)
		}
		f.wantStrikes(addr, 0)
	}
}
