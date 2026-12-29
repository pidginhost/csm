package store

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// rangeQueued queues a range on cidr resting on a root observed at addr
// inside it, and returns the prefix and the candidate.
func (f *ledgerFixture) rangeQueued(cidr, addr string, severity admission.Severity) (admission.Target, admission.CandidateID) {
	f.t.Helper()
	prefix, err := admission.CanonicalPrefix(cidr, admission.Caps{IPv6: true})
	if err != nil {
		f.t.Fatal(err)
	}
	root := f.published(evidenceSpec{target: addr, cursor: "range-" + cidr, severity: severity})
	req := f.request(addr, root)
	req.Kind, req.Target, req.Entry = admission.KindBlockSubnet, prefix, admission.EntryMailSubnet
	_, id := f.enqueue(req)
	return prefix, id
}

// verifiedRange reserves, runs and verifies a range lasting ttl.
func (f *ledgerFixture) verifiedRange(cidr, addr string, severity admission.Severity, ttl time.Duration) (admission.Target, admission.AttemptRecord) {
	f.t.Helper()
	prefix, id := f.rangeQueued(cidr, addr, severity)
	_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(ttl))
	if err != nil {
		f.t.Fatal(err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		f.t.Fatal(err)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
		f.t.Fatal(err)
	}
	return prefix, a
}

// A range's intent and its verified effect set the range feature, so an
// older build refuses the ledger instead of reading the prefix record as
// corrupt. The marked ledger reopens; a newer bit refuses it.
func TestAdmissionLedgerRangeEffectSetsFeature(t *testing.T) {
	t.Run("intent", func(t *testing.T) {
		f := newLedgerFixture(t)
		_, id := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh)
		_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if bits, _ := f.metaFeatures(); bits&featureRanges != 0 {
			t.Fatalf("features %#x before any range was written", bits)
		}
		if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
			t.Fatal(err)
		}
		if bits, _ := f.metaFeatures(); bits&featureRanges == 0 {
			t.Fatalf("features %#x after a prefix intent, want the range bit", bits)
		}
	})
	f := liveLedgerFixture(t)
	prefix, a := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, time.Hour)
	records, _, _ := f.effectRecords()
	if len(records) != 1 || records[0].Action != a.Attempt.ID || records[0].Target != prefix || !records[0].Verified() {
		t.Fatalf("records %+v, want the verified range", records)
	}
	bits, _ := f.metaFeatures()
	if bits&featureRanges == 0 {
		t.Fatalf("features %#x after a verified range, want the range bit", bits)
	}
	f.reopen()
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits|unknownLedgerFeature))
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != ErrAdmissionSchema {
		t.Fatalf("a newer feature bit: %v, want %v", err, ErrAdmissionSchema)
	}
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits&^featureRanges))
	if _, err := OpenAdmissionLedger(f.db, f.reg); !isCorrupt(err) {
		t.Fatalf("a range record without the range bit: %v, want a corrupt record", err)
	}
}

// A range holds two set elements and an address one, in the tally and in
// the count a reopen proves; the range's expiry gives both back.
func TestEffectTallyCountsRangeTwice(t *testing.T) {
	f := liveLedgerFixture(t)
	f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, time.Hour)
	f.verifiedWith("192.0.2.20", admission.SeverityHigh, 2*time.Hour)
	tally, err := f.l.EffectTally()
	if err != nil || tally != (admission.EffectTally{General: 3}) {
		t.Fatalf("tally %+v, %v; want 3 general elements", tally, err)
	}
	f.reopen()
	f.tickAt(f.wall.Add(time.Hour))
	if tally, err := f.l.EffectTally(); err != nil || tally != (admission.EffectTally{General: 1}) {
		t.Fatalf("tally after the range expired %+v, %v; want 1", tally, err)
	}
}

// A verified range never counts toward a long block; a verified address
// still does.
func TestRangeNeverStrikes(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetLongPolicy(admission.LongPolicy{Enabled: true, Count: 2, Interval: 24 * time.Hour})
	prefix, _ := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, time.Hour)
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		if _, found := loadLong(tx, prefix); found {
			t.Error("a verified range wrote a long-block record")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.verifiedWith("192.0.2.20", admission.SeverityHigh, time.Hour)
	if r, found := f.longRecord("192.0.2.20"); !found || r.Strikes != 1 {
		t.Fatalf("address record %+v, %v; want one strike", r, found)
	}
}

// A range takes two free slots and is never an eviction victim: the
// firewall cannot evict it from the temporary set, so higher work finds
// the set full instead of claiming it.
func TestRangeNeverEvicted(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 6, Unclaimed: 3})
	_, a := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityWarning, time.Hour)
	_, _, granted, err := f.l.Reserve(f.queuedWith("192.0.2.20", admission.SeverityCritical), admission.LaneGeneral, f.wall.Add(time.Hour))
	wantLedgerReason(t, "higher work with only a range to evict", err, admission.ReasonSetFull)
	if rec, found := f.effectOf(a); granted || !found || rec.EvictedBy != "" {
		t.Fatalf("granted %v, range record %+v found %v; want it unclaimed", granted, rec, found)
	}
}

// A range reservation needs two free slots: one free slot leaves the set
// full for it, and it never evicts to make room.
func TestRangeNeedsTwoFreeSlots(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetOccupants(&fullGeneral)
	_, id := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityCritical)
	_, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	wantLedgerReason(t, "a range with one free slot", err, admission.ReasonSetFull)
	if records, _, _ := f.effectRecords(); granted || len(records) != 0 {
		t.Fatalf("granted %v, records %+v; want none", granted, records)
	}
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 6, Unclaimed: 3})
	before := f.ceilingState()
	if _, _, granted, err = f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil || !granted {
		t.Fatalf("a range with two free slots: granted %v, %v", granted, err)
	}
	if bits, _ := f.metaFeatures(); bits&(1<<6) == 0 {
		t.Fatalf("features %#x before execution, want the range bit for the pending effect", bits)
	}
	if got := f.ceilingState(); got.General.Used != before.General.Used+1 || got.General.Units()+1 != before.General.Units() || got.Reserved != before.Reserved {
		t.Fatalf("ceiling before %+v, after %+v, want one general unit charged", before, got)
	}
}

// The schedule asks a range's two slots, as its reservation does: with one
// free slot it picks nothing and the range waits as set_full, and two free
// slots serve it.
func TestScheduleRangeNeedsTwoFreeSlots(t *testing.T) {
	f := newLedgerFixture(t)
	f.l.SetOccupants(&fullGeneral)
	_, id := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh)
	picks, err := f.l.Schedule(allSlots, nil)
	if err != nil || len(picks) != 0 {
		t.Fatalf("picks %+v, %v; want none with one free slot", picks, err)
	}
	if c := f.candidateOf(id); c.State != admission.StateQueued || c.Reason != admission.ReasonSetFull {
		t.Fatalf("range %s/%s, want queued as set_full", c.State, c.Reason)
	}
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 6, Unclaimed: 3})
	if picks, err = f.l.Schedule(allSlots, nil); err != nil || len(picks) != 1 || picks[0].ID != id {
		t.Fatalf("picks %+v, %v; want the range with two free slots", picks, err)
	}
}

// A range stamped as a preview is accepted and marks the range feature,
// since an older build reads a stamped range as a corrupt candidate. On a
// live ledger the stamped range is uncharged, as a stamped address is.
func TestAdmissionLedgerRangePreviewStamp(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 1, Unclaimed: 1})
	f.leaveCeilingCredit(0, 0)
	prefix, err := admission.CanonicalPrefix("198.51.100.0/24", admission.Caps{IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	req := f.request("198.51.100.7", f.published(evidenceSpec{target: "198.51.100.7", cursor: "range-preview"}))
	req.Kind, req.Target, req.Entry, req.Preview = admission.KindBlockSubnet, prefix, admission.EntryMailSubnet, true
	if bits, _ := f.metaFeatures(); bits&featureRanges != 0 {
		t.Fatalf("features %#x before any range was stored", bits)
	}
	c, created, err := f.l.Enqueue(req)
	if err != nil || !created || !c.Preview {
		t.Fatalf("stamped range: %+v, created %v, %v; want a queued preview", c, created, err)
	}
	if bits, _ := f.metaFeatures(); bits&(featurePreview|featureRanges) != featurePreview|featureRanges {
		t.Fatalf("features %#x, want the preview and range bits", bits)
	}
	id, _ := c.ID()
	picks, err := f.l.Schedule(admission.ScheduleLimits{General: 1, Reserved: 1, Members: 1}, nil)
	if err != nil || len(picks) != 1 || picks[0].ID != id || picks[0].Cost != 0 {
		t.Fatalf("picks %+v, %v; want the stamped range, uncharged", picks, err)
	}
	if _, err = OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("reopening a ledger with a stamped range: %v", err)
	}
	bits, _ := f.metaFeatures()
	for _, bit := range []uint64{featureRanges, featurePreview} {
		f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits&^bit))
		if _, err := OpenAdmissionLedger(f.db, f.reg); !isCorrupt(err) {
			t.Errorf("reopening a stamped range without feature %#x: got %v, want corrupt record", bit, err)
		}
	}
}

// On a live ledger a range is charged work: its reservation spends one
// ceiling unit and two set slots. With one free slot the schedule defers
// the next range as set_full and evicts nothing for it, and its
// reservation is refused the same way.
func TestAdmissionLedgerRangeChargesOneUnitTwoSlots(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 8, Unclaimed: 3})
	low := f.verifiedWith("192.0.2.20", admission.SeverityWarning, time.Hour)
	_, first := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityCritical)
	picks, err := f.l.Schedule(allSlots, nil)
	if err != nil || len(picks) != 1 || picks[0].ID != first || picks[0].Cost != 1 {
		t.Fatalf("picks %+v, %v; want the range, charged one unit", picks, err)
	}
	charged := f.ceilingState()
	_, _, granted, err := f.l.Reserve(first, picks[0].Lane, f.wall.Add(time.Hour))
	if err != nil || !granted {
		t.Fatalf("reserving the range: granted %v, %v", granted, err)
	}
	if got := f.ceilingState(); got.General.Used != charged.General.Used+1 || got.Reserved != charged.Reserved {
		t.Fatalf("ceiling %+v, before %+v; want one general unit", got, charged)
	}
	tally, err := f.l.EffectTally()
	if err != nil || tally != (admission.EffectTally{General: 3}) {
		t.Fatalf("tally %+v, %v; want the address and the range's two slots", tally, err)
	}
	_, second := f.rangeQueued("203.0.113.0/24", "203.0.113.7", admission.SeverityCritical)
	charged = f.ceilingState()
	if picks, err = f.l.Schedule(allSlots, nil); err != nil || len(picks) != 0 {
		t.Fatalf("picks %+v, %v; want none with one free slot", picks, err)
	}
	if c := f.candidateOf(second); c.State != admission.StateQueued || c.Reason != admission.ReasonSetFull {
		t.Fatalf("second range %s/%s, want queued as set_full", c.State, c.Reason)
	}
	_, _, granted, err = f.l.Reserve(second, admission.LaneGeneral, f.wall.Add(time.Hour))
	wantLedgerReason(t, "a range with one free slot", err, admission.ReasonSetFull)
	if rec, found := f.effectOf(low); granted || !found || rec.EvictedBy != "" {
		t.Fatalf("granted %v, low record %+v found %v; want it unclaimed", granted, rec, found)
	}
	if got := f.ceilingState(); got != charged {
		t.Fatalf("ceiling %+v, want %+v unchanged", got, charged)
	}
}

func TestRangeHoldingsByScope(t *testing.T) {
	f := liveLedgerFixture(t)
	_, a := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, time.Hour)
	scope := f.candidateOf(a.Attempt.Candidate).Scope.Key()
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		pool, holdings, err := victimPool(tx, f.wall, nil, nil)
		if err == nil && (len(pool) != 0 || holdings[admission.PartitionGeneral][scope] != 2) {
			t.Errorf("pool %+v, holdings %+v, want two general slots and no victim", pool, holdings)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// The held check asks about a verified range as it asks about an address:
// the firewall finds a range's row by its action. A range missed by two
// answers left the kernel early and gives back both its slots.
func TestHeldChecksAskRanges(t *testing.T) {
	f := liveLedgerFixture(t)
	prefix, subnet := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, time.Hour)
	addr := f.verifiedWith("192.0.2.20", admission.SeverityHigh, 2*time.Hour)
	h := HeldEffect{Action: subnet.Attempt.ID, Target: prefix, ExpiresAt: subnet.ExpiresAt}
	var gone []HeldEffect
	for range 2 {
		asked, err := f.l.HeldEffects(10)
		if err != nil || len(asked) != 2 || asked[0] != h || asked[1].Action != addr.Attempt.ID {
			t.Fatalf("held batch %+v, %v, want the range and the address", asked, err)
		}
		if gone, err = f.l.ObserveHeld(asked, []bool{false, true}); err != nil {
			t.Fatal(err)
		}
	}
	if len(gone) != 1 || gone[0] != h {
		t.Fatalf("gone %+v, want the range", gone)
	}
	if tally, err := f.l.EffectTally(); err != nil || tally.General != 1 {
		t.Fatalf("tally %+v, %v, want only the address's slot", tally, err)
	}
}

// A firewall recheck that refuses a range for what it would cut off ends
// the attempt failed, keeping the reservation's charge, and the range
// withheld for that reason in the same transaction: it is never retried.
// The same ending again changes nothing; a reason that withholds nothing
// is refused.
func TestFinishWithheldEndsRangeWithoutRetry(t *testing.T) {
	f := liveLedgerFixture(t)
	_, id := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh)
	_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	charged := f.ceilingState()
	if _, _, err = f.l.FinishWithheld(a.Attempt.ID, admission.ReasonProtected); err == nil {
		t.Fatal("a reason that withholds nothing ended the range")
	}
	c, done, err := f.l.FinishWithheld(a.Attempt.ID, admission.ReasonCollateral)
	if err != nil || done.State != admission.StateFailed || c.State != admission.StateWithheld || c.Reason != admission.ReasonCollateral || c.Attempts != 1 {
		t.Fatalf("FinishWithheld = %+v, %+v, %v", c, done, err)
	}
	if got := f.ceilingState(); got != charged {
		t.Fatalf("ceiling %+v, want the reservation's charge %+v and nothing more", got, charged)
	}
	tally, err := f.l.EffectTally()
	if err != nil || tally.General != 0 {
		t.Fatalf("tally %+v, %v, want the range's slots back", tally, err)
	}
	again, _, err := f.l.FinishWithheld(a.Attempt.ID, admission.ReasonCollateral)
	if err != nil || again.Transitions != c.Transitions {
		t.Fatalf("repeat = %+v, %v; want no change", again, err)
	}
}

func TestReopenRejectsSwappedRangeAndAddress(t *testing.T) {
	f := liveLedgerFixture(t)
	_, subnet := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, time.Hour)
	addr := f.verifiedWith("192.0.2.20", admission.SeverityHigh, time.Hour)
	first, _ := f.effectOf(subnet)
	second, _ := f.effectOf(addr)
	// Swapping the targets preserves the tally and both record checksums.
	first.Target, second.Target = second.Target, first.Target
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		putEffectForTest(t, tx, first)
		putEffectForTest(t, tx, second)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); !isCorrupt(err) {
		t.Fatalf("opened ledger with swapped effect targets: %v", err)
	}
}

func TestReopenRejectsRangeNamedAsEvictor(t *testing.T) {
	for name, swept := range map[string]bool{"held": false, "expired": true} {
		t.Run(name, func(t *testing.T) {
			f := liveLedgerFixture(t)
			_, subnet := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, time.Hour)
			addr := f.verifiedWith("192.0.2.20", admission.SeverityWarning, 2*time.Hour)
			if swept {
				f.tickAt(subnet.ExpiresAt)
			}
			victim, _ := f.effectOf(addr)
			victim.Evicted, victim.EvictedBy = true, subnet.Attempt.ID
			if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
				putEffectForTest(t, tx, victim)
				return addEffectTally(tx, victim, -1)
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenAdmissionLedger(f.db, f.reg); !isCorrupt(err) {
				t.Fatalf("opened ledger with a range as the evictor: %v", err)
			}
		})
	}
}

// collateralAt names what for exactly the listed prefixes and counts the
// questions it is asked.
func collateralAt(what string, asked *int, at ...admission.Target) admission.CollateralLookup {
	return func(p netip.Prefix) (string, bool) {
		*asked++
		for _, target := range at {
			if target.Prefix() == p {
				return what, true
			}
		}
		return "", false
	}
}

// wantCollateral fails unless err withholds a range as collateral that
// covers what.
func wantCollateral(t *testing.T, step string, err error, what string) {
	t.Helper()
	var w *admission.WithheldForCollateral
	if reason, _ := admission.ReasonOf(err); reason != admission.ReasonCollateral || !errors.As(err, &w) || w.What != what {
		t.Fatalf("%s: err = %v, want withheld as collateral covering %s", step, err, what)
	}
}

// A range withheld because it would cut off protected addresses is
// withheld on purpose: nothing is reserved or charged, and Critical work
// ended for it raises no notice and no Critical summary. It counts one
// ending.
func TestAdmissionLedgerCollateralRaisesNoNotice(t *testing.T) {
	f := newLedgerFixture(t)
	prefix, id := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityCritical)
	tier := f.entryTier(id)
	if tier.Severity != admission.SeverityCritical {
		t.Fatalf("tier = %+v, want Critical", tier)
	}
	notices, records := f.notices(), f.storageState().NoticeRecords
	ceiling, attempts := f.ceilingState(), f.attemptRows()
	f.l.SetCollateral(collateralAt("trusted_proxy", new(int), prefix))
	_, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	wantCollateral(t, "Reserve", err, "trusted_proxy")
	if granted {
		t.Fatal("a collateral range was reserved")
	}
	if _, err = f.l.Terminate(id, admission.ReasonCollateral); err != nil {
		t.Fatal(err)
	}
	if got := f.notices(); !reflect.DeepEqual(got, notices) || f.storageState().NoticeRecords != records {
		t.Fatalf("notices changed: %+v -> %+v", notices, got)
	}
	if n := f.countOf(admission.EventEnded, admission.ReasonCollateral, tier); n != 1 {
		t.Fatalf("ended count = %d, want 1", n)
	}
	if !reflect.DeepEqual(f.ceilingState(), ceiling) || f.attemptRows() != attempts {
		t.Fatal("a collateral ending spent an attempt or a ceiling charge")
	}
}

// Customer standing is checked before collateral: a range with both is
// withheld for standing and the collateral lookup is never asked. With
// collateral alone a range is withheld as collateral at reservation and at
// a dry-run ending, changing nothing. An address block is never withheld
// as collateral, whatever the lookup answers.
func TestCollateralAfterStanding(t *testing.T) {
	t.Run("standing and collateral", func(t *testing.T) {
		f := newLedgerFixture(t)
		prefix, id := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh)
		asked := 0
		f.l.SetStanding(standingAt("carol", prefix))
		f.l.SetCollateral(collateralAt("infra_ip", &asked, prefix))
		_, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
		wantWithheld(t, "Reserve", err, "carol")
		_, _, err = f.l.EndDryRun(id)
		wantWithheld(t, "EndDryRun", err, "carol")
		if granted || asked != 0 {
			t.Fatalf("granted %v, collateral asked %d times; want standing alone to answer", granted, asked)
		}
	})
	t.Run("collateral alone", func(t *testing.T) {
		f := newLedgerFixture(t)
		prefix, id := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh)
		asked := 0
		f.l.SetStanding(standingAt("carol", f.target("192.0.2.30")))
		f.l.SetCollateral(collateralAt("infra_ip", &asked, prefix))
		before := f.snapshot()
		_, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
		wantCollateral(t, "Reserve", err, "infra_ip")
		_, _, err = f.l.EndDryRun(id)
		wantCollateral(t, "EndDryRun", err, "infra_ip")
		if granted || asked != 2 || !reflect.DeepEqual(before, f.snapshot()) {
			t.Fatalf("granted %v, asked %d times; a collateral refusal changed the ledger", granted, asked)
		}
	})
	t.Run("address block", func(t *testing.T) {
		f := newLedgerFixture(t)
		id := f.queued()
		asked := 0
		f.l.SetCollateral(func(netip.Prefix) (string, bool) { asked++; return "infra_ip", true })
		if _, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil || !granted || asked != 0 {
			t.Fatalf("address Reserve: granted %v, %v, collateral asked %d times", granted, err, asked)
		}
	})
}

// Range work a schedule or a preview selection would leave waiting is
// withheld first when it covers protected addresses: a held range ends as
// collateral instead of waiting until it ages out. The ending is reported
// with its refusal and raises no notice. Standing still comes first.
func TestDeferredRangeWithheldForCollateral(t *testing.T) {
	// heldRange queues a Critical range whose prefix an unknown attempt of
	// an earlier range holds.
	heldRange := func(t *testing.T, f *ledgerFixture) (admission.Target, admission.CandidateID) {
		t.Helper()
		prefix, first := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityCritical)
		_, a, _, err := f.l.Reserve(first, admission.LaneGeneral, f.wall.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
			t.Fatal(err)
		}
		if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionUnknown); err != nil {
			t.Fatal(err)
		}
		f.nextGeneration()
		req := f.request("198.51.100.8", f.published(evidenceSpec{target: "198.51.100.8", cursor: "range-again", severity: admission.SeverityCritical}))
		req.Kind, req.Target, req.Entry = admission.KindBlockSubnet, prefix, admission.EntryMailSubnet
		_, id := f.enqueue(req)
		return prefix, id
	}
	for name, selection := range map[string]func(f *ledgerFixture){
		"schedule": func(f *ledgerFixture) {
			if _, err := f.l.Schedule(allSlots, nil); err != nil {
				f.t.Fatal(err)
			}
		},
		"preview": func(f *ledgerFixture) { f.preview(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newLedgerFixture(t)
			prefix, id := heldRange(t, f)
			selection(f)
			if c := f.candidateOf(id); c.State != admission.StateQueued || c.Reason != admission.ReasonPendingRecovery {
				t.Fatalf("held range %s/%s, want queued as pending_recovery", c.State, c.Reason)
			}
			var reported []error
			f.l.ObserveRefusals(func(_ admission.Candidate, err error, _ time.Time) { reported = append(reported, err) })
			notices := f.notices()
			f.l.SetCollateral(collateralAt("cdn_edge", new(int), prefix))
			selection(f)
			if c := f.candidateOf(id); c.State != admission.StateWithheld || c.Reason != admission.ReasonCollateral || c.Attempts != 0 {
				t.Fatalf("range %s/%s, %d attempts; want withheld as collateral", c.State, c.Reason, c.Attempts)
			}
			if len(reported) != 1 {
				t.Fatalf("reported %v, want the one collateral ending", reported)
			}
			wantCollateral(t, "reported ending", reported[0], "cdn_edge")
			if got := f.notices(); !reflect.DeepEqual(got, notices) {
				t.Fatalf("notices changed: %+v -> %+v", notices, got)
			}
		})
	}
	t.Run("standing first", func(t *testing.T) {
		f := newLedgerFixture(t)
		prefix, id := heldRange(t, f)
		asked := 0
		f.l.SetStanding(standingAt("carol", prefix))
		f.l.SetCollateral(collateralAt("cdn_edge", &asked, prefix))
		if _, err := f.l.Schedule(allSlots, nil); err != nil {
			t.Fatal(err)
		}
		if c := f.candidateOf(id); c.State != admission.StateWithheld || c.Reason != admission.ReasonCustomerStanding || asked != 0 {
			t.Fatalf("range %s/%s, collateral asked %d times; want withheld for standing", c.State, c.Reason, asked)
		}
	})
}

func TestFinishWithheldOnLastRangeAttempt(t *testing.T) {
	for _, reason := range []admission.Reason{admission.ReasonCollateral, admission.ReasonCustomerStanding} {
		t.Run(reason.String(), func(t *testing.T) {
			f := liveLedgerFixture(t)
			_, id := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityCritical)
			expires := f.wall.Add(time.Hour)
			for seq := uint32(1); seq <= admission.MaxAttempts; seq++ {
				_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, expires)
				if err != nil {
					t.Fatal(err)
				}
				if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
					t.Fatal(err)
				}
				if seq < admission.MaxAttempts {
					c, _, err := f.l.Finish(a.Attempt.ID, admission.DispositionFailed)
					if err != nil {
						t.Fatal(err)
					}
					f.tickAt(c.NotBefore)
					continue
				}
				for range 2 {
					c, done, err := f.l.FinishWithheld(a.Attempt.ID, reason)
					if err != nil || c.State != admission.StateWithheld || c.Reason != reason || done.State != admission.StateFailed {
						t.Fatalf("candidate %s/%s, attempt %s, error %v", c.State, c.Reason, done.State, err)
					}
					f.reopen()
				}
			}
			for _, notice := range f.notices() {
				if notice.Count != 0 {
					t.Errorf("withheld range raised notice %+v", notice)
				}
			}
		})
	}
}

func TestFinishWithheldRequiresRangeGuardRefusal(t *testing.T) {
	f := liveLedgerFixture(t)
	_, address := f.admitted(time.Hour)
	if _, _, err := f.l.FinishWithheld(address.Attempt.ID, admission.ReasonCollateral); err == nil {
		t.Error("range guard ended an address attempt")
	}
	_, id := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh)
	_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.FinishWithheld(a.Attempt.ID, admission.ReasonUnsupportedContainment); err == nil {
		t.Error("unsupported containment ended a range as a guard refusal")
	}
}

// A range withheld on its last attempt has a shape older builds reject, so
// the ending sets the range feature even when no attempt wrote a range
// intent or effect: an older build refuses the ledger instead of reading
// the candidate as corrupt.
func TestExhaustedWithheldRangeSetsFeature(t *testing.T) {
	f := newLedgerFixture(t)
	_, id := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityCritical)
	expires := f.wall.Add(time.Hour)
	for seq := uint32(1); seq <= admission.MaxAttempts; seq++ {
		_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, expires)
		if err != nil {
			t.Fatal(err)
		}
		if seq < admission.MaxAttempts {
			c, _, finishErr := f.l.Finish(a.Attempt.ID, admission.DispositionFailed)
			if finishErr != nil {
				t.Fatal(finishErr)
			}
			f.tickAt(c.NotBefore)
			continue
		}
		if bits, _ := f.metaFeatures(); bits&featureRanges != 0 {
			t.Fatalf("features %#x before the ending; the test needs a ledger without the range bit", bits)
		}
		c, _, err := f.l.FinishWithheld(a.Attempt.ID, admission.ReasonCollateral)
		if err != nil || c.State != admission.StateWithheld || c.Attempts != admission.MaxAttempts {
			t.Fatalf("FinishWithheld = %+v, %v", c, err)
		}
	}
	if bits, _ := f.metaFeatures(); bits&featureRanges == 0 {
		t.Fatalf("features %#x after an exhausted withheld range, want the range bit", bits)
	}
}

// A crawl range listed executable is not legacy work: restoring legacy
// previews leaves it for admission, as it does any executable range.
func TestPreviewLegacyRangesLeavesExecutableCrawlRange(t *testing.T) {
	f := newLedgerFixture(t)
	prefix, err := admission.CanonicalPrefix("203.0.113.0/24", admission.Caps{})
	if err != nil {
		t.Fatal(err)
	}
	req := f.request("203.0.113.7", f.published(evidenceSpec{target: "203.0.113.7", cursor: "crawl", severity: admission.SeverityHigh}))
	req.Kind, req.Target, req.Entry = admission.KindBlockSubnet, prefix, admission.EntryASNCrawl
	_, id := f.enqueue(req)
	if err = f.l.PreviewLegacyRanges([]admission.Entry{admission.EntryASNCrawl}); err != nil {
		t.Fatal(err)
	}
	if c := f.candidateOf(id); c.Preview || c.State != admission.StateQueued {
		t.Fatalf("executable crawl range: state %s, preview %v; want queued for admission", c.State, c.Preview)
	}
}

// Restoring legacy previews stamps only unattempted queued ranges outside
// the executable entries, and running it again changes nothing.
func TestPreviewLegacyRangesStampsOnlyLegacyWork(t *testing.T) {
	f := newLedgerFixture(t)
	crawl := func(cidr, addr string) admission.CandidateID {
		prefix, err := admission.CanonicalPrefix(cidr, admission.Caps{})
		if err != nil {
			t.Fatal(err)
		}
		req := f.request(addr, f.published(evidenceSpec{target: addr, cursor: "crawl-" + cidr, severity: admission.SeverityHigh}))
		req.Kind, req.Target, req.Entry = admission.KindBlockSubnet, prefix, admission.EntryASNCrawl
		_, id := f.enqueue(req)
		return id
	}
	_, owned := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh)
	legacy := crawl("203.0.113.0/24", "203.0.113.7")
	attempted := crawl("192.0.2.0/24", "192.0.2.7")
	_, a, _, err := f.l.Reserve(attempted, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionFailed); err != nil {
		t.Fatal(err)
	}
	address := f.queuedWith("192.0.2.30", admission.SeverityHigh)
	executable := []admission.Entry{admission.EntryMailSubnet}
	if err = f.l.PreviewLegacyRanges(executable); err != nil {
		t.Fatal(err)
	}
	f.reopen()
	want := map[admission.CandidateID]bool{owned: false, legacy: true, attempted: false, address: false}
	first := map[admission.CandidateID]admission.Candidate{}
	for id, preview := range want {
		c := f.candidateOf(id)
		if c.Preview != preview || c.State != admission.StateQueued {
			t.Errorf("%s %v: state %s, preview %v; want queued, preview %v", c.Entry, c.Key.Target, c.State, c.Preview, preview)
		}
		first[id] = c
	}
	if err = f.l.PreviewLegacyRanges(executable); err != nil {
		t.Fatal(err)
	}
	for id, c := range first {
		if again := f.candidateOf(id); !reflect.DeepEqual(again, c) {
			t.Errorf("second run changed %+v to %+v", c, again)
		}
	}
}
