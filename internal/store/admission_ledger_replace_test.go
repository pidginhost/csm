package store

import (
	"encoding/binary"
	"reflect"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// wantReplaced fails unless a's record is gone at the range's application
// and names the range.
func (f *ledgerFixture) wantReplaced(what string, a admission.AttemptRecord, r admission.EffectRecord) {
	f.t.Helper()
	rec, found := f.effectOf(a)
	if !found || rec.ReplacedBy != r.Action || !rec.Gone.Equal(r.Applied) || rec.Holds() {
		f.t.Fatalf("%s: record %+v found %v, want gone at %v and replaced by %s", what, rec, found, r.Applied, r.Action)
	}
}

// wantKept fails unless a's record is untouched by any range.
func (f *ledgerFixture) wantKept(what string, a admission.AttemptRecord) {
	f.t.Helper()
	rec, found := f.effectOf(a)
	if !found || rec.ReplacedBy != "" {
		f.t.Fatalf("%s: record %+v found %v, want it kept", what, rec, found)
	}
}

// A verified range replaces the verified address blocks inside it that end
// before it: their records are gone, name the range and give back their
// slots in the transaction that verifies the range. An address outside the
// range keeps its block. The reader lists the replaced blocks, all of them
// or one range's, and a reopen proves the records against the tally.
func TestRangeReplacesShorterMembers(t *testing.T) {
	f := liveLedgerFixture(t)
	first := f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
	second := f.verifiedWith("198.51.100.2", admission.SeverityHigh, 2*time.Hour)
	outside := f.verifiedWith("192.0.2.20", admission.SeverityHigh, time.Hour)
	_, a := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, 3*time.Hour)
	r, found := f.effectOf(a)
	if !found || !r.Verified() {
		t.Fatalf("range record %+v found %v, want verified", r, found)
	}
	f.wantReplaced("first member", first, r)
	f.wantReplaced("second member", second, r)
	if rec, _ := f.effectOf(outside); !rec.Holds() || rec.ReplacedBy != "" {
		t.Fatalf("address outside the range %+v, want it held", rec)
	}
	if tally, err := f.l.EffectTally(); err != nil || tally != (admission.EffectTally{General: 3}) {
		t.Fatalf("tally %+v, %v; want the range's two elements and the outside address", tally, err)
	}
	want := []HeldEffect{f.heldOf(first, "198.51.100.1"), f.heldOf(second, "198.51.100.2")}
	for _, by := range []admission.ActionID{"", a.Attempt.ID} {
		if got, err := f.l.ReplacedBlocks(by); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("replaced blocks of %q = %+v, %v; want %+v", by, got, err, want)
		}
	}
	if got, err := f.l.ReplacedBlocks(outside.Attempt.ID); err != nil || len(got) != 0 {
		t.Fatalf("blocks another action replaced = %+v, %v; want none", got, err)
	}
	f.reopen()
	f.tickAt(f.wall.Add(time.Hour))
	if got, err := f.l.ReplacedBlocks(""); err != nil || !reflect.DeepEqual(got, want[1:]) {
		t.Fatalf("replaced blocks after the first expired = %+v, %v; want %+v", got, err, want[1:])
	}
}

// A member that outlasts the range keeps its slot and its row, even by a
// nanosecond. One that ends with the range goes: the range holds the
// address for the member's whole lifetime.
func TestLongMemberNotReplaced(t *testing.T) {
	f := liveLedgerFixture(t)
	long := f.verifiedWith("198.51.100.1", admission.SeverityHigh, 3*time.Hour+time.Nanosecond)
	even := f.verifiedWith("198.51.100.2", admission.SeverityHigh, 3*time.Hour)
	_, a := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, 3*time.Hour)
	r, _ := f.effectOf(a)
	f.wantKept("member outlasting the range", long)
	if rec, _ := f.effectOf(long); !rec.Holds() {
		t.Fatalf("member outlasting the range %+v, want it held", rec)
	}
	f.wantReplaced("member ending with the range", even, r)
	if tally, err := f.l.EffectTally(); err != nil || tally != (admission.EffectTally{General: 3}) {
		t.Fatalf("tally %+v, %v; want the range and the longer member", tally, err)
	}
	if got, err := f.l.ReplacedBlocks(""); err != nil || !reflect.DeepEqual(got, []HeldEffect{f.heldOf(even, "198.51.100.2")}) {
		t.Fatalf("replaced blocks = %+v, %v", got, err)
	}
}

// Only a verified address block that still holds its slot is replaced. A
// pending reservation, an unknown outcome and a block already gone inside
// the range keep their records as they were.
func TestUnverifiedMemberNotReplaced(t *testing.T) {
	f := liveLedgerFixture(t)
	gone := f.verifiedWith("198.51.100.3", admission.SeverityHigh, time.Hour)
	asked := []HeldEffect{f.heldOf(gone, "198.51.100.3")}
	f.observeHeld(asked, false)
	if f.observeHeld(asked, false) != 1 {
		t.Fatal("the missed member was not marked gone")
	}
	before, _ := f.effectOf(gone)
	_, pending, _, err := f.l.Reserve(f.queuedWith("198.51.100.1", admission.SeverityHigh), admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	_, unknown, _, err := f.l.Reserve(f.queuedWith("198.51.100.2", admission.SeverityHigh), admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = f.l.Execute(unknown.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.l.Finish(unknown.Attempt.ID, admission.DispositionUnknown); err != nil {
		t.Fatal(err)
	}
	f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, 3*time.Hour)
	for what, a := range map[string]admission.AttemptRecord{"pending": pending, "unknown": unknown} {
		f.wantKept(what, a)
		if rec, _ := f.effectOf(a); !rec.Holds() {
			t.Fatalf("%s member %+v, want it held", what, rec)
		}
	}
	if after, _ := f.effectOf(gone); after != before {
		t.Fatalf("gone member %+v, want it unchanged from %+v", after, before)
	}
	if tally, err := f.l.EffectTally(); err != nil || tally != (admission.EffectTally{General: 4}) {
		t.Fatalf("tally %+v, %v; want the range and both unverified members", tally, err)
	}
	if got, err := f.l.ReplacedBlocks(""); err != nil || len(got) != 0 {
		t.Fatalf("replaced blocks = %+v, %v; want none", got, err)
	}
}

// A member whose expiry passed is not replaced even when a degraded
// reading has not swept its record yet: it holds nothing the range takes
// over.
func TestExpiredMemberNotReplaced(t *testing.T) {
	f := liveLedgerFixture(t)
	expired := f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
	_, id := f.rangeQueued("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh)
	_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(3*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	tick, err := f.l.Tick(admission.ClockReading{Wall: f.wall.Add(time.Hour + time.Minute), BootID: ledgerBoot, SinceBoot: f.since})
	if err != nil || !tick.Degraded {
		t.Fatalf("forward step: %+v %v", tick, err)
	}
	if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionApplied); err != nil {
		t.Fatal(err)
	}
	f.wantKept("expired member", expired)
	if rec, _ := f.effectOf(expired); !rec.Holds() {
		t.Fatalf("expired member %+v, want it left to the sweep", rec)
	}
}

// Replacing a member sets the replace feature in the same transaction, so
// an older build refuses the ledger instead of reading the replaced record
// as corrupt. A range that replaces nothing leaves it unset. The marked
// ledger reopens; a newer bit refuses it, and a replaced record without
// the bit, or naming anything but its range, is damage.
func TestAdmissionLedgerReplaceSetsFeature(t *testing.T) {
	f := liveLedgerFixture(t)
	f.verifiedRange("203.0.113.0/24", "203.0.113.7", admission.SeverityHigh, 3*time.Hour)
	if bits, _ := f.metaFeatures(); bits&featureRangeReplace != 0 {
		t.Fatalf("features %#x after a range that replaced nothing", bits)
	}
	member := f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
	outside := f.verifiedWith("192.0.2.20", admission.SeverityHigh, time.Hour)
	f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, 3*time.Hour)
	bits, _ := f.metaFeatures()
	if bits&featureRangeReplace == 0 {
		t.Fatalf("features %#x after a replaced member, want the replace bit", bits)
	}
	f.reopen()
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits|unknownLedgerFeature))
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != ErrAdmissionSchema {
		t.Fatalf("a newer feature bit: %v, want %v", err, ErrAdmissionSchema)
	}
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits&^featureRangeReplace))
	if _, err := OpenAdmissionLedger(f.db, f.reg); !isCorrupt(err) {
		t.Fatalf("a replaced record without the replace bit: %v, want a corrupt record", err)
	}
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits))
	rec, _ := f.effectOf(member)
	rec.ReplacedBy = outside.Attempt.ID
	key, _ := rec.Key()
	data, err := rec.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err = f.db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionEffectsBucket)).Put(key, data)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenAdmissionLedger(f.db, f.reg); !isCorrupt(err) {
		t.Fatalf("a record replaced by an address block: %v, want a corrupt record", err)
	}
}

func TestReplacementAuditSurvivesExpiry(t *testing.T) {
	f := liveLedgerFixture(t)
	first := f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
	second := f.verifiedWith("198.51.100.2", admission.SeverityHigh, 2*time.Hour)
	_, r := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, 2*time.Hour)
	f.ackAuditStates(first.Attempt.ID, admission.StateReserved, admission.StateExecuting, admission.StateVerified)
	f.ackAuditStates(second.Attempt.ID, admission.StateReserved, admission.StateExecuting, admission.StateVerified)
	f.ackAuditStates(r.Attempt.ID, admission.StateReserved, admission.StateExecuting)
	want := []admission.Target{f.target("198.51.100.1"), f.target("198.51.100.2")}
	for _, used := range []int{2, 0} {
		f.tickAt(f.wall.Add(time.Hour))
		f.reopen()
		rows := f.pendingAudit()
		if len(rows) != 1 || rows[0].Attempt.ID != r.Attempt.ID || !reflect.DeepEqual(rows[0].Replaced, want) {
			t.Fatalf("pending audit after expiry = %+v, want both members", rows)
		}
		if tally, err := f.l.EffectTally(); err != nil || tally != (admission.EffectTally{General: used}) {
			t.Fatalf("tally after expiry = %+v, %v, want %d", tally, err, used)
		}
	}
	f.ackAll()
	f.tickAt(f.wall.Add(time.Second))
	if records, _, _ := f.effectRecords(); len(records) != 0 {
		t.Fatalf("expired records after delivery = %+v", records)
	}
}

func TestReplacementAndOtherRemovalsReleaseOnce(t *testing.T) {
	for _, liftFirst := range []bool{false, true} {
		f := liveLedgerFixture(t)
		f.begin()
		const ip = "198.51.100.1"
		member := f.verifiedCentral(ip, "central")
		asked := []HeldEffect{f.heldOf(member, ip)}
		f.observeHeld(asked, false)
		lift := func() {
			t.Helper()
			if _, ok, err := f.l.LiftCentral(f.target(ip)); err != nil || ok != liftFirst {
				t.Fatalf("lift before range %t: got %t, %v", liftFirst, ok, err)
			}
		}
		if liftFirst {
			lift()
		}
		f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, 2*time.Hour)
		if !liftFirst {
			lift()
		}
		if f.observeHeld(asked, false) != 0 {
			t.Fatal("stale miss released the member again")
		}
		f.reopen()
		replaced, err := f.l.ReplacedBlocks("")
		if err != nil || (!liftFirst && !reflect.DeepEqual(replaced, asked)) || (liftFirst && len(replaced) != 0) {
			t.Fatalf("lift first %t: replacements %+v, %v", liftFirst, replaced, err)
		}
		if tally, err := f.l.EffectTally(); err != nil || tally != (admission.EffectTally{General: 2}) {
			t.Fatalf("remaining range = %+v, %v", tally, err)
		}
	}
}

func TestStartupRequiresValidReplacement(t *testing.T) {
	f := liveLedgerFixture(t)
	member := f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
	unrelated := f.verifiedWith("192.0.2.1", admission.SeverityHigh, time.Hour)
	f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, 2*time.Hour)
	rec, _ := f.effectOf(member)
	rec.ReplacedBy = unrelated.Attempt.ID
	key, _ := rec.Key()
	data, err := rec.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err = f.db.bolt.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte(admissionEffectsBucket)).Put(key, data) }); err != nil {
		t.Fatal(err)
	}
	for _, read := range []func(*DB, []string) ([]string, error){ReadUnprovenBlockActions, ReadSettledBlockActions} {
		if got, err := read(f.db, []string{string(member.Attempt.ID)}); !isCorrupt(err) || len(got) != 0 {
			t.Errorf("startup accepted an unrelated address as replacement: %v, %v", got, err)
		}
	}
}

// A range's attempt can retire while a member it replaced keeps its
// record. Startup then proves the link from the effect records alone, as
// the open-time proof does, and still refuses a link they contradict.
func TestStartupProvesReplacementWithoutRangeAttempt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		link   func(f *ledgerFixture, r, unrelated admission.AttemptRecord) admission.AttemptRecord
		proven bool
	}{
		{"range", func(_ *ledgerFixture, r, _ admission.AttemptRecord) admission.AttemptRecord { return r }, true},
		{"address", func(_ *ledgerFixture, _, unrelated admission.AttemptRecord) admission.AttemptRecord { return unrelated }, false},
		{"missing range record", func(f *ledgerFixture, r, _ admission.AttemptRecord) admission.AttemptRecord {
			rec, _ := f.effectOf(r)
			key, _ := rec.Key()
			if err := f.db.bolt.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte(admissionEffectsBucket)).Delete(key) }); err != nil {
				f.t.Fatal(err)
			}
			return r
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := liveLedgerFixture(t)
			member := f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
			unrelated := f.verifiedWith("192.0.2.1", admission.SeverityHigh, 2*time.Hour)
			_, r := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, 2*time.Hour)
			by := tc.link(f, r, unrelated)
			rec, _ := f.effectOf(member)
			rec.ReplacedBy = by.Attempt.ID
			key, _ := rec.Key()
			data, err := rec.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			// Retirement deletes a candidate's attempts.
			if err = f.db.bolt.Update(func(tx *bolt.Tx) error {
				if delErr := tx.Bucket([]byte(admissionAttemptsBucket)).Delete([]byte(by.Attempt.ID)); delErr != nil {
					return delErr
				}
				return tx.Bucket([]byte(admissionEffectsBucket)).Put(key, data)
			}); err != nil {
				t.Fatal(err)
			}
			ids := []string{string(member.Attempt.ID)}
			for _, read := range []func(*DB, []string) ([]string, error){ReadUnprovenBlockActions, ReadSettledBlockActions} {
				got, err := read(f.db, ids)
				if tc.proven && (err != nil || !reflect.DeepEqual(got, ids)) {
					t.Errorf("replaced member without its range's attempt: %v, %v; want %v", got, err, ids)
				}
				if !tc.proven && (!isCorrupt(err) || len(got) != 0) {
					t.Errorf("startup accepted a contradicted link: %v, %v", got, err)
				}
			}
			if _, replaced, err := ReadBlockSettlements(f.db, ids); tc.proven && (err != nil || !reflect.DeepEqual(replaced, ids)) {
				t.Errorf("replacements %v, %v; want %v", replaced, err, ids)
			}
		})
	}
}

func TestStartupRejectsContradictoryReplacementRecords(t *testing.T) {
	f := liveLedgerFixture(t)
	a := f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
	other := f.verifiedWith("198.51.100.2", admission.SeverityHigh, time.Hour)
	f.tickAt(f.wall.Add(time.Minute))
	_, by := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, 2*time.Hour)
	member, _ := f.effectOf(a)
	r, _ := f.effectOf(by)
	f.wantReplaced("member", a, r)
	f.wantReplaced("other", other, r)
	ids := []string{string(other.Attempt.ID), string(a.Attempt.ID)}
	prefix, err := admission.CanonicalPrefix("198.51.100.0/25", admission.Caps{})
	if err != nil {
		t.Fatal(err)
	}
	if got, replaced, err := ReadBlockSettlements(f.db, ids); err != nil || !reflect.DeepEqual(got, ids) || !reflect.DeepEqual(replaced, ids) {
		t.Fatalf("intact records: settled %v, replaced %v, %v, want %v", got, replaced, err, ids)
	}
	for _, tc := range []struct {
		name    string
		retired bool
		damage  func(*admission.EffectRecord, *admission.EffectRecord)
	}{
		{"earlier duplicate range", true, func(m, r *admission.EffectRecord) { r.ExpiresAt = m.ExpiresAt.Add(-time.Second) }},
		{"later duplicate range", true, func(_, r *admission.EffectRecord) { r.ExpiresAt = r.ExpiresAt.Add(time.Second) }},
		{"duplicate member", true, func(m, _ *admission.EffectRecord) { m.ExpiresAt = m.ExpiresAt.Add(time.Second) }},
		{"range gone before application", true, func(_, r *admission.EffectRecord) { r.Gone = r.Applied.Add(-time.Second) }},
		{"range gone in the future", true, func(_, r *admission.EffectRecord) { r.Gone = r.Applied.Add(time.Second) }},
		{"elapsed time reversed", true, func(m, r *admission.EffectRecord) { m.Elapsed = r.Elapsed + time.Second }},
		{"different covered address", true, func(m, _ *admission.EffectRecord) { m.Target = f.target("198.51.100.3") }},
		{"member applied before verification", true, func(m, _ *admission.EffectRecord) { m.Applied = m.Applied.Add(-time.Second) }},
		{"different covering prefix", false, func(_, r *admission.EffectRecord) { r.Target = prefix }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := f.copyDatabase()
			m, rr := member, r
			tc.damage(&m, &rr)
			if err := db.bolt.Update(func(tx *bolt.Tx) error {
				putEffectForTest(t, tx, m)
				putEffectForTest(t, tx, rr)
				if !rr.Holds() {
					return addEffectTally(tx, r, -1)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			// The owner retries removals on open. Check it before simulating
			// retirement so a missing attempt cannot mask the contradiction.
			if _, err := OpenAdmissionLedger(db, f.reg); !isCorrupt(err) {
				t.Errorf("owner open = %v, want a corrupt record", err)
			}
			if tc.retired {
				if err := db.bolt.Update(func(tx *bolt.Tx) error {
					return tx.Bucket([]byte(admissionAttemptsBucket)).Delete([]byte(r.Action))
				}); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := ReadUnprovenBlockActions(db, ids); !isCorrupt(err) || got != nil {
				t.Errorf("unproven = %v, %v, want no rows and a corrupt record", got, err)
			}
			if got, replaced, err := ReadBlockSettlements(db, ids); !isCorrupt(err) || got != nil || replaced != nil {
				t.Errorf("settled = %v, replaced = %v, %v, want no rows and a corrupt record", got, replaced, err)
			}
		})
	}
}

func TestStartupPreservesReplacementAfterRangeRemoval(t *testing.T) {
	f := liveLedgerFixture(t)
	a := f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
	prefix, by := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, time.Hour)
	f.tickAt(f.wall.Add(time.Minute))
	asked := []HeldEffect{{Action: by.Attempt.ID, Target: prefix, ExpiresAt: by.ExpiresAt}}
	f.observeHeld(asked, false)
	if f.observeHeld(asked, false) != 1 {
		t.Fatal("range removal not recorded")
	}
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionAttemptsBucket)).Delete([]byte(by.Attempt.ID))
	}); err != nil {
		t.Fatal(err)
	}
	ids := []string{string(a.Attempt.ID)}
	got, replaced, err := ReadBlockSettlements(f.db, ids)
	if err != nil || !reflect.DeepEqual(got, ids) || !reflect.DeepEqual(replaced, ids) {
		t.Fatalf("settled %v, replaced %v, %v, want %v", got, replaced, err, ids)
	}
}

func TestReplacementMustHaveBeenLive(t *testing.T) {
	f := liveLedgerFixture(t)
	member := f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
	_, r := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, 2*time.Hour)
	rec, _ := f.effectOf(member)
	rangeRec, _ := f.effectOf(r)
	for _, at := range []time.Time{rec.Applied.Add(-time.Second), rec.ExpiresAt} {
		rec.Gone, rangeRec.Applied = at, at
		if replacementsAgree(map[admission.ActionID]admission.EffectRecord{rec.Action: rec, rangeRec.Action: rangeRec}, rec.ExpiresAt) {
			t.Errorf("accepted replacement at %v outside [%v,%v)", at, rec.Applied, rec.ExpiresAt)
		}
	}
}

func TestStartupIdentifiesReplacementsAmongSettledRows(t *testing.T) {
	f := liveLedgerFixture(t)
	member := f.verifiedWith("198.51.100.1", admission.SeverityHigh, time.Hour)
	gone := f.verifiedWith("192.0.2.1", admission.SeverityHigh, time.Hour)
	asked := []HeldEffect{f.heldOf(gone, "192.0.2.1")}
	f.observeHeld(asked, false)
	f.observeHeld(asked, false)
	_, r := f.verifiedRange("198.51.100.0/24", "198.51.100.7", admission.SeverityHigh, 2*time.Hour)
	ids := []string{string(member.Attempt.ID), string(gone.Attempt.ID), string(r.Attempt.ID)}
	got, replaced, err := ReadBlockSettlements(f.db, ids)
	if err != nil || !reflect.DeepEqual(got, ids[:2]) || !reflect.DeepEqual(replaced, ids[:1]) {
		t.Fatalf("settled %v, replaced %v, %v", got, replaced, err)
	}
}
