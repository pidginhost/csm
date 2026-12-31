package store

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

var nanoStamp = regexp.MustCompile(`\d{19}`)

// clockResetFixture is a live ledger holding every kind of record with a
// time in it: held, running, unknown, failed, evicted and gone blocks,
// strikes, a counted range, waiting and quiet notices, pending audit rows,
// queued work and reputation evidence.
func clockResetFixture(t *testing.T) *ledgerFixture {
	t.Helper()
	f := liveLedgerFixture(t)
	f.longPolicyOn()
	f.l.SetNetblockPolicy(netblockOn(8))
	for _, addr := range []string{"192.0.2.20", "192.0.2.21"} {
		f.verifiedWith(addr, admission.SeverityHigh, 90*time.Minute)
	}
	f.ackAll()
	f.begin()
	attack := f.arrive(f.arrival(evidenceSpec{target: "192.0.2.30", cursor: "offset=1"}))[0]
	f.finishArrival(attack.Candidate, f.wall.Add(5*time.Hour), admission.DispositionApplied)
	if e, ok := f.episodeAt("192.0.2.30"); !ok || e.Verified.IsZero() {
		t.Fatalf("verified episode = %+v, %v", e, ok)
	}
	f.ackAll()
	gone := f.verifiedWith("192.0.2.22", admission.SeverityWarning, 3*time.Hour)
	f.observeHeld([]HeldEffect{f.heldOf(gone, "192.0.2.22")}, false)
	if n := f.observeHeld([]HeldEffect{f.heldOf(gone, "192.0.2.22")}, false); n != 1 {
		t.Fatalf("marked %d blocks gone, want 1", n)
	}
	f.reservedAt("192.0.2.23", f.wall.Add(time.Hour))
	unknown := f.reservedAt("192.0.2.24", f.wall.Add(time.Hour))
	failed := f.reservedAt("192.0.2.25", f.wall.Add(time.Hour))
	var err error
	for id, d := range map[admission.ActionID]admission.Disposition{unknown.Attempt.ID: admission.DispositionUnknown, failed.Attempt.ID: admission.DispositionFailed} {
		if _, _, _, err = f.l.Execute(id); err != nil {
			t.Fatal(err)
		}
		if _, _, err = f.l.Finish(id, d); err != nil {
			t.Fatal(err)
		}
	}
	victim := f.verifiedWith("192.0.2.26", admission.SeverityWarning, time.Hour)
	// Six general slots, all held.
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 8})
	evictor := f.evicting("192.0.2.27", victim)
	if _, _, _, err = f.l.Execute(evictor.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	f.queuedWith("192.0.2.28", admission.SeverityHigh)
	f.published(evidenceSpec{producer: f.rep, check: "reputation", target: "192.0.2.29", cursor: "pass=1"})
	notices, err := f.l.PendingNotices()
	if err != nil || len(notices) == 0 {
		t.Fatalf("pending notices = %d, %v", len(notices), err)
	}
	first := notices[0]
	if err = f.l.AckNotices([]admission.NoticeAck{{Key: first.Key, First: first.First, Count: first.Count}}); err != nil {
		t.Fatal(err)
	}
	return f
}

// everyRow reads every admission bucket, including those snapshot leaves out.
func (f *ledgerFixture) everyRow() map[string]string {
	f.t.Helper()
	out := map[string]string{}
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, b *bolt.Bucket) error {
			if !strings.HasPrefix(string(name), "adm:") {
				return nil
			}
			return b.ForEach(func(k, v []byte) error {
				out[string(name)+":"+string(k)] = string(v)
				return nil
			})
		})
	}); err != nil {
		f.t.Fatal(err)
	}
	return out
}

// datedNear lists the rows holding a time within 100 days of at.
func (f *ledgerFixture) datedNear(at time.Time) map[string]bool {
	f.t.Helper()
	out := map[string]bool{}
	for key, value := range f.everyRow() {
		for _, m := range nanoStamp.FindAllString(key+" "+value, -1) {
			if n, err := strconv.ParseInt(m, 10, 64); err == nil && time.Unix(0, n).Sub(at).Abs() < 100*24*time.Hour {
				out[key] = true
			}
		}
	}
	return out
}

// setBack stops f's ledger, moves its clock back by d as the operator's
// command does and opens it again at the corrected time.
func (f *ledgerFixture) setBack(d time.Duration) {
	f.t.Helper()
	r := admission.ClockReading{Wall: f.wall.Add(-d), BootID: ledgerBoot, SinceBoot: f.since}
	if err := SetAdmissionClockBack(f.db, r); err != nil {
		f.t.Fatal(err)
	}
	f.wall = r.Wall
	var err error
	if f.l, err = OpenAdmissionLedger(f.db, f.reg); err != nil {
		f.t.Fatal(err)
	}
}

// Setting the clock back moves every recorded time, so no record is left
// dated on the clock that was wrong.
func TestAdmissionClockSetBackMovesEveryTime(t *testing.T) {
	f := clockResetFixture(t)
	from := f.wall
	if n := len(f.datedNear(from)); n < 40 {
		t.Fatalf("the fixture dates only %d records", n)
	}
	f.setBack(3 * 365 * 24 * time.Hour)
	for key := range f.datedNear(from) {
		t.Errorf("still dated on the wrong clock: %q", key)
	}
	if r, ok := f.longRecord("192.0.2.20"); !ok || r.WindowStart.After(f.wall) {
		t.Errorf("long-block record = %+v, %v", r, ok)
	}
	if r, ok := f.netblockRecord("192.0.2.0/24"); !ok || len(r.Members) == 0 || r.Members[0].Verified.After(f.wall) {
		t.Errorf("source range record = %+v, %v", r, ok)
	}
	if tick := f.tickAt(f.wall.Add(time.Second)); tick.Degraded {
		t.Fatalf("the first tick after the reset is degraded: %+v", tick)
	}
}

// The times only some records carry move too: a drained attempt, a linked
// block's end, a second episode, a long block's end and an answered range.
func TestAdmissionClockSetBackMovesRareTimes(t *testing.T) {
	f := liveLedgerFixture(t)
	f.l.SetOccupants(&admission.SetOccupancy{Limit: 50})
	f.l.SetNetblockPolicy(netblockOn(8))
	_, drained := f.admitted(7 * 24 * time.Hour)
	if _, _, _, err := f.l.Execute(drained.Attempt.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.l.Finish(drained.Attempt.ID, admission.DispositionUnknown); err != nil {
		t.Fatal(err)
	}
	f.ackAll()
	f.tickAt(f.wall.Add(25 * time.Hour))
	f.ackAll()
	if _, a, _, err := f.l.RetireDrained(drained.Attempt.ID, 24*time.Hour); err != nil || a.Drained.IsZero() {
		t.Fatalf("drained = %+v, %v", a, err)
	}
	f.begin()
	first := f.arrive(f.arrival(evidenceSpec{target: "192.0.2.31", cursor: "offset=1"}))[0]
	f.finishArrival(first.Candidate, f.wall.Add(20*time.Minute), admission.DispositionApplied)
	f.ackAll()
	// A degraded reading holds the episode past its end, so a report then
	// is the last of it.
	f.wall, f.since = f.wall.Add(25*time.Minute), f.since+25*time.Minute-2*time.Second
	if tick, err := f.l.Tick(admission.ClockReading{Wall: f.wall, BootID: ledgerBoot, SinceBoot: f.since}); err != nil || !tick.Degraded {
		t.Fatalf("tick = %+v, %v", tick, err)
	}
	f.arrive(f.arrival(evidenceSpec{target: "192.0.2.31", cursor: "while-held"}))
	f.tickAt(f.wall.Add(time.Minute))
	f.arrive(f.arrival(evidenceSpec{target: "192.0.2.31", cursor: "offset=2"}))
	if e, ok := f.episodeAt("192.0.2.31"); !ok || e.Previous.IsZero() || e.PriorLast.IsZero() {
		t.Fatalf("second episode = %+v, %v", e, ok)
	}
	linked := f.queuedWith("192.0.2.32", admission.SeverityHigh)
	if _, err := f.l.TerminateExisting(linked, testLink("act_", f.wall.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	long := oneStrike(f.wall.Add(-time.Hour))
	long.LongEnd = f.wall.Add(48 * time.Hour)
	f.putLongs(longRow{addr: "192.0.2.33", r: long})
	f.verifiedWith("192.0.2.34", admission.SeverityHigh, time.Hour)
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		q, err := f.l.openQueue(tx, f.wall)
		if err != nil {
			return err
		}
		p := netip.MustParsePrefix("192.0.2.0/24")
		r, found := loadNetblock(tx, p)
		if !found {
			t.Fatal("no source range record")
		}
		r.Answered = f.wall.Add(-2 * time.Hour)
		return q.putNetblock(p, r)
	}); err != nil {
		t.Fatal(err)
	}
	from := f.wall
	f.setBack(3 * 365 * 24 * time.Hour)
	for key := range f.datedNear(from) {
		t.Errorf("still dated on the wrong clock: %q", key)
	}
}

// Setting the clock back gains nothing: beside a ledger whose clock was
// never wrong, budget, charges, held slots, histories and episodes read the
// same at every later moment, however often the clock is set back.
func TestAdmissionClockSetBackKeepsBudgetsAndBlocks(t *testing.T) {
	const back = 400 * 24 * time.Hour
	want, got := clockResetFixture(t), clockResetFixture(t)
	got.setBack(back / 2)
	got.setBack(back / 2)
	reopened, err := OpenAdmissionLedger(want.db, want.reg)
	if err != nil {
		t.Fatal(err)
	}
	want.l = reopened
	compare := func(when string) {
		t.Helper()
		if w, g := want.ceilingState(), got.ceilingState(); w != g {
			t.Fatalf("%s: ceiling = %+v, want %+v", when, g, w)
		}
		if w, g := len(want.charges()), len(got.charges()); w != g {
			t.Fatalf("%s: %d charges, want %d", when, g, w)
		}
		wantHeld, err := want.l.HeldEffects(100)
		if err != nil {
			t.Fatal(err)
		}
		gotHeld, err := got.l.HeldEffects(100)
		if err != nil || len(wantHeld) != len(gotHeld) {
			t.Fatalf("%s: held %d, %v; want %d", when, len(gotHeld), err, len(wantHeld))
		}
		for i := range wantHeld {
			// An episode's IDs are drawn at random.
			wantHeld[i].Action, gotHeld[i].Action = "", ""
			wantHeld[i].ExpiresAt = wantHeld[i].ExpiresAt.Add(-back)
		}
		if !reflect.DeepEqual(wantHeld, gotHeld) {
			t.Fatalf("%s: held = %+v, want %+v", when, gotHeld, wantHeld)
		}
		for _, addr := range []string{"192.0.2.20", "192.0.2.24", "192.0.2.30"} {
			w, wantOK := want.episodeAt(addr)
			g, gotOK := got.episodeAt(addr)
			if wantOK != gotOK || w.EndElapsed != g.EndElapsed || (!w.Verified.IsZero() && !w.Verified.Add(-back).Equal(g.Verified)) {
				t.Fatalf("%s: episode of %s = %+v (%v), want %+v (%v)", when, addr, g, gotOK, w, wantOK)
			}
		}
		if w, g := want.l.Status(), got.l.Status(); !reflect.DeepEqual(w.Storage.General, g.Storage.General) || !reflect.DeepEqual(w.Outcomes, g.Outcomes) || !reflect.DeepEqual(w.Queue.Occupancy, g.Queue.Occupancy) {
			t.Fatalf("%s: status = %+v, want %+v", when, g, w)
		}
	}
	want.tickAt(want.wall.Add(time.Second))
	got.tickAt(got.wall.Add(time.Second))
	compare("at the reset")
	for _, step := range []time.Duration{30 * time.Minute, 29 * time.Minute, 2 * time.Minute, time.Hour, 3 * time.Hour, 31 * 24 * time.Hour} {
		want.tickAt(want.wall.Add(step))
		got.tickAt(got.wall.Add(step))
		compare("after " + step.String())
	}
}

// Only a clock behind its mark is set back, and a refusal or a failure
// changes nothing.
func TestAdmissionClockSetBackRefusals(t *testing.T) {
	f := clockResetFixture(t)
	before := f.snapshot()
	for name, r := range map[string]admission.ClockReading{
		"not behind": {Wall: f.wall, BootID: ledgerBoot, SinceBoot: f.since},
		"no wall":    {BootID: ledgerBoot, SinceBoot: f.since},
	} {
		if err := SetAdmissionClockBack(f.db, r); err == nil {
			t.Errorf("%s: the clock was set back", name)
		}
	}
	back := admission.ClockReading{Wall: f.wall.Add(-time.Hour), BootID: ledgerBoot, SinceBoot: f.since}
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionHistoryBucket)).Put([]byte("damaged"), []byte("{}"))
	}); err != nil {
		t.Fatal(err)
	}
	damaged := f.snapshot()
	if err := SetAdmissionClockBack(f.db, back); !isCorrupt(err) {
		t.Errorf("a damaged ledger: %v", err)
	}
	if !reflect.DeepEqual(damaged, f.snapshot()) || len(damaged) != len(before)+1 {
		t.Error("a refused reset changed the ledger")
	}
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err = SetAdmissionClockBack(db, back); err == nil || errors.Is(err, admission.ErrCorruptRecord) {
		t.Errorf("a database without a ledger: %v", err)
	}
}

// ledgerTimes lists the times of every candidate and attempt by record.
func (f *ledgerFixture) ledgerTimes() map[string][]time.Time {
	f.t.Helper()
	out := map[string][]time.Time{}
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		if err := tx.Bucket([]byte(admissionCandidatesBucket)).ForEach(func(k, v []byte) error {
			c, err := admission.UnmarshalCandidate(v)
			out["candidate "+string(k)] = []time.Time{c.FirstQueued, c.AgeOut, c.ExpiresAt, c.NotBefore, c.Link.ExpiresAt}
			return err
		}); err != nil {
			return err
		}
		return tx.Bucket([]byte(admissionAttemptsBucket)).ForEach(func(k, v []byte) error {
			a, err := admission.UnmarshalAttempt(v)
			out["attempt "+string(k)] = []time.Time{a.Reserved, a.Finished, a.ExpiresAt, a.Drained}
			return err
		})
	}); err != nil {
		f.t.Fatal(err)
	}
	return out
}

// A clock that ran ahead by more than the age of the epoch leaves records
// from before the jump that cannot move back the whole way. They move together
// as far as they can, so each keeps the order and spacing of its times.
func TestAdmissionClockSetBackFromFarAhead(t *testing.T) {
	for _, years := range []int{20, 57, 60, 73, 100} {
		for _, reboot := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d years, reboot %v", years, reboot), func(t *testing.T) {
				f := clockResetFixture(t)
				right := f.wall.Add(10 * time.Minute)
				before := f.ledgerTimes()
				if len(before) < 10 {
					t.Fatalf("the fixture has only %d dated records", len(before))
				}
				r := admission.ClockReading{Wall: f.wall.AddDate(years, 0, 0), BootID: ledgerBoot, SinceBoot: f.since + time.Second}
				if reboot {
					r.BootID, r.SinceBoot = "7a6b5c4d-3e2f-4a1b-9c8d-7e6f5a4b3c2d", time.Minute
				}
				if _, err := f.l.Tick(r); err != nil {
					t.Fatal(err)
				}
				r.Wall, r.SinceBoot = right, r.SinceBoot+10*time.Minute
				if err := SetAdmissionClockBack(f.db, r); err != nil {
					t.Fatal(err)
				}
				var err error
				if f.l, err = OpenAdmissionLedger(f.db, f.reg); err != nil {
					t.Fatal(err)
				}
				if tick, err := f.l.Tick(admission.ClockReading{Wall: right.Add(time.Second), BootID: r.BootID, SinceBoot: r.SinceBoot + time.Second}); err != nil || tick.Degraded {
					t.Fatalf("the first tick after the reset = %+v, %v", tick, err)
				}
				var by time.Duration
				for id, times := range f.ledgerTimes() {
					for i, at := range times {
						old := before[id][i]
						if at.IsZero() != old.IsZero() {
							t.Fatalf("%s: time %d went from %v to %v", id, i, old, at)
						}
						if at.IsZero() {
							continue
						}
						if by == 0 {
							by = old.Sub(at)
						}
						if at.Before(time.Unix(0, 1)) || old.Sub(at) != by {
							t.Fatalf("%s: time %d moved from %v to %v, others by %v", id, i, old, at, by)
						}
					}
				}
				if by <= 0 {
					t.Fatal("no record from before the jump moved")
				}
			})
		}
	}
}

func TestAdmissionClockSetBackRejectsIncompleteLedger(t *testing.T) {
	for _, name := range []string{admissionReportsBucket, admissionHistoryBucket, "adm:unexpected"} {
		t.Run(name, func(t *testing.T) {
			f := liveLedgerFixture(t)
			if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
				if name == "adm:unexpected" {
					_, err := tx.CreateBucket([]byte(name))
					return err
				}
				return tx.DeleteBucket([]byte(name))
			}); err != nil {
				t.Fatal(err)
			}
			before := f.everyRow()
			err := SetAdmissionClockBack(f.db, admission.ClockReading{Wall: f.wall.Add(-time.Hour), BootID: ledgerBoot, SinceBoot: f.since})
			if !errors.Is(err, admission.ErrCorruptRecord) || !reflect.DeepEqual(before, f.everyRow()) {
				t.Fatalf("reset with an invalid bucket layout = %v, want refusal without changes", err)
			}
		})
	}
}

// The switch to the firewall database reads the ledger's clock at most. No
// budget, charge, failure pause or clock in it may change.
func TestFirewallSwitchLeavesTheLedgerAlone(t *testing.T) {
	f := clockResetFixture(t)
	before, path := f.everyRow(), filepath.Dir(f.db.Path())
	if err := f.db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(f.db.Path())
	if err != nil {
		t.Fatal(err)
	}
	h := settleHost{path: path, dir: filepath.Join(path, "firewall")}
	if err = os.Mkdir(h.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	h.putState(t, "no stamp")
	h.putClock(t, 1, false)
	h.olderMarker(t)
	asked := false
	d, settled, err := OpenFirewall(path, func() (time.Time, error) {
		asked = true
		_, at, readErr := readLedgerPosition(f.db.Path(), true)
		return at, readErr
	})
	if err != nil || !asked || !settled.Imported || len(before) == 0 {
		t.Fatalf("switch = %+v, %v; read the clock: %t; %d ledger rows", settled, err, asked, len(before))
	}
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	if after, readErr := os.ReadFile(f.db.Path()); readErr != nil || !bytes.Equal(after, raw) {
		t.Fatalf("the ledger's file changed: %v", readErr)
	}
}
