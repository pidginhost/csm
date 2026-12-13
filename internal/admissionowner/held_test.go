package admissionowner

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
)

// verifiedOwner is a live owner with one verified block at addr, its
// engine and its clock.
func verifiedOwner(t *testing.T, addr string) (*Owner, *fakeBlocks, *ownerFixture, *fakeMono, admission.AttemptRecord) {
	t.Helper()
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	mono := heldMono(t, o)
	id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, addr)
	turn(t, o)
	c := candidate(t, o, id)
	if c.State != admission.StateVerified {
		t.Fatalf("candidate = %+v, want a verified block", c)
	}
	return o, blocks, f, mono, attemptOf(t, o, c)
}

// later moves both clocks one held check on and runs a turn.
func later(t *testing.T, o *Owner, f *ownerFixture, mono *fakeMono) {
	t.Helper()
	mono.advance(heldEvery)
	f.host.advance(heldEvery)
	turn(t, o)
}

// A live owner asks the firewall, at most once a minute and only while
// the ledger counts a verified block, whether each is still held, and
// wakes for the next check. The second consecutive miss marks the block
// gone, which frees its slot; a gone block is not asked about again.
func TestOwnerMarksARemovedBlockGone(t *testing.T) {
	o, blocks, f, mono, a := verifiedOwner(t, "192.0.2.10")
	if calls := blocks.heldCalls(); len(calls) != 1 {
		t.Fatalf("first verified block did not start its checks: %+v", calls)
	}
	turn(t, o)
	turn(t, o)
	want := []firewall.BlockAction{{Action: string(a.Attempt.ID), IP: "192.0.2.10"}}
	if calls := blocks.heldCalls(); len(calls) != 1 || !reflect.DeepEqual(calls[0], want) {
		t.Fatalf("held checks = %+v, want one for %+v", calls, want)
	}
	if err := o.do(func() error {
		if by := mono.read().Add(heldEvery); o.wakeAt.IsZero() || o.wakeAt.After(by) {
			t.Errorf("turn wakes at %v, want by the next held check at %v", o.wakeAt, by)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if st := ledgerStatus(t, o); st.Effects.General != 1 {
		t.Fatalf("effects before the removal = %+v", st.Effects)
	}
	blocks.set(func(b *fakeBlocks) { b.removed["192.0.2.10"] = true })
	later(t, o, f, mono)
	if st := ledgerStatus(t, o); st.Effects.General != 1 {
		t.Fatalf("one miss freed the slot: %+v", st.Effects)
	}
	later(t, o, f, mono)
	if st := ledgerStatus(t, o); st.Effects.General != 0 || st.Effects.Error != "" {
		t.Fatalf("effects after two misses = %+v, want the slot free", st.Effects)
	}
	later(t, o, f, mono)
	if calls := blocks.heldCalls(); len(calls) != 3 {
		t.Fatalf("held checks = %d, want none about a gone block", len(calls))
	}
}

// A failed or short answer marks nothing and counts as no miss; the next
// check comes a minute later.
func TestOwnerHeldCheckFaultsMarkNothing(t *testing.T) {
	o, blocks, f, mono, _ := verifiedOwner(t, "192.0.2.11")
	blocks.set(func(b *fakeBlocks) {
		b.removed["192.0.2.11"] = true
		b.heldErr = errors.New("held check unavailable")
	})
	turn(t, o)
	turn(t, o)
	later(t, o, f, mono)
	blocks.set(func(b *fakeBlocks) { b.heldErr, b.heldShort = nil, true })
	later(t, o, f, mono)
	later(t, o, f, mono)
	if calls := blocks.heldCalls(); len(calls) != 4 {
		t.Fatalf("held checks = %d, want one a minute", len(calls))
	}
	if st := ledgerStatus(t, o); st.Effects.General != 1 {
		t.Fatalf("faulty answers freed the slot: %+v", st.Effects)
	}
	blocks.set(func(b *fakeBlocks) { b.heldShort = false })
	later(t, o, f, mono)
	later(t, o, f, mono)
	if st := ledgerStatus(t, o); st.Effects.General != 0 {
		t.Fatalf("two good misses after faults = %+v, want the slot free", st.Effects)
	}
}

// A valid first miss survives engine failures and short answers. Neither
// failure escapes the turn, starts a miss or changes its timestamp.
func TestOwnerHeldCheckFaultBetweenMisses(t *testing.T) {
	o, blocks, f, mono, _ := verifiedOwner(t, "192.0.2.10")
	blocks.set(func(b *fakeBlocks) { b.removed["192.0.2.10"] = true })
	later(t, o, f, mono)
	blocks.set(func(b *fakeBlocks) { b.heldErr = errors.New("held unavailable") })
	later(t, o, f, mono)
	blocks.set(func(b *fakeBlocks) { b.heldErr, b.heldShort = nil, true })
	later(t, o, f, mono)
	if st := ledgerStatus(t, o); st.Effects.General != 1 {
		t.Fatalf("fault between misses freed the slot: %+v", st.Effects)
	}
	blocks.set(func(b *fakeBlocks) { b.heldShort = false })
	later(t, o, f, mono)
	if st := ledgerStatus(t, o); st.Effects.General != 0 {
		t.Fatalf("fault lost the first miss: %+v", st.Effects)
	}
}

// Monotonic time spaces checks even across wall jumps. Retirement's own
// retry/backoff must neither erase nor postpone the held check's wake.
func TestOwnerHeldCheckKeepsItsOwnWake(t *testing.T) {
	o, blocks, f, mono, _ := verifiedOwner(t, "192.0.2.10")
	turn(t, o)
	due := mono.read().Add(heldEvery)
	f.host.advance(2 * time.Hour)
	turn(t, o)
	if len(blocks.heldCalls()) != 1 {
		t.Fatal("wall time advanced the held check")
	}
	if err := o.do(func() error {
		o.retireNext = time.Time{}
		o.retireAt = due.Add(time.Hour)
		o.wakeAt = time.Time{}
		if err := o.turn(); err != nil {
			return err
		}
		if o.wakeAt.IsZero() || o.wakeAt.After(due) {
			t.Errorf("retirement postponed held wake: %v, want by %v", o.wakeAt, due)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	mono.advance(heldEvery - time.Nanosecond)
	turn(t, o)
	if len(blocks.heldCalls()) != 1 {
		t.Fatal("checked before the monotonic deadline")
	}
	mono.advance(time.Nanosecond)
	turn(t, o)
	if len(blocks.heldCalls()) != 2 {
		t.Fatal("did not check at the monotonic deadline")
	}
}

// The same gate as retirement governs checks of an existing live ledger;
// invalid policy never reaches the engine or frees a slot.
func TestOwnerHeldCheckRequiresRetirementPermission(t *testing.T) {
	o, blocks, _, _, _ := verifiedOwner(t, "192.0.2.10")
	before := len(blocks.heldCalls())
	if err := o.do(func() error {
		o.heldAt = time.Time{}
		o.policyErr = errors.New("policy unavailable")
		if err := o.observeHeld(); err != nil {
			return err
		}
		if !o.heldAt.IsZero() {
			t.Error("a refused check set a deadline")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(blocks.heldCalls()) != before || ledgerStatus(t, o).Effects.General != 1 {
		t.Fatal("a refused policy checked or freed a held block")
	}
}

// Shipped preview and forecast modes have no live effects and perform no
// held checks or schema raise. The production execution gate stays false.
func TestOwnerHeldCheckDoesNotChangeNonLiveModes(t *testing.T) {
	for _, mode := range []string{"preview", "forecast"} {
		t.Run(mode, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			opts := previewOptions(f)
			if mode == "forecast" {
				opts = executeOptions(f, blocks)
				policy := livePolicy(opts)()
				policy.DryRun = true
				opts.Policy = func() ExecutionPolicy { return policy }
			}
			o := f.start(opts)
			mono := heldMono(t, o)
			queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
			turn(t, o)
			later(t, o, f, mono)
			later(t, o, f, mono)
			if len(blocks.heldCalls()) != 0 {
				t.Fatal("non-live mode reached the held check")
			}
			if err := o.do(func() error {
				if o.ledger.LiveStarted() || !o.heldAt.IsZero() {
					t.Error("non-live mode acquired live state or a held deadline")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A temporarily missing engine cannot lose an earlier miss or leave an
// expired deadline that spins turns. Reappearance waits for the same rate.
func TestOwnerHeldCheckMissingEngineKeepsRetry(t *testing.T) {
	o, blocks, f, mono, _ := verifiedOwner(t, "192.0.2.10")
	blocks.set(func(b *fakeBlocks) { b.removed["192.0.2.10"] = true })
	later(t, o, f, mono)
	mono.advance(heldEvery)
	if err := o.do(func() error {
		get := o.opts.Blocks
		o.opts.Blocks = func() BlockEngine { return nil }
		err := o.observeHeld()
		o.opts.Blocks = get
		if !o.heldAt.Equal(mono.read().Add(heldEvery)) {
			t.Errorf("missing engine lost retry: %v", o.heldAt)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	if len(blocks.heldCalls()) != 2 || ledgerStatus(t, o).Effects.General != 1 {
		t.Fatal("engine reappearance bypassed the wait")
	}
	later(t, o, f, mono)
	if ledgerStatus(t, o).Effects.General != 0 {
		t.Fatal("missing engine lost the first miss")
	}
}

// A block marked gone may leave its firewall row behind (an element lost
// outside CSM). The owner retires that row as it retires an evicted
// victim's, before the turn ends, so a firewall reload cannot restore what
// the ledger no longer counts while the idle owner waits for its next check.
func TestOwnerRetiresTheRowOfAGoneBlock(t *testing.T) {
	o, blocks, f, mono, a := verifiedOwner(t, "192.0.2.10")
	blocks.set(func(b *fakeBlocks) { b.removed["192.0.2.10"] = true })
	later(t, o, f, mono)
	later(t, o, f, mono)
	if st := ledgerStatus(t, o); st.Effects.General != 0 {
		t.Fatalf("effects after two misses = %+v", st.Effects)
	}
	want := firewall.BlockAction{Action: string(a.Attempt.ID), IP: "192.0.2.10"}
	if calls := blocks.retireCalls(); !reflect.DeepEqual(calls, [][]firewall.BlockAction{{want}}) {
		t.Fatalf("gone block's row was not retired in the marking turn: %+v", calls)
	}
	blocks.set(func(b *fakeBlocks) {
		if !reflect.DeepEqual(b.marked, [][]string{{want.Action}}) {
			t.Errorf("gone block's row was not marked unverified: %+v", b.marked)
		}
	})
	if err := o.do(func() error {
		if len(o.evicted) != 0 {
			t.Errorf("cleanup kept %+v after the row was clear", o.evicted)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Cleanup failure must neither fail the marking turn nor leave the row
// waiting for the next held check. An idle schedule retries the same row.
func TestOwnerGoneCleanupRetriesWithoutAnotherHeldCheck(t *testing.T) {
	for _, mode := range []string{"mark", "retire", "short", "present"} {
		t.Run(mode, func(t *testing.T) {
			o, blocks, f, mono, a := verifiedOwner(t, "192.0.2.10")
			blocks.set(func(b *fakeBlocks) { b.removed["192.0.2.10"] = true })
			later(t, o, f, mono)
			fault := errors.New("cleanup unavailable")
			blocks.set(func(b *fakeBlocks) {
				switch mode {
				case "mark":
					b.markErr = errors.Join(firewall.ErrBlockBatchState, fault)
				case "retire":
					b.retireErr = fault
				case "short":
					b.retireShort = true
				case "present":
					b.present["192.0.2.10"] = true
				}
			})
			mono.advance(heldEvery)
			f.host.advance(heldEvery)
			if err := o.do(func() error { o.schedule(); return o.scheduleErr }); err != nil {
				t.Fatal(err)
			}
			want := firewall.BlockAction{Action: string(a.Attempt.ID), IP: "192.0.2.10"}
			blocks.set(func(b *fakeBlocks) {
				if !reflect.DeepEqual(b.marked, [][]string{{want.Action}}) {
					t.Errorf("marking turn did not attempt cleanup: %+v", b.marked)
				}
			})
			wantRetires := 1
			if mode == "mark" {
				wantRetires = 0
			}
			if calls := blocks.retireCalls(); len(calls) != wantRetires {
				t.Errorf("cleanup attempted %d retirements, want %d", len(calls), wantRetires)
			}
			if st := ledgerStatus(t, o); st.Effects.General != 0 {
				t.Fatalf("cleanup fault prevented the gone mark: %+v", st.Effects)
			}
			if err := o.do(func() error {
				if !reflect.DeepEqual(o.evicted, []firewall.BlockAction{want}) {
					t.Errorf("cleanup fault lost the row: %+v", o.evicted)
				}
				if by := mono.read().Add(defaultScheduleEvery); o.wakeAt.IsZero() || o.wakeAt.After(by) {
					t.Errorf("cleanup wake = %v, want by %v", o.wakeAt, by)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			blocks.set(func(b *fakeBlocks) {
				b.markErr, b.retireErr, b.retireShort = nil, nil, false
				b.present["192.0.2.10"] = false
			})
			mono.advance(defaultScheduleEvery)
			f.host.advance(defaultScheduleEvery)
			if err := o.do(func() error {
				o.schedule()
				if len(o.evicted) != 0 || o.scheduleErr != nil || o.evictedErr != nil {
					t.Errorf("idle cleanup failed: rows %+v, turn %v, cleanup %v", o.evicted, o.scheduleErr, o.evictedErr)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			calls := blocks.retireCalls()
			if len(calls) == 0 || !reflect.DeepEqual(calls[len(calls)-1], []firewall.BlockAction{want}) {
				t.Fatalf("idle schedule did not retire the gone row: %+v", calls)
			}
			if calls := blocks.heldCalls(); len(calls) != 3 {
				t.Fatalf("cleanup bypassed the held cadence: %+v", calls)
			}
		})
	}
}

// exemptRange starts a live owner whose collateral lookup covers prefix
// once the returned switch is on, and verifies a range block of prefix.
func exemptRange(t *testing.T, prefix string) (*Owner, *fakeBlocks, *ownerFixture, *fakeMono, *atomic.Bool, firewall.BlockAction) {
	t.Helper()
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	opts := executeOptions(f, blocks)
	caps := admission.Caps{IPv6: true}
	opts.Caps = func() admission.Caps { return caps }
	target, err := admission.CanonicalPrefix(prefix, caps)
	if err != nil {
		t.Fatal(err)
	}
	exempt := new(atomic.Bool)
	opts.Collateral = func(prefix netip.Prefix) (string, bool) {
		return "dos_exempt_range", exempt.Load() && prefix == target.Prefix()
	}
	o := f.start(opts)
	mono := heldMono(t, o)
	id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, target.Prefix().Addr().Next().String(), admission.KindBlockSubnet, target)
	turn(t, o)
	c := candidate(t, o, id)
	if c.State != admission.StateVerified {
		t.Fatalf("range = %+v, want verified", c)
	}
	return o, blocks, f, mono, exempt, firewall.BlockAction{Action: string(attemptOf(t, o, c).Attempt.ID), Net: target.Prefix()}
}

// A verified range that an exempt list comes to cover, as when the
// verified bot or DoS-exempt list grows, is lifted by its prefix with the
// exempt reason once a held check finds it still held. The next two checks
// find it gone and free both slots. The address it replaced is not blocked
// again, a range no list covers stays, and so does an address block: only
// a range is judged for what it would cut off.
func TestOwnerLiftsRangeCoveredByExemptList(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	opts := executeOptions(f, blocks)
	covered := testPrefix(t)
	other, err := admission.CanonicalPrefix("203.0.113.0/24", admission.Caps{})
	if err != nil {
		t.Fatal(err)
	}
	var exempt atomic.Bool
	opts.Collateral = func(prefix netip.Prefix) (string, bool) {
		// The checks lookup counts an unreadable prefix as covered.
		return "verified_bot_range", exempt.Load() && (prefix == covered.Prefix() || !prefix.IsValid())
	}
	o := f.start(opts)
	mono := heldMono(t, o)
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	turn(t, o)
	mono.advance(batchEvery)
	f.host.advance(batchEvery)
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "198.51.100.1")
	turn(t, o)
	for i, r := range []admission.Target{covered, other} {
		mono.advance(batchEvery)
		f.host.advance(batchEvery)
		queuedTarget(t, o, p, f.host, admission.SeverityHigh, []string{"198.51.100.7", "203.0.113.7"}[i], admission.KindBlockSubnet, r)
		turn(t, o)
	}
	_, applies := blocks.calls()
	if len(applies) != 4 || applies[2][0].Net != covered.Prefix() || applies[3][0].Net != other.Prefix() {
		t.Fatalf("applies = %+v, want two addresses, then both ranges", applies)
	}
	for _, batch := range applies {
		if a := attemptByID(t, o, batch[0].Action); a.State != admission.StateVerified {
			t.Fatalf("attempt %s = %s, want verified", a.Attempt.ID, a.State)
		}
	}
	if reasons := blocks.liftReasonsOf(); !reflect.DeepEqual(reasons, []string{firewall.RangeReplacementReason}) {
		t.Fatalf("lift reasons = %q, want the replaced address removed", reasons)
	}
	if st := ledgerStatus(t, o); st.Effects.General != 5 {
		t.Fatalf("effects = %+v, want the address's and both ranges' slots", st.Effects)
	}
	exempt.Store(true)
	later(t, o, f, mono)
	want := firewall.BlockAction{Action: applies[2][0].Action, Net: covered.Prefix()}
	if lifts := blocks.liftCalls(); len(lifts) != 2 || !reflect.DeepEqual(lifts[1], []firewall.BlockAction{want}) {
		t.Fatalf("lifts = %+v, want the covered range lifted by its prefix", lifts)
	}
	if reasons := blocks.liftReasonsOf(); len(reasons) != 2 || reasons[1] != "exempt range: verified_bot_range" {
		t.Fatalf("lift reasons = %q, want the exempt reason", reasons)
	}
	if st := ledgerStatus(t, o); st.Effects.General != 5 {
		t.Fatalf("effects after the lift = %+v, want the slots held until the checks miss it", st.Effects)
	}
	// The engine took the range out of the kernel.
	blocks.set(func(b *fakeBlocks) { b.removed[testRange] = true })
	later(t, o, f, mono)
	if st := ledgerStatus(t, o); st.Effects.General != 5 {
		t.Fatalf("one miss freed slots: %+v", st.Effects)
	}
	later(t, o, f, mono)
	if st := ledgerStatus(t, o); st.Effects.General != 3 {
		t.Fatalf("effects after two misses = %+v, want the covered range's two slots free", st.Effects)
	}
	later(t, o, f, mono)
	if lifts := blocks.liftCalls(); len(lifts) != 2 {
		t.Fatalf("lifts = %+v, want the range lifted once", lifts)
	}
	if _, after := blocks.calls(); len(after) != len(applies) {
		t.Fatalf("applies after the lift = %+v, want nothing restored", after[len(applies):])
	}
	held := blocks.heldCalls()
	if last := held[len(held)-1]; len(last) != 2 || slices.ContainsFunc(last, func(a firewall.BlockAction) bool { return a.Net == covered.Prefix() }) {
		t.Fatalf("last held check = %+v, want the address and the uncovered range still held", last)
	}
	if st := o.Status(); st.Owner.RetirementError != "" {
		t.Fatalf("status = %+v, want no fault", st.Owner)
	}
}

// While the firewall cannot read a range's family, as with IPv6 turned
// off, its held check answers held and its lift answers false once it has
// dropped the saved row. Nothing waits on that answer: no fault and no
// retry before the next held check, which asks once more. Once the family
// reads again, the dropped row is not restored and the checks free the
// range's slots.
func TestOwnerExemptLiftOfUnreadRangeWaitsForNothing(t *testing.T) {
	o, blocks, f, mono, exempt, want := exemptRange(t, "2001:db8::/64")
	key := want.Net.String()
	blocks.set(func(b *fakeBlocks) { b.liftHeld = map[string]bool{key: true} })
	exempt.Store(true)
	later(t, o, f, mono)
	turn(t, o)
	turn(t, o)
	if lifts := blocks.liftCalls(); !reflect.DeepEqual(lifts, [][]firewall.BlockAction{{want}}) {
		t.Fatalf("lifts = %+v, want one until the next held check", lifts)
	}
	// No backoff builds up past the held cadence.
	for n := 2; n <= 12; n++ {
		later(t, o, f, mono)
		if lifts := blocks.liftCalls(); len(lifts) != n {
			t.Fatalf("held check %d made %d lifts, want one per check", n, len(lifts))
		}
	}
	if st := o.Status(); st.Owner.RetirementError != "" {
		t.Fatalf("status = %+v, want no fault for an unread range", st.Owner)
	}
	if st := ledgerStatus(t, o); st.Effects.General != 2 {
		t.Fatalf("effects = %+v, want an unread range held", st.Effects)
	}
	blocks.set(func(b *fakeBlocks) {
		delete(b.liftHeld, key)
		b.removed[key] = true
	})
	later(t, o, f, mono)
	later(t, o, f, mono)
	if st := ledgerStatus(t, o); st.Effects.General != 0 {
		t.Fatalf("effects = %+v, want the slots free once the range reads gone", st.Effects)
	}
}

// A failed exempt lift shows in status and is asked again at the next held
// check, not before. A range the lists no longer cover is not lifted, and
// the fault clears, as it does when the last held range expires.
func TestOwnerExemptLiftFaultClearsWhenListShrinks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		slots int
	}{{"shrinks", 2}, {"expires", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			o, blocks, f, mono, exempt, _ := exemptRange(t, testRange)
			blocks.set(func(b *fakeBlocks) { b.liftErr = errors.New("lift unavailable") })
			exempt.Store(true)
			later(t, o, f, mono)
			turn(t, o)
			if lifts := blocks.liftCalls(); len(lifts) != 1 {
				t.Fatalf("lifts = %+v, want no retry before the next held check", lifts)
			}
			if st := o.Status(); !strings.Contains(st.Owner.RetirementError, "lift unavailable") {
				t.Fatalf("status = %+v, want the lift fault", st.Owner)
			}
			if tc.name == "shrinks" {
				exempt.Store(false)
				later(t, o, f, mono)
			} else {
				mono.advance(25 * time.Hour)
				f.host.advance(25 * time.Hour)
				turn(t, o)
			}
			if lifts := blocks.liftCalls(); len(lifts) != 1 {
				t.Fatalf("lifts = %+v, want no lift without a covered held range", lifts)
			}
			if st := o.Status(); st.Owner.RetirementError != "" {
				t.Fatalf("status = %+v, want the fault cleared", st.Owner)
			}
			if st := ledgerStatus(t, o); st.Effects.General != tc.slots {
				t.Fatalf("effects = %+v, want %d slots", st.Effects, tc.slots)
			}
		})
	}
}

// Dry run keeps the firewall as it is, as it keeps legacy subnet blocks an
// exempt list covers: the held check runs and the covered range stays.
func TestOwnerExemptLiftWaitsForLiveMode(t *testing.T) {
	o, blocks, _, mono, exempt, _ := exemptRange(t, testRange)
	exempt.Store(true)
	mono.advance(heldEvery)
	if err := o.do(func() error {
		o.policy.DryRun = true
		return o.observeHeld()
	}); err != nil {
		t.Fatal(err)
	}
	if calls := blocks.heldCalls(); len(calls) != 2 {
		t.Fatalf("held checks = %d, want the dry-run check to run", len(calls))
	}
	if lifts := blocks.liftCalls(); len(lifts) != 0 {
		t.Fatalf("lifts = %+v, want none in dry run", lifts)
	}
}

// A reservation holds both slots before the range is verified. Neither
// that hold nor an unknown outcome authorizes an exempt lift.
func TestOwnerExemptLiftRequiresVerification(t *testing.T) {
	for _, outcome := range []admission.Disposition{admission.DispositionApplied, admission.DispositionUnknown} {
		t.Run(outcome.String(), func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			opts := executeOptions(f, blocks)
			var exempt atomic.Bool
			opts.Collateral = func(netip.Prefix) (string, bool) { return "trusted_proxy_range", exempt.Load() }
			o := f.start(opts)
			target := testPrefix(t)
			id, now := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, target)
			var a admission.AttemptRecord
			if err := o.do(func() error {
				var err error
				_, a, _, err = o.ledger.Reserve(id, admission.LaneGeneral, now.Add(time.Hour))
				if err != nil {
					return err
				}
				exempt.Store(true)
				if err = o.observeHeld(); err != nil {
					return err
				}
				if _, _, _, err = o.ledger.Execute(a.Attempt.ID); err != nil {
					return err
				}
				if err = o.observeHeld(); err != nil {
					return err
				}
				_, _, err = o.ledger.Finish(a.Attempt.ID, outcome)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if len(blocks.heldCalls()) != 0 || len(blocks.liftCalls()) != 0 {
				t.Fatal("checked or lifted an unfinished range")
			}
			if err := o.do(o.observeHeld); err != nil {
				t.Fatal(err)
			}
			var want [][]firewall.BlockAction
			if outcome == admission.DispositionApplied {
				want = [][]firewall.BlockAction{{{Action: string(a.Attempt.ID), Net: target.Prefix()}}}
			}
			if got := blocks.liftCalls(); !reflect.DeepEqual(got, want) {
				t.Fatalf("lifts = %+v, want %+v", got, want)
			}
			if st := ledgerStatus(t, o); st.Effects.General != 2 {
				t.Fatalf("effects = %+v, want both slots still held", st.Effects)
			}
		})
	}
}

// A held answer can name more ranges than one lift accepts. An unread
// IPv6 batch must not starve the IPv4 range behind it, and its faults
// must survive a successful later batch in the same check.
func TestOwnerExemptLiftReachesEveryBatch(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.liftHeld = make(map[string]bool)
	opts := executeOptions(f, blocks)
	opts.Caps = func() admission.Caps { return admission.Caps{IPv6: true} }
	var exempt atomic.Bool
	opts.Collateral = func(netip.Prefix) (string, bool) { return "infra_range", exempt.Load() }
	o := f.start(opts)
	mono := heldMono(t, o)
	const n = firewall.MaxBlockBatchMembers
	// Start the held cursor only after all ranges are in expiry order.
	setOwnerHook(t, o, &o.heldAt, mono.read().Add((n+1)*time.Minute))
	var want []firewall.BlockAction
	for i := 0; i <= n; i++ {
		prefix := testRange
		if i < n {
			prefix = fmt.Sprintf("2001:db8:%x::/64", i+1)
			blocks.set(func(b *fakeBlocks) { b.liftHeld[prefix] = true })
		}
		target, err := admission.CanonicalPrefix(prefix, opts.Caps())
		if err != nil {
			t.Fatal(err)
		}
		id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, target.Prefix().Addr().Next().String(), admission.KindBlockSubnet, target)
		turn(t, o)
		c := candidate(t, o, id)
		if c.State != admission.StateVerified {
			t.Fatalf("%s = %s (%s), want verified", prefix, c.State, c.Reason)
		}
		a := attemptOf(t, o, c)
		want = append(want, firewall.BlockAction{Action: string(a.Attempt.ID), Net: target.Prefix()})
		// Let the ledger replenish its history budget between ranges.
		mono.advance(time.Minute)
		f.host.advance(time.Minute)
		if err := o.do(o.tick); err != nil {
			t.Fatal(err)
		}
	}
	exempt.Store(true)
	later(t, o, f, mono)
	if calls := blocks.liftCalls(); len(calls) != 2 || !slices.Equal(calls[0], want[:n]) || !slices.Equal(calls[1], want[n:]) {
		t.Fatalf("got %d lifts, want one full IPv6 batch and the IPv4 range", len(calls))
	}
	if fault := o.Status().Owner.RetirementError; fault != "" {
		t.Fatalf("unread ranges raised a fault: %s", fault)
	}
	engine := liftTestEngine{blocks, func(batch []firewall.BlockAction) ([]bool, error) {
		if batch[0].Net.Addr().Is6() {
			return nil, errors.New("first batch failed")
		}
		return blocks.LiftBlockActions(batch, exemptRangeReason)
	}}
	setOwnerHook(t, o, &o.opts.Blocks, func() BlockEngine { return engine })
	later(t, o, f, mono)
	if calls := blocks.liftCalls(); len(calls) != 3 || !slices.Equal(calls[2], want[n:]) {
		t.Fatal("first batch failure blocked the next lift")
	}
	if fault := o.Status().Owner.RetirementError; !strings.Contains(fault, "first batch failed") {
		t.Fatalf("later lift lost the first batch fault: %q", fault)
	}
}

// The audit reason names the list that covers a range, so an operator can
// tell why it went. A lift takes one reason, so ranges covered by
// different lists go in separate lifts, in held order.
func TestOwnerExemptLiftNamesTheList(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	opts := executeOptions(f, blocks)
	ranges := []struct{ prefix, addr, list string }{
		{"198.51.100.0/24", "198.51.100.7", "verified_bot_range"},
		{"203.0.113.0/24", "203.0.113.7", "trusted_proxy_range"},
		{"192.0.2.0/24", "192.0.2.7", "verified_bot_range"},
	}
	lists := make(map[netip.Prefix]string)
	var exempt atomic.Bool
	opts.Collateral = func(prefix netip.Prefix) (string, bool) {
		list, ok := lists[prefix]
		return list, ok && exempt.Load()
	}
	o := f.start(opts)
	mono := heldMono(t, o)
	var rows []firewall.BlockAction
	for _, r := range ranges {
		target, err := admission.CanonicalPrefix(r.prefix, admission.Caps{})
		if err != nil {
			t.Fatal(err)
		}
		lists[target.Prefix()] = r.list
		id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, r.addr, admission.KindBlockSubnet, target)
		turn(t, o)
		c := candidate(t, o, id)
		if c.State != admission.StateVerified {
			t.Fatalf("%s = %s, want verified", r.prefix, c.State)
		}
		rows = append(rows, firewall.BlockAction{Action: string(attemptOf(t, o, c).Attempt.ID), Net: target.Prefix()})
		mono.advance(batchEvery)
		f.host.advance(batchEvery)
	}
	exempt.Store(true)
	later(t, o, f, mono)
	want := [][]firewall.BlockAction{{rows[0], rows[2]}, {rows[1]}}
	if lifts := blocks.liftCalls(); !reflect.DeepEqual(lifts, want) {
		t.Fatalf("lifts = %+v, want %+v", lifts, want)
	}
	if reasons := blocks.liftReasonsOf(); !slices.Equal(reasons, []string{"exempt range: verified_bot_range", "exempt range: trusted_proxy_range"}) {
		t.Fatalf("lift reasons = %q, want each list named", reasons)
	}
}

// Each held check lifts afresh. A wait kept across checks would reach its
// one-minute cap after a run of unresolved lifts and, because a lift ends
// after its check began, skip the check that runs on time.
func TestOwnerExemptLiftKeepsNoBackoff(t *testing.T) {
	o, blocks, f, mono, exempt, want := exemptRange(t, "2001:db8::/64")
	blocks.set(func(b *fakeBlocks) { b.liftHeld = map[string]bool{want.Net.String(): true} })
	engine := liftTestEngine{blocks, func(batch []firewall.BlockAction) ([]bool, error) {
		mono.advance(time.Millisecond)
		return blocks.LiftBlockActions(batch, "")
	}}
	setOwnerHook(t, o, &o.opts.Blocks, func() BlockEngine { return engine })
	exempt.Store(true)
	for n := 1; n <= 12; n++ {
		var due time.Time
		if err := o.do(func() error { due = o.heldAt; return nil }); err != nil {
			t.Fatal(err)
		}
		step := due.Sub(mono.read())
		mono.advance(step)
		f.host.advance(step)
		turn(t, o)
		if lifts := blocks.liftCalls(); len(lifts) != n {
			t.Fatalf("held check %d made %d lifts, want one per check", n, len(lifts))
		}
	}
}

// A state repair can become due between two list groups. A deferred
// group preserves the last check's fault only until this check fails.
func TestOwnerExemptLiftReportsCurrentFaultAfterDeferral(t *testing.T) {
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	opts := executeOptions(f, blocks)
	rows := []firewall.BlockAction{
		{Action: "first", Net: netip.MustParsePrefix("192.0.2.0/24")},
		{Action: "second", Net: netip.MustParsePrefix("198.51.100.0/24")},
	}
	opts.Collateral = func(prefix netip.Prefix) (string, bool) {
		if prefix == rows[0].Net {
			return "infra_range", true
		}
		return "verified_bot_range", true
	}
	o := f.start(opts)
	mono := heldMono(t, o)
	if err := o.do(func() error {
		blocks.set(func(b *fakeBlocks) { b.liftErr = errors.New("previous fault") })
		o.liftExempt(rows[:1], []bool{true})
		blocks.set(func(b *fakeBlocks) { b.liftErr = errors.New("current fault") })
		o.hold(firewall.ErrBlockBatchState, false)
		o.liftExempt(rows, []bool{true, true})
		if !strings.Contains(o.Status().Owner.RetirementError, "previous fault") {
			t.Error("fully deferred check lost the previous fault")
		}
		mono.advance(firstProbeWait - time.Nanosecond)
		previous := monoNow
		defer func() { monoNow = previous }()
		monoNow = func() time.Time {
			now := mono.read()
			mono.advance(time.Nanosecond)
			return now
		}
		o.liftExempt(rows, []bool{true, true})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if calls := blocks.liftCalls(); !reflect.DeepEqual(calls, [][]firewall.BlockAction{rows[:1], rows[1:]}) {
		t.Fatalf("lifts = %+v, want only the second group after repair", calls)
	}
	if fault := o.Status().Owner.RetirementError; fault != "lifting exempt ranges: current fault" {
		t.Fatalf("retirement error = %q, want this check's fault", fault)
	}
}
