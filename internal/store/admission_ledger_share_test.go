package store

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// shareFixture is a live ledger at the default ceiling of 1000, where one
// source range may spend 32 units of the window on single-address blocks.
func shareFixture(t *testing.T) *ledgerFixture {
	t.Helper()
	f := liveLedgerFixture(t)
	if err := f.l.SetCeiling(1000); err != nil {
		t.Fatal(err)
	}
	return f
}

// rangeCharges stores n charges of cidr's single-address blocks on lane,
// spent at at and at the ceiling's current elapsed time, as executing
// reservations record them. first numbers the first charge's action.
func (f *ledgerFixture) rangeCharges(n uint32, cidr string, lane admission.Lane, at time.Time, first uint32) {
	f.t.Helper()
	elapsed := f.ceilingState().Elapsed
	f.markRangeShare()
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error {
		for i := range n {
			c := f.ledgerCharge(at, first+i, lane, elapsed)
			c.Range = netip.MustParsePrefix(cidr)
			if err := putCharge(tx, c, true); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
}

// markRangeShare marks the ledger as an earlier live reservation's ranged
// charge does: only then can work wait as range_share.
func (f *ledgerFixture) markRangeShare() {
	f.t.Helper()
	if err := f.db.bolt.Update(func(tx *bolt.Tx) error { return addFeature(tx, featureRangeShare) }); err != nil {
		f.t.Fatal(err)
	}
}

func (f *ledgerFixture) wantRangeShare(what string, ids ...admission.CandidateID) {
	f.t.Helper()
	for _, id := range ids {
		if c := f.candidateOf(id); c.State != admission.StateQueued || c.Reason != admission.ReasonRangeShare {
			f.t.Fatalf("%s: %s is %s waiting as %q, want queued as range_share", what, id, c.State, c.Reason)
		}
	}
}

// Reserved-lane charges count for both lanes: once a range has spent its
// share, its next general and its next reserved work wait as range_share,
// and a reservation refuses them under its own transaction. Another
// range's work is served on both lanes.
func TestRangeShareDefersBothLanes(t *testing.T) {
	for name, tc := range map[string]struct{ cidr, inside, other string }{
		"IPv4 /24": {"203.0.113.0/24", "203.0.113.", "198.51.100."},
		"IPv6 /64": {"2001:db8:1::/64", "2001:db8:1::", "2001:db8:2::"},
	} {
		t.Run(name, func(t *testing.T) {
			f := shareFixture(t)
			f.rangeCharges(32, tc.cidr, admission.LaneDirect, f.wall, 1)
			general, reserved := f.queuedAt(tc.inside+"10"), f.directAt(tc.inside+"11")
			otherGeneral, otherReserved := f.queuedAt(tc.other+"10"), f.directAt(tc.other+"11")
			picks := pickLanes(f.schedule(fullSchedule))
			if len(picks) != 2 || picks[otherGeneral] != admission.LaneGeneral || picks[otherReserved] != admission.LaneDirect {
				t.Fatalf("picks = %v, want only the other range's work on both lanes", picks)
			}
			f.wantRangeShare("over the share", general, reserved)
			_, _, _, err := f.l.Reserve(reserved, admission.LaneDirect, f.wall.Add(time.Hour))
			wantLedgerReason(t, "reserving reserved work over the share", err, admission.ReasonRangeShare)
			_, _, _, err = f.l.Reserve(general, admission.LaneGeneral, f.wall.Add(time.Hour))
			wantLedgerReason(t, "reserving general work over the share", err, admission.ReasonRangeShare)
			if _, _, granted, err := f.l.Reserve(otherReserved, admission.LaneDirect, f.wall.Add(time.Hour)); err != nil || !granted {
				t.Fatalf("reserving the other range: %v %v", granted, err)
			}
		})
	}
}

// Reserved-lane work counts only its range's reserved-lane charges: cheap
// general evidence from a range cannot delay the block of that range's own
// direct compromise, while the range's next general work waits.
func TestRangeShareGeneralChargesDoNotDelayReserved(t *testing.T) {
	f := shareFixture(t)
	f.rangeCharges(32, "203.0.113.0/24", admission.LaneGeneral, f.wall, 1)
	general, reserved := f.queuedAt("203.0.113.10"), f.directAt("203.0.113.11")
	picks := pickLanes(f.schedule(fullSchedule))
	if len(picks) != 1 || picks[reserved] != admission.LaneDirect {
		t.Fatalf("picks = %v, want the direct block on its reserved lane", picks)
	}
	f.wantRangeShare("general work over the share", general)
	if _, _, granted, err := f.l.Reserve(reserved, admission.LaneDirect, f.wall.Add(time.Hour)); err != nil || !granted {
		t.Fatalf("reserving the direct block: %v %v", granted, err)
	}
}

// Picks of one pass count toward the room: with one unit left, the
// range's second head is never picked, holds no turn and leaves its member
// to the next range's work, on either lane.
func TestRangeShareHeadDoesNotStallOtherRanges(t *testing.T) {
	for name, lane := range map[string]admission.Lane{"general": admission.LaneGeneral, "reserved": admission.LaneDirect} {
		t.Run(name, func(t *testing.T) {
			f := shareFixture(t)
			f.rangeCharges(31, "203.0.113.0/24", admission.LaneDirect, f.wall, 1)
			queue := f.queuedAt
			if lane != admission.LaneGeneral {
				queue = f.directAt
			}
			inside := []admission.CandidateID{queue("203.0.113.10"), queue("203.0.113.11")}
			// The other range's work is the youngest, so the over-share
			// head comes before it in its scope.
			f.tickAt(f.wall.Add(time.Second))
			other := queue("198.51.100.10")
			picks := pickLanes(f.schedule(admission.ScheduleLimits{General: 10, Reserved: 10, Members: 2}))
			served := 0
			for _, id := range inside {
				if _, ok := picks[id]; ok {
					served++
				} else {
					f.wantRangeShare("the second head", id)
				}
			}
			if len(picks) != 2 || served != 1 || picks[other] != lane {
				t.Fatalf("picks = %v, want one block of the range and the other range's on %s", picks, lane)
			}
		})
	}
}

// Over-share work wakes the owner when the range's oldest counted charge
// leaves the window: a full hour of wall time and of elapsed time after it
// was spent, whichever comes later. Then it is served.
func TestRangeShareWakesAtRelease(t *testing.T) {
	const otherBoot = "7a6b5c4d-3e2f-4a1b-9c8d-7e6f5a4b3c2d"
	for name, tc := range map[string]struct {
		spent  time.Duration
		reboot time.Duration
		wake   time.Duration
	}{
		// A reboot moves the wall but credits no elapsed time.
		"elapsed later": {0, 40 * time.Minute, 100 * time.Minute},
		// A charge dated ahead of the clock counts until its own time.
		"wall later": {30 * time.Minute, 0, 90 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			f := shareFixture(t)
			t0 := f.wall
			f.rangeCharges(32, "203.0.113.0/24", admission.LaneGeneral, t0.Add(tc.spent), 1)
			id := f.queuedAt("203.0.113.10")
			wall, since := t0.Add(tc.reboot), time.Duration(0)
			if _, err := f.l.Tick(admission.ClockReading{Wall: wall, BootID: otherBoot, SinceBoot: since}); err != nil {
				t.Fatal(err)
			}
			if picks := f.schedule(fullSchedule); len(picks) != 0 {
				t.Fatalf("picks over the share: %v", picks)
			}
			f.wantRangeShare("before the release", id)
			wake, ok, err := f.l.NextWake(nil)
			if err != nil || !ok || !wake.Equal(t0.Add(tc.wake)) {
				t.Fatalf("wake = %v %v %v, want %v", wake, ok, err, t0.Add(tc.wake))
			}
			step := wake.Sub(wall)
			if _, err = f.l.Tick(admission.ClockReading{Wall: wake, BootID: otherBoot, SinceBoot: since + step}); err != nil {
				t.Fatal(err)
			}
			if picks := f.schedule(fullSchedule); len(picks) != 1 || picks[0].ID != id {
				t.Fatalf("picks at the release = %v, want the waiting block", picks)
			}
		})
	}
}

// Executing reservations record their source range with each charge; a
// reopened ledger reads them back and the share still holds.
func TestRangeShareSurvivesRestart(t *testing.T) {
	f := shareFixture(t)
	for i := 1; i <= 32; i++ {
		id := f.queuedAt(fmt.Sprintf("2001:db8:1::%x", i))
		if _, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil || !granted {
			t.Fatalf("reservation %d: %v %v", i, granted, err)
		}
	}
	f.reopen()
	counted := 0
	for _, c := range f.charges() {
		if c.Range == netip.MustParsePrefix("2001:db8:1::/64") {
			counted++
		}
	}
	if counted != 32 {
		t.Fatalf("%d charges name the range after a reopen, want 32", counted)
	}
	next, other := f.queuedAt("2001:db8:1::ff"), f.queuedAt("2001:db8:2::ff")
	if picks := pickLanes(f.schedule(fullSchedule)); len(picks) != 1 || picks[other] != admission.LaneGeneral {
		t.Fatalf("picks after a reopen = %v, want only the other range", picks)
	}
	f.wantRangeShare("after a reopen", next)
}

// Work over its share waits on purpose: Critical work deferred as
// range_share is counted once and raises no notice and no Critical
// summary. rangeCharges marks the ledger as a live reservation's ranged
// charge does, so the deferral can be recorded.
func TestRangeShareNeverNotices(t *testing.T) {
	f := shareFixture(t)
	f.begin()
	f.rangeCharges(32, "203.0.113.0/24", admission.LaneDirect, f.wall, 1)
	id := f.criticalArrivals("203.0.113.10")[0]
	notices, records := f.notices(), f.storageState().NoticeRecords
	if picks := f.schedule(fullSchedule); len(picks) != 0 {
		t.Fatalf("picks over the share: %v", picks)
	}
	f.wantRangeShare("Critical work", id)
	if n := f.count(deferredKey(admission.ReasonRangeShare, critC2)); n != 1 {
		t.Fatalf("range_share deferrals counted %d, want 1", n)
	}
	if got := f.notices(); !reflect.DeepEqual(got, notices) || f.storageState().NoticeRecords != records {
		t.Fatalf("notices changed for work over its share: was %+v, now %+v", notices, got)
	}
	if bits, _ := f.metaFeatures(); bits&featureRangeShare == 0 {
		t.Fatalf("features %#x after a range_share deferral, want the share bit", bits)
	}
}

// Only a live executing reservation records a range: an observe preview
// charges without one and leaves the ledger unmarked. The first range
// marks the ledger in its own transaction; a newer bit refuses the ledger.
func TestAdmissionLedgerRangeShareSetsFeature(t *testing.T) {
	f := newLedgerFixture(t)
	observed := f.queuedAt("203.0.113.10")
	if _, _, granted, err := f.l.Observe(observed, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil || !granted {
		t.Fatalf("observe: %v %v", granted, err)
	}
	charges := f.charges()
	if bits, _ := f.metaFeatures(); bits&featureRangeShare != 0 || len(charges) != 1 || charges[0].Range.IsValid() {
		t.Fatalf("after an observe preview: features %#x, charges %+v", bits, charges)
	}
	if err := f.l.StartLive(admission.LegacyHandover{}); err != nil {
		t.Fatal(err)
	}
	comparison := f.queuedAt("203.0.113.12")
	if _, _, granted, err := f.l.Observe(comparison, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil || !granted {
		t.Fatalf("observe after live start: %v %v", granted, err)
	}
	charges = f.charges()
	if bits, _ := f.metaFeatures(); bits != featureLive || len(charges) != 2 || charges[0].Range.IsValid() || charges[1].Range.IsValid() {
		t.Fatalf("after a live comparison: features %#x, charges %+v", bits, charges)
	}
	reserved := f.queuedAt("203.0.113.11")
	before := f.snapshot()
	f.failNext("reserve")
	if _, _, granted, err := f.l.Reserve(reserved, admission.LaneGeneral, f.wall.Add(time.Hour)); err == nil || granted {
		t.Fatalf("aborted reservation: %v %v", granted, err)
	}
	if bits, _ := f.metaFeatures(); bits != featureLive || !reflect.DeepEqual(before, f.snapshot()) {
		t.Fatalf("aborted reservation changed the ledger, features %#x", bits)
	}
	_, a, granted, err := f.l.Reserve(reserved, admission.LaneGeneral, f.wall.Add(time.Hour))
	if err != nil || !granted {
		t.Fatalf("reserve: %v %v", granted, err)
	}
	bits, _ := f.metaFeatures()
	ranged := 0
	for _, c := range f.charges() {
		if c.Range.IsValid() {
			ranged++
			if c.Action != a.Attempt.ID || c.Range != netip.MustParsePrefix("203.0.113.0/24") {
				t.Fatalf("ranged charge %+v, want the reservation's /24", c)
			}
		}
	}
	if bits&featureRangeShare == 0 || ranged != 1 {
		t.Fatalf("after a reservation: features %#x, %d ranged charges", bits, ranged)
	}
	f.reopen()
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits|unknownLedgerFeature))
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != ErrAdmissionSchema {
		t.Fatalf("a newer feature bit: %v, want %v", err, ErrAdmissionSchema)
	}
}

func TestRangeShareObserveBatch(t *testing.T) {
	f := newLedgerFixture(t)
	if err := f.l.SetCeiling(32); err != nil {
		t.Fatal(err)
	}
	first := f.queuedAt("192.0.2.1")
	_, second := f.enqueue(f.previewRequest("192.0.2.2", "preview", true))
	picks := pickLanes(f.schedule(fullSchedule))
	if bits, _ := f.metaFeatures(); bits&featureRangeShare != 0 {
		t.Errorf("observe selection set the range share bit: %#x", bits)
	}
	if len(picks) != 2 || picks[first] != admission.LaneGeneral || picks[second] != admission.LaneGeneral {
		t.Fatalf("observe picks %v, want both addresses", picks)
	}
	for id, lane := range picks {
		if _, _, granted, err := f.l.Observe(id, lane, f.wall.Add(time.Hour)); err != nil || !granted {
			t.Fatalf("observe: %v %v", granted, err)
		}
	}
	charges := f.charges()
	if bits, _ := f.metaFeatures(); bits&featureRangeShare != 0 || len(charges) != 2 || charges[0].Range.IsValid() || charges[1].Range.IsValid() {
		t.Fatalf("after observation: features %#x, charges %+v", bits, charges)
	}
}

func TestRangeShareWakeUsesThreshold(t *testing.T) {
	f := liveLedgerFixture(t)
	if err := f.l.SetCeiling(32); err != nil {
		t.Fatal(err)
	}
	f.l.SetNetblockPolicy(admission.NetblockPolicy{Threshold: 2})
	f.rangeCharges(1, "203.0.113.0/24", admission.LaneGeneral, f.wall, 1)
	id := f.queuedAt("203.0.113.10")
	if wake, ok, err := f.l.NextWake(nil); err != nil || !ok || !wake.Equal(f.wall) {
		t.Fatalf("wake %v %v %v, want now while below threshold", wake, ok, err)
	}
	if picks := f.schedule(fullSchedule); len(picks) != 1 || picks[0].ID != id {
		t.Fatalf("picks below threshold: %v", picks)
	}
}

func TestRangeShareCannotHoldHistory(t *testing.T) {
	f := shareFixture(t)
	f.rangeCharges(31, "203.0.113.0/24", admission.LaneGeneral, f.wall, 1)
	first := f.queuedAt("203.0.113.1")
	f.tickAt(f.wall.Add(time.Second))
	second := f.queuedAt("203.0.113.222")
	f.tickAt(f.wall.Add(time.Second))
	other := f.queuedAt("192.0.2.1")
	if f.cost(second) <= f.cost(other) {
		t.Fatal("second block must need more history than the other range")
	}
	cost := f.cost(first) + f.cost(other)
	f.adjustStorage(func(s *admission.StorageState) { s.General.Credit = uint64(cost) * uint64(time.Second) })
	picks := pickLanes(f.schedule(fullSchedule))
	if len(picks) != 2 || picks[first] != admission.LaneGeneral || picks[other] != admission.LaneGeneral {
		t.Fatalf("picks %v, want one from each range despite limited history", picks)
	}
	f.wantRangeShare("history contention", second)
}

func TestRangeShareCannotHoldRotation(t *testing.T) {
	f, _ := rotationFixture(t)
	f.tickAt(f.wall.Add(admission.RotationHold))
	if err := f.l.SetCeiling(32); err != nil {
		t.Fatal(err)
	}
	blocked := f.freshWith("192.0.2.11", admission.SeverityHigh, f.owner("bob"))
	other := f.freshWith("198.51.100.11", admission.SeverityHigh, f.owner("alice"))
	if picks := f.schedule(fullSchedule); len(picks) != 1 || picks[0].ID != other {
		t.Fatalf("picks %v, want the other range to rotate its own slot", picks)
	}
	f.wantRangeShare("rotation", blocked)
	if _, _, granted, err := f.l.Reserve(other, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil || !granted {
		t.Fatalf("rotation: %v %v", granted, err)
	}
}

// A selection can still fail an engine check or wait for a verdict.
// Until a reservation commits, an older reader must still accept the ledger.
func TestRangeShareOnlyReservationMarksLedger(t *testing.T) {
	f := liveLedgerFixture(t)
	if err := f.l.SetCeiling(32); err != nil {
		t.Fatal(err)
	}
	first, second := f.queuedAt("192.0.2.1"), f.queuedAt("192.0.2.2")
	picks := f.schedule(fullSchedule)
	if len(picks) != 1 {
		t.Fatalf("first pass picks %v, want one", picks)
	}
	if bits, _ := f.metaFeatures(); bits&featureRangeShare != 0 {
		t.Fatalf("selection alone marked the ledger: %#x", bits)
	}
	if picks[0].ID == second {
		first, second = second, first
	}
	if c := f.candidateOf(second); c.Reason != 0 {
		t.Fatalf("persisted speculative wait %s", c.Reason)
	}
	if _, _, granted, err := f.l.Reserve(first, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil || !granted {
		t.Fatalf("reserve: %v %v", granted, err)
	}
	if bits, _ := f.metaFeatures(); bits&featureRangeShare == 0 {
		t.Fatalf("reservation left features %#x", bits)
	}
	if wake, ok, err := f.l.NextWake(nil); err != nil || !ok || !wake.Equal(f.wall) {
		t.Fatalf("wake %v %v %v, want a turn to record the first wait", wake, ok, err)
	}
	if picks = f.schedule(fullSchedule); len(picks) != 0 {
		t.Fatalf("picks after reservation %v", picks)
	}
	f.wantRangeShare("after reservation", second)
	if wake, ok, err := f.l.NextWake(nil); err != nil || !ok || !wake.Equal(f.wall.Add(time.Hour)) {
		t.Fatalf("wake %v %v %v, want release after recording the wait", wake, ok, err)
	}
}

func TestRangeShareCannotBeIntroducedByDeferral(t *testing.T) {
	f := newLedgerFixture(t)
	id := f.queuedAt("192.0.2.1")
	before := f.snapshot()
	_, err := f.l.Defer(id, admission.ReasonRangeShare)
	wantLedgerReason(t, "deferral before a reservation", err, admission.ReasonInvalid)
	if !reflect.DeepEqual(f.snapshot(), before) {
		t.Fatal("deferral before a reservation changed the ledger")
	}
}

// The reserved lane can run out of credit on a different range. Its
// unused share cannot serve the first batch's remaining direct block.
func TestRangeShareFirstWaitWithEmptyReserve(t *testing.T) {
	f := liveLedgerFixture(t)
	if err := f.l.SetCeiling(32); err != nil {
		t.Fatal(err)
	}
	other := f.directAt("198.51.100.1")
	f.tickAt(f.wall.Add(time.Second))
	first, second := f.directAt("192.0.2.1"), f.directAt("192.0.2.2")
	picks := f.schedule(fullSchedule)
	if len(picks) != 2 || picks[0].ID != other || picks[0].Lane != admission.LaneDirect || picks[1].Lane != admission.LaneGeneral {
		t.Fatalf("want other range on the reserved lane and one general pick, got %v", picks)
	}
	if picks[1].ID == second {
		second = first
	}
	for _, p := range picks {
		if _, _, granted, err := f.l.Reserve(p.ID, p.Lane, f.wall.Add(time.Hour)); err != nil || !granted {
			t.Fatalf("reserve %s: %v %v", p.ID, granted, err)
		}
	}
	if wake, ok, err := f.l.NextWake(nil); err != nil || !ok || !wake.Equal(f.wall) {
		t.Fatalf("wake %v %v %v, want to record the general share wait now", wake, ok, err)
	}
	if picks := f.schedule(fullSchedule); len(picks) != 0 {
		t.Fatalf("picks with empty reserve %v", picks)
	}
	f.wantRangeShare("empty reserve", second)
	if wake, ok, err := f.l.NextWake(nil); err != nil || !ok || !wake.Equal(f.wall.Add((time.Hour+6)/7)) {
		t.Fatalf("wake %v %v %v, want next reserved credit", wake, ok, err)
	}
}

func TestRangeShareChargeNeedsFeature(t *testing.T) {
	f := liveLedgerFixture(t)
	id := f.queuedAt("192.0.2.1")
	if _, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil || !granted {
		t.Fatalf("reserve: %v %v", granted, err)
	}
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, featureLive))
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != admission.ErrCorruptRecord {
		t.Fatalf("opening a ranged charge without its feature: %v", err)
	}
}

func TestRangeShareWakeAtFirstReleaseAboveFloor(t *testing.T) {
	f := liveLedgerFixture(t)
	if err := f.l.SetCeiling(64); err != nil {
		t.Fatal(err)
	}
	f.l.SetNetblockPolicy(admission.NetblockPolicy{Threshold: 3})
	start := f.wall
	f.rangeCharges(1, "203.0.113.0/24", admission.LaneGeneral, start, 1)
	f.tickAt(start.Add(20 * time.Minute))
	f.rangeCharges(2, "203.0.113.0/24", admission.LaneGeneral, f.wall, 2)
	id := f.queuedAt("203.0.113.12")
	if picks := f.schedule(fullSchedule); len(picks) != 0 {
		t.Fatalf("picks over threshold %v", picks)
	}
	f.wantRangeShare("threshold reached", id)
	wake, ok, err := f.l.NextWake(nil)
	if err != nil || !ok || !wake.Equal(start.Add(time.Hour)) {
		t.Fatalf("wake %v %v %v, want first release", wake, ok, err)
	}
	f.tickAt(wake)
	if picks := f.schedule(fullSchedule); len(picks) != 1 || picks[0].ID != id {
		t.Fatalf("picks at release %v, want the waiting address", picks)
	}
}

// Several ranges over their share wake at the first release among them.
// The range NextWake meets first releases last, so the wake cannot stop at
// the first range it sees on a lane.
func TestRangeShareWakeAtEarliestRange(t *testing.T) {
	f := shareFixture(t)
	start := f.wall
	a, b := f.queuedAt("203.0.113.10"), f.queuedAt("198.51.100.10")
	ranges := map[admission.CandidateID]string{a: "203.0.113.0/24", b: "198.51.100.0/24"}
	// Queued work is read in candidate key order.
	early, late := a, b
	if a < b {
		early, late = b, a
	}
	f.rangeCharges(32, ranges[early], admission.LaneGeneral, start, 1)
	f.tickAt(start.Add(10 * time.Minute))
	f.rangeCharges(32, ranges[late], admission.LaneGeneral, f.wall, 33)
	if picks := f.schedule(fullSchedule); len(picks) != 0 {
		t.Fatalf("picks over the share: %v", picks)
	}
	f.wantRangeShare("both ranges", a, b)
	if wake, ok, err := f.l.NextWake(nil); err != nil || !ok || !wake.Equal(start.Add(time.Hour)) {
		t.Fatalf("wake %v %v %v, want the earlier range's release at %v", wake, ok, err, start.Add(time.Hour))
	}
}

// A ledger that never went live executes nothing for real: more than one
// range's share queued from it is all picked and reserved, nothing waits
// as range_share, no charge names a range and the ledger stays unmarked.
func TestRangeShareNeverLiveKeepsEveryPick(t *testing.T) {
	f := newLedgerFixture(t)
	if err := f.l.SetCeiling(320); err != nil {
		t.Fatal(err)
	}
	var ids []admission.CandidateID
	for i := 1; i <= 12; i++ {
		ids = append(ids, f.queuedAt(fmt.Sprintf("203.0.113.%d", i)))
	}
	picks := f.schedule(fullSchedule)
	if len(picks) != len(ids) {
		t.Fatalf("picks %v, want all %d", pickLanes(picks), len(ids))
	}
	for _, p := range picks {
		if _, _, granted, err := f.l.Reserve(p.ID, p.Lane, f.wall.Add(time.Hour)); err != nil || !granted {
			t.Fatalf("reserve %s: %v %v", p.ID, granted, err)
		}
	}
	for _, id := range ids {
		if c := f.candidateOf(id); c.Reason == admission.ReasonRangeShare {
			t.Fatalf("%s waits as range_share on a ledger that never went live", id)
		}
	}
	for _, c := range f.charges() {
		if c.Range.IsValid() {
			t.Fatalf("a charge names a range before the live start: %+v", c)
		}
	}
	if bits, _ := f.metaFeatures(); bits&featureRangeShare != 0 {
		t.Fatalf("features %#x, want no range share bit", bits)
	}
}

// The outbox counts a range_share wait only once a live reservation has
// marked the ledger. Before that the flush refuses it and writes nothing.
func TestRangeShareOutcomeNeedsFeature(t *testing.T) {
	f := liveLedgerFixture(t)
	flush := func() error {
		f.l.mu.Lock()
		defer f.l.mu.Unlock()
		return f.l.update("flush", func(tx *bolt.Tx) error {
			q, err := f.l.openQueue(tx, f.l.now)
			if err != nil {
				return err
			}
			if err = q.count(admission.EventDeferred, admission.ReasonRangeShare, critC2); err != nil {
				return err
			}
			return q.flushOutcomes()
		})
	}
	before := f.snapshot()
	wantLedgerReason(t, "a range_share count before the bit", flush(), admission.ReasonInvalid)
	if !reflect.DeepEqual(before, f.snapshot()) {
		t.Fatal("a refused flush changed the ledger")
	}
	f.markRangeShare()
	if err := flush(); err != nil {
		t.Fatalf("a range_share count after the bit: %v", err)
	}
	var windows int
	if err := f.db.bolt.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(admissionWindowsBucket)).ForEach(func(_, v []byte) error {
			c, err := admission.UnmarshalOutcomeCounts(v)
			for _, row := range c.Rows() {
				if row.Key.Reason == admission.ReasonRangeShare {
					windows++
				}
			}
			return err
		})
	}); err != nil {
		t.Fatal(err)
	}
	if windows != len(admission.Spans()) {
		t.Fatalf("range_share counted in %d windows, want %d", windows, len(admission.Spans()))
	}
}

// The turn NextWake grants over-share work with no recorded reason happens
// once: that schedule records why the work waits, and later wakes look
// ahead instead of asking for another turn now.
func TestRangeShareSpeculativeWakeRunsOnce(t *testing.T) {
	for name, tc := range map[string]struct {
		ceilingSpent bool
		reason       admission.Reason
	}{
		"share":           {false, admission.ReasonRangeShare},
		"ceiling as well": {true, admission.ReasonCeiling},
	} {
		t.Run(name, func(t *testing.T) {
			f := shareFixture(t)
			f.rangeCharges(32, "203.0.113.0/24", admission.LaneGeneral, f.wall, 1)
			if tc.ceilingSpent {
				f.leaveCeilingCredit(0, 0)
			}
			id := f.queuedAt("203.0.113.10")
			if wake, ok, err := f.l.NextWake(nil); err != nil || !ok || !wake.Equal(f.wall) {
				t.Fatalf("first wake %v %v %v, want a turn now", wake, ok, err)
			}
			if picks := f.schedule(fullSchedule); len(picks) != 0 {
				t.Fatalf("picks over the share: %v", picks)
			}
			if c := f.candidateOf(id); c.Reason != tc.reason {
				t.Fatalf("after the turn %s waits as %s, want %s", id, c.Reason, tc.reason)
			}
			for i := range 2 {
				if wake, ok, err := f.l.NextWake(nil); err != nil || !ok || !wake.After(f.wall) {
					t.Fatalf("wake %d after the turn %v %v %v, want a later time", i, wake, ok, err)
				}
			}
		})
	}
}

// flood sends n Critical single-address arrivals, numbered from first, at
// the addresses format makes of their numbers, in groups the ledger takes.
// It returns the candidates created and how many were refused as queue
// overflow; any other result fails.
func (f *ledgerFixture) flood(format string, first, n int) ([]admission.CandidateID, int) {
	f.t.Helper()
	return f.floodAt(admission.SeverityCritical, format, first, n)
}

// floodAt floods as flood does at severity.
func (f *ledgerFixture) floodAt(severity admission.Severity, format string, first, n int) ([]admission.CandidateID, int) {
	f.t.Helper()
	var created []admission.CandidateID
	refused := 0
	for start := first; start < first+n; start += 50 {
		var group []admission.Arrival
		for i := start; i < min(start+50, first+n); i++ {
			group = append(group, f.arrival(evidenceSpec{target: fmt.Sprintf(format, i), cursor: fmt.Sprintf("flood=%d", i), severity: severity}))
		}
		for _, res := range f.arrive(group...) {
			switch reason, _ := admission.ReasonOf(res.Err); {
			case res.Err == nil && res.Created:
				created = append(created, res.Candidate)
			case reason == admission.ReasonQueueOverflow:
				refused++
			default:
				f.t.Fatalf("flood arrival = %+v", res)
			}
		}
	}
	return created, refused
}

// A flood from one range over its share cannot fill the queue: on a
// started ledger the range's live single-address blocks hold at most four
// shares of positions, the two lanes' share over the two hours work may
// wait. Its later arrivals are refused as queue overflow and notice once
// per check, while another range's Critical arrival in the same scope and
// the range's own preview still queue.
func TestRangeShareFloodCannotFillQueue(t *testing.T) {
	f := shareFixture(t)
	f.begin()
	f.rangeCharges(32, "2001:db8:1::/64", admission.LaneDirect, f.wall, 1)
	created, refused := f.flood("2001:db8:1::%x", 1, 200)
	if len(created) != 128 || refused != 72 {
		t.Fatalf("flood created %d and refused %d, want 128 and 72", len(created), refused)
	}
	key := admission.NoticeKey{Kind: admission.NoticeCapacity, Reason: admission.ReasonQueueOverflow, Check: "ssh_brute", Effect: admission.KindBlockIP.Effect()}
	if r, ok := f.notices()[key]; !ok || r.Count != 72 {
		t.Fatalf("overflow notice %+v, want one record of 72 events", r)
	}
	other := f.arrive(f.arrival(evidenceSpec{target: "198.51.100.10", cursor: "other", severity: admission.SeverityCritical}))[0]
	if other.Err != nil || !other.Created {
		t.Fatalf("other range's arrival = %+v", other)
	}
	if got, flooded := f.candidateOf(other.Candidate), f.candidateOf(created[0]); got.Scope != flooded.Scope {
		t.Fatalf("other range's scope %+v, want the flood's %+v", got.Scope, flooded.Scope)
	}
	preview := f.arrival(evidenceSpec{target: "2001:db8:1::ffff", cursor: "preview", severity: admission.SeverityCritical})
	preview.Request.Preview = true
	if res := f.arrive(preview)[0]; res.Err != nil || !res.Created {
		t.Fatalf("the range's preview = %+v", res)
	}
}

// A range at its queue cap queues again once one of its blocks leaves:
// ended in an earlier transaction, or aged out by the arrival's own sweep.
func TestRangeShareQueueCapFreesOnLeave(t *testing.T) {
	f := shareFixture(t)
	f.begin()
	oldest, _ := f.flood("2001:db8:1::%x", 1, 1)
	f.tickAt(f.wall.Add(time.Second))
	rest, _ := f.flood("2001:db8:1::%x", 2, 127)
	if len(oldest)+len(rest) != 128 {
		t.Fatalf("filling the cap created %d, want 128", len(oldest)+len(rest))
	}
	next := 129
	queues := func(what string, want bool) {
		t.Helper()
		created, refused := f.flood("2001:db8:1::%x", next, 1)
		next++
		if want && len(created) != 1 || !want && refused != 1 {
			t.Fatalf("%s: created %d, refused %d, want queued %t", what, len(created), refused, want)
		}
	}
	queues("at the cap", false)
	if _, err := f.l.Terminate(rest[0], admission.ReasonPolicy); err != nil {
		t.Fatal(err)
	}
	queues("after one block ended", true)
	queues("back at the cap", false)
	f.tickAt(f.candidateOf(oldest[0]).AgeOut)
	queues("as the oldest block ages out", true)
	if c := f.candidateOf(oldest[0]); !c.State.Terminal() {
		t.Fatalf("the oldest block is %s, want it aged out", c.State)
	}
	queues("back at the cap again", false)
}

// Before the live start no block spends a range's share, so none is held
// to the queue cap.
func TestRangeShareQueueCapNeedsLiveStart(t *testing.T) {
	f := newLedgerFixture(t)
	if err := f.l.SetCeiling(1000); err != nil {
		t.Fatal(err)
	}
	f.begin()
	if created, refused := f.flood("2001:db8:1::%x", 1, 129); len(created) != 129 || refused != 0 {
		t.Fatalf("observe flood created %d and refused %d, want all 129", len(created), refused)
	}
}

// capRange fills 2001:db8:1::/64 to its cap of 128 with general blocks at
// severity. The last one queues a second later: it is the newest.
func (f *ledgerFixture) capRange(severity admission.Severity) []admission.CandidateID {
	f.t.Helper()
	f.begin()
	ids, _ := f.floodAt(severity, "2001:db8:1::%x", 1, 127)
	f.tickAt(f.wall.Add(time.Second))
	newest, _ := f.floodAt(severity, "2001:db8:1::%x", 128, 1)
	if ids = append(ids, newest...); len(ids) != 128 {
		f.t.Fatalf("filling the cap created %d, want 128", len(ids))
	}
	return ids
}

// wantEnded checks which of ids ended as queue overflow: only ended.
func (f *ledgerFixture) wantEnded(ids []admission.CandidateID, ended ...admission.CandidateID) {
	f.t.Helper()
	for _, id := range ids {
		c := f.candidateOf(id)
		gone := slices.Contains(ended, id)
		if gone && (c.State != admission.StateDropped || c.Reason != admission.ReasonQueueOverflow) || !gone && c.State != admission.StateQueued {
			f.t.Fatalf("%s is %s as %q, want ended %t", id, c.State, c.Reason, gone)
		}
	}
}

// A range at its cap keeps its better work: a direct compromise block
// takes the position of the range's newest general block.
func TestRangeShareCapDirectDisplacesGeneral(t *testing.T) {
	f := shareFixture(t)
	ids := f.capRange(admission.SeverityCritical)
	direct := f.arrive(f.arrival(evidenceSpec{producer: f.mail, check: "mail_takeover", target: "2001:db8:1::ff00", cursor: "direct", severity: admission.SeverityCritical}))[0]
	if direct.Err != nil || !direct.Created {
		t.Fatalf("direct arrival at the cap = %+v", direct)
	}
	f.wantEnded(ids, ids[127])
}

// A higher tier displaces the range's newest lowest-tier block.
func TestRangeShareCapTierDisplaces(t *testing.T) {
	f := shareFixture(t)
	ids := f.capRange(admission.SeverityWarning)
	if created, _ := f.floodAt(admission.SeverityCritical, "2001:db8:1::%x", 200, 1); len(created) != 1 {
		t.Fatal("a Critical arrival was refused by Warning work")
	}
	f.wantEnded(ids, ids[127])
}

// Equal work never displaces: the arrival is the newest.
func TestRangeShareCapEqualRefuses(t *testing.T) {
	f := shareFixture(t)
	ids := f.capRange(admission.SeverityHigh)
	if _, refused := f.floodAt(admission.SeverityHigh, "2001:db8:1::%x", 200, 1); refused != 1 {
		t.Fatal("an equal arrival was not refused at the cap")
	}
	f.wantEnded(ids)
}

// A block in flight holds its position: the next one goes instead.
func TestRangeShareCapFixedNeverVictim(t *testing.T) {
	f := shareFixture(t)
	ids := f.capRange(admission.SeverityWarning)
	if _, _, granted, err := f.l.Reserve(ids[127], admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil || !granted {
		t.Fatalf("reserving the newest block: %v %v", granted, err)
	}
	if created, _ := f.floodAt(admission.SeverityCritical, "2001:db8:1::%x", 200, 1); len(created) != 1 {
		t.Fatal("a Critical arrival was refused")
	}
	if c := f.candidateOf(ids[127]); c.State.Terminal() {
		t.Fatalf("the block in flight ended as %s", c.Reason)
	}
	queued := ids[:127]
	var victim admission.CandidateID
	for _, id := range queued {
		if f.candidateOf(id).State.Terminal() {
			victim = id
		}
	}
	if victim == "" {
		t.Fatal("no queued block gave way")
	}
	f.wantEnded(queued, victim)
}

// A preview upgrade competes for its range position as a new block does:
// its better roots displace the range's newest weakest block.
func TestRangeShareCapUpgradeDisplaces(t *testing.T) {
	f := shareFixture(t)
	ids := f.capRange(admission.SeverityWarning)
	preview := f.arrival(evidenceSpec{target: "2001:db8:1::ff00", cursor: "preview", severity: admission.SeverityWarning})
	preview.Request.Preview = true
	first := f.arrive(preview)[0]
	if first.Err != nil || !first.Created {
		t.Fatalf("preview at the cap = %+v", first)
	}
	f.wantEnded(ids)
	up := f.arrive(f.arrival(evidenceSpec{target: "2001:db8:1::ff00", cursor: "execute", severity: admission.SeverityCritical}))[0]
	if up.Err != nil || up.Candidate != first.Candidate || f.candidateOf(first.Candidate).Preview {
		t.Fatalf("upgrade at the cap = %+v", up)
	}
	f.wantEnded(ids, ids[127])
}
