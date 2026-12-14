package store

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"reflect"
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
// summary. Recording the reason marks the ledger.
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

// Only an executing reservation records a range: an observe preview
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
	reserved := f.queuedAt("203.0.113.11")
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
	f.putMetaFeatures(binary.BigEndian.AppendUint64(nil, bits|1<<10))
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != ErrAdmissionSchema {
		t.Fatalf("a newer feature bit: %v, want %v", err, ErrAdmissionSchema)
	}
}
