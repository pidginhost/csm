package admissionowner

import (
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

const day = 24 * time.Hour

// previewFlipCases name the flip of every block shape a live host
// previews, on both sides of the lease. The week step of an incident
// ladder moved to execution, so no lease previews it.
var previewFlipCases = []struct {
	entry           admission.Entry
	lifetime, lease time.Duration
	flip            string
}{
	{admission.EntryIncident, day, day, ""},
	{admission.EntryIncident, day, time.Hour, ""},
	{admission.EntryIncident, 7 * day, day, ""},
	{admission.EntryIncident, 7 * day, time.Hour, ""},
	{admission.EntryIncident, 7 * day, 7 * day, ""},
	{admission.EntryIncident, 7*day + time.Nanosecond, day, ""},
	{admission.EntryIncident, admission.LongLifetime, day, admission.FlipLong},
	{admission.EntryIncident, admission.LongLifetime, 7 * day, admission.FlipLong},
	{admission.EntryIncident, admission.LongLifetime, admission.LongLifetime, ""},
	{admission.EntryIncident, admission.LongLifetime, 40 * day, ""},
	{admission.EntryIncident, admission.LongLifetime + day, day, ""},
	{admission.EntryIncident, 0, day, ""},
	{admission.EntryIncident, -day, day, ""},
	{admission.EntryIncident, 7 * day, 0, ""},
	{admission.EntryIncident, 7 * day, -time.Hour, ""},
	{admission.EntryIncidentSpray, day, day, ""},
	{admission.EntryIncidentSpray, 7*day - time.Nanosecond, day, ""},
	{admission.EntryIncidentSpray, 7 * day, day, ""},
	{admission.EntryIncidentSpray, admission.LongLifetime, day, admission.FlipLong},
	{admission.EntryIncidentSpray, admission.LongLifetime, admission.LongLifetime, ""},
	{admission.EntryCentral, day, 12 * time.Hour, admission.FlipCentralDay},
	{admission.EntryCentral, day, day, ""},
	{admission.EntryCentral, 2 * day, day, ""},
	{admission.EntryCentral, day, 0, ""},
	{admission.EntryCentral, 0, 12 * time.Hour, ""},
	{admission.EntryScan, 0, day, ""},
	{admission.EntryScan, -time.Hour, day, ""},
	{admission.EntryScan, time.Hour, day, admission.FlipMailLoginSpray},
	{admission.EntryScan, day, day, admission.FlipMailLoginSpray},
	{admission.EntryScan, 30 * day, day, admission.FlipMailLoginSpray},
	{admission.EntryScan, 30 * day, 0, admission.FlipMailLoginSpray},
	{admission.EntryChallengeTimeout, 2 * day, day, ""},
	{admission.EntryPermblock, admission.LongLifetime, day, ""},
	{admission.EntryMailSubnet, 7 * day, day, ""},
}

func TestPreviewFlipNamesEachPreviewedShape(t *testing.T) {
	for _, tc := range previewFlipCases {
		if got := PreviewFlip(tc.entry, tc.lifetime, tc.lease); got != tc.flip {
			t.Errorf("PreviewFlip(%v, %v, %v) = %q, want %q", tc.entry, tc.lifetime, tc.lease, got, tc.flip)
		}
	}
}

// Flip keys are persisted in action log rows, so their names never change.
func TestPreviewFlipKeysAreStable(t *testing.T) {
	want := []string{"incident_7d", "long", "mail_login_spray", "central_day"}
	if got := admission.PreviewFlips(); !slices.Equal(got, want) {
		t.Fatalf("PreviewFlips() = %q, want %q", got, want)
	}
}

func TestExecutesBlockAgreesWithPreviewFlip(t *testing.T) {
	for _, tc := range previewFlipCases {
		if tc.lease <= 0 {
			continue // a live policy always has a positive block expiry
		}
		f := newOwnerFixture(t)
		p := validPolicy(1)
		p.BlockExpiry = tc.lease
		o, _, _ := policyOwner(t, f, newFakeBlocks(), p)
		turn(t, o)
		incident := tc.entry == admission.EntryIncident || tc.entry == admission.EntryIncidentSpray
		within := tc.lifetime == 0 || tc.lifetime <= tc.lease || (incident && tc.lifetime == 7*day)
		want := slices.Contains(p.ExecutableEntries, tc.entry) && within
		if tc.flip != "" && tc.entry != admission.EntryScan && want {
			t.Fatalf("case %v %v %v names a derived flip but executes", tc.entry, tc.lifetime, tc.lease)
		}
		if live, executes := o.ExecutesBlock(tc.entry, tc.lifetime); !live || executes != want {
			t.Errorf("ExecutesBlock(%v, %v) at lease %v = %v, %v; want true, %v", tc.entry, tc.lifetime, tc.lease, live, executes, want)
		}
		o.Stop()
	}
}

func TestExceedsLeasePreservesLifetimeBounds(t *testing.T) {
	for _, lease := range []time.Duration{-day, 0, day} {
		for _, lifetime := range []time.Duration{-day, 0, time.Hour, day, day + time.Nanosecond} {
			want := lifetime != 0 && lease > 0 && lifetime > lease
			if got := exceedsLease(lifetime, lease); got != want {
				t.Errorf("exceedsLease(%v, %v) = %v, want %v", lifetime, lease, got, want)
			}
		}
	}
}

// The week step of both incident ladders runs under any lease. Every other
// shape longer than the lease is still previewed, named or not.
func TestOnlyTheWeekStepOutrunsTheLease(t *testing.T) {
	f := newOwnerFixture(t)
	o, _, _ := policyOwner(t, f, newFakeBlocks(), validPolicy(1))
	turn(t, o)
	defer o.Stop()
	for _, tc := range []struct {
		entry    admission.Entry
		lifetime time.Duration
		executes bool
	}{
		{admission.EntryIncident, 7 * day, true},
		{admission.EntryIncidentSpray, 7 * day, true},
		{admission.EntryIncident, 7*day - time.Nanosecond, false},
		{admission.EntryIncident, 7*day + time.Nanosecond, false},
		{admission.EntryIncident, admission.LongLifetime, false},
		{admission.EntryIncidentSpray, admission.LongLifetime, false},
		{admission.EntryChallengeTimeout, 7 * day, false},
		{admission.EntryCentral, 7 * day, false},
	} {
		if live, executes := o.ExecutesBlock(tc.entry, tc.lifetime); !live || executes != tc.executes {
			t.Errorf("ExecutesBlock(%v, %v) = %v, %v; want true, %v", tc.entry, tc.lifetime, live, executes, tc.executes)
		}
	}
}
