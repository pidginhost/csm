package admissionowner

import (
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

const day = 24 * time.Hour

// previewFlipCases name the flip of every block shape a live host
// previews, on both sides of the lease.
var previewFlipCases = []struct {
	entry           admission.Entry
	lifetime, lease time.Duration
	flip            string
}{
	{admission.EntryIncident, day, day, ""},
	{admission.EntryIncident, 7 * day, day, admission.FlipIncident7d},
	{admission.EntryIncident, 7 * day, 7 * day, ""},
	{admission.EntryIncident, admission.LongLifetime, day, admission.FlipLong},
	{admission.EntryIncident, admission.LongLifetime, 7 * day, admission.FlipLong},
	{admission.EntryIncident, admission.LongLifetime, admission.LongLifetime, ""},
	{admission.EntryIncident, admission.LongLifetime, 40 * day, ""},
	{admission.EntryIncident, 0, day, ""},
	{admission.EntryIncident, 7 * day, 0, ""},
	{admission.EntryIncident, 7 * day, -time.Hour, ""},
	{admission.EntryIncidentSpray, day, day, ""},
	{admission.EntryIncidentSpray, 7 * day, day, admission.FlipIncident7d},
	{admission.EntryIncidentSpray, admission.LongLifetime, day, admission.FlipLong},
	{admission.EntryIncidentSpray, admission.LongLifetime, admission.LongLifetime, ""},
	{admission.EntryCentral, day, 12 * time.Hour, admission.FlipCentralDay},
	{admission.EntryCentral, day, day, ""},
	{admission.EntryCentral, day, 0, ""},
	{admission.EntryCentral, 0, 12 * time.Hour, ""},
	{admission.EntryScan, 0, day, ""},
	{admission.EntryScan, time.Hour, day, ""},
	{admission.EntryScan, day, day, ""},
	{admission.EntryScan, 30 * day, day, admission.FlipMailLoginSpray},
	{admission.EntryScan, 30 * day, 0, ""},
	{admission.EntryChallengeTimeout, 2 * day, day, ""},
	{admission.EntryPermblock, admission.LongLifetime, day, ""},
	{admission.EntryMailSubnet, 7 * day, day, ""},
}

func TestPreviewFlipNamesEachPreviewedShape(t *testing.T) {
	for _, tc := range previewFlipCases {
		if got := previewFlip(tc.entry, tc.lifetime, tc.lease); got != tc.flip {
			t.Errorf("previewFlip(%v, %v, %v) = %q, want %q", tc.entry, tc.lifetime, tc.lease, got, tc.flip)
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

// A live owner executes a block exactly when its entry is executable and
// its lifetime fits the lease; every block that names a flip previews.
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
		fits := tc.lifetime <= 0 || tc.lifetime <= tc.lease
		want := slices.Contains(p.ExecutableEntries, tc.entry) && fits
		if tc.flip != "" && want {
			t.Fatalf("case %v %v %v names a flip but executes", tc.entry, tc.lifetime, tc.lease)
		}
		if live, executes := o.ExecutesBlock(tc.entry, tc.lifetime); !live || executes != want {
			t.Errorf("ExecutesBlock(%v, %v) at lease %v = %v, %v; want true, %v", tc.entry, tc.lifetime, tc.lease, live, executes, want)
		}
		o.Stop()
	}
}
