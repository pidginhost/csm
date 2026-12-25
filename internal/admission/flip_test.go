package admission

import (
	"testing"
	"time"
)

// A flipped shape runs under admission. Its name still labels the previews
// stamped before the flip, so older rows keep reading the same.
func TestOnlyTheIncidentWeekHasFlipped(t *testing.T) {
	const day = 24 * time.Hour
	for _, tc := range []struct {
		entry    Entry
		lifetime time.Duration
		executes bool
		name     string
	}{
		{EntryIncident, IncidentSecondLifetime, true, FlipIncident7d},
		{EntryIncidentSpray, IncidentSecondLifetime, true, FlipIncident7d},
		{EntryIncident, LongLifetime, false, FlipLong},
		{EntryIncidentSpray, LongLifetime, false, FlipLong},
		{EntryIncident, day, false, ""},
		{EntryIncident, 0, false, ""},
		{EntryIncident, -IncidentSecondLifetime, false, ""},
		{EntryScan, IncidentSecondLifetime, false, FlipMailLoginSpray},
		{EntryCentral, day, false, FlipCentralDay},
		{EntryCentral, IncidentSecondLifetime, false, ""},
		{EntryChallengeTimeout, IncidentSecondLifetime, false, ""},
	} {
		if got := Executes(tc.entry, tc.lifetime); got != tc.executes {
			t.Errorf("Executes(%v, %v) = %v, want %v", tc.entry, tc.lifetime, got, tc.executes)
		}
		if got := StampedPreviewFlip(tc.entry, tc.lifetime); got != tc.name {
			t.Errorf("StampedPreviewFlip(%v, %v) = %q, want %q", tc.entry, tc.lifetime, got, tc.name)
		}
	}
}
