package incident

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// The third and later rungs last the long lifetime; none is permanent.
func TestLaterRungsLastTheLongLifetime(t *testing.T) {
	for attempt := 3; attempt <= 5; attempt++ {
		if got := blockTTLForAttempt(attempt, time.Hour); got != admission.LongLifetime {
			t.Fatalf("rung %d lasts %v, want %v", attempt, got, admission.LongLifetime)
		}
	}
}

// A permanent ladder entry from an older build never lapses, so nothing
// re-requests or shortens it.
func TestOlderPermanentRungNeverLapses(t *testing.T) {
	old := AutoBlockState{Count: 3, LastAt: time.Unix(1_700_000_000, 0)}
	if old.lapsed(old.LastAt.Add(10 * 365 * 24 * time.Hour)) {
		t.Fatal("permanent ladder entry lapsed")
	}
}
