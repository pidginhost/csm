package admission

import (
	"testing"
	"time"
)

// A lifted line takes its next generation whatever the observation's time:
// central intelligence withdrew the block, so no local observation was
// ever answered by it. An ended line still needs a later observation.
func TestPlaceStartsANewGenerationAfterALift(t *testing.T) {
	line := episodeLine(t, KindBlockIP, 3, 1)
	line.Observed = t0.Add(20 * time.Minute)
	cur := place(t, nil, nil, KindBlockIP, t0, false).Episode.WithLine(line)
	at := t0.Add(10 * time.Minute)
	p := place(t, &cur, []LineState{LineLifted}, KindBlockIP, at, false)
	if p.Answered || p.Generation != 4 || p.Episode.ID != cur.ID {
		t.Fatalf("after a lift: %+v", p)
	}
	_, err := Place(&cur, []LineState{LineEnded}, KindBlockIP, at, wallClock(at, false), sequenceIDs(t))
	if reason, ok := ReasonOf(err); !ok || reason != ReasonStale {
		t.Fatalf("an ended line with an older observation = %v, want stale", err)
	}
}
