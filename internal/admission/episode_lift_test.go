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
	line.VerifiedGeneration = line.Generation
	now := wallClock(t0.Add(time.Minute), false)
	cur := Episode{ID: testEpisode(t, episodeA), Last: line.Observed, Lines: []EpisodeLine{line}}
	cur, err := cur.Close(t0.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	at := line.Observed.Add(-time.Minute)
	p, err := Place(&cur, []LineState{LineLifted}, KindBlockIP, at, now, sequenceIDs(t))
	if err != nil || p.Answered || p.Generation != 4 || p.Episode.ID != cur.ID || !p.Episode.Last.Equal(cur.Last) {
		t.Fatalf("after a lift: %+v, %v", p, err)
	}
	_, err = Place(&cur, []LineState{LineEnded}, KindBlockIP, at, now, sequenceIDs(t))
	if reason, ok := ReasonOf(err); !ok || reason != ReasonStale {
		t.Fatalf("an ended line with an older observation = %v, want stale", err)
	}
}
