package store

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

func TestReputationPinUsesPublishedIntel(t *testing.T) {
	f := newLedgerFixture(t)
	e := f.mint(evidenceSpec{producer: f.rep, check: "reputation"})
	if _, err := f.l.PublishEvidence(e); err != nil {
		t.Fatal(err)
	}
	s := ReputationSighting{ID: e.Observation().EvidenceID(e.Producer(), e.Check(), e.Target()), At: e.ObservedAt()}
	proposed := admission.IntelRef{Source: "other", Expires: f.wall.Add(time.Hour)}
	claims := map[ReputationSighting]admission.IntelRef{s: proposed}
	if err := f.db.PinReputationIntel(claims, f.wall.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	published, _ := e.Intel()
	if pinned := claims[s]; pinned.Source != published.Source || !pinned.Expires.Equal(published.Expires) {
		t.Fatalf("pin = %+v, want the published intel %+v", pinned, published)
	}
}

func TestReputationPinsSurviveRestartAndRetireBySighting(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// One stays on the inclusive lower edge of the sighting window.
	cutoff := time.Now().UTC()
	stale := ReputationSighting{ID: "ev_00000000000000000000000000000001", At: cutoff.Add(-time.Nanosecond)}
	live := ReputationSighting{ID: "ev_00000000000000000000000000000002", At: cutoff}
	first := admission.IntelRef{Source: "first", Expires: cutoff.Add(time.Minute)}
	if err = db.PinReputationIntel(map[ReputationSighting]admission.IntelRef{stale: first, live: first}, stale.At); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	second := admission.IntelRef{Source: "second", Expires: cutoff.Add(time.Hour)}
	claims := map[ReputationSighting]admission.IntelRef{live: second}
	if err = db.PinReputationIntel(claims, cutoff); err != nil {
		t.Fatal(err)
	}
	if pinned := claims[live]; pinned.Source != first.Source || !pinned.Expires.Equal(first.Expires) {
		t.Fatalf("restart or prune lost the pin on the window edge: %+v", pinned)
	}
	// Moving the test clock back makes the retired sighting eligible again.
	claims = map[ReputationSighting]admission.IntelRef{stale: second}
	if err = db.PinReputationIntel(claims, stale.At); err != nil || claims[stale].Source != second.Source {
		t.Fatalf("old pin survived pruning: %+v, %v", claims[stale], err)
	}
}
