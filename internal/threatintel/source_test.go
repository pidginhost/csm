package threatintel

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAggregator_UsesHighestScore(t *testing.T) {
	a := NewAggregator()
	a.Register(stubSource{name: "abuseipdb", score: 80})
	a.Register(stubSource{name: "rspamd", score: 40})

	got, err := a.Score(context.Background(), "1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	if got.AggregatedScore != 80 {
		t.Fatalf("expected highest=80, got %d", got.AggregatedScore)
	}
	if len(got.Sources) != 2 {
		t.Fatalf("expected 2 sources, got %d", len(got.Sources))
	}
}

func TestAggregator_OneSourceErrorDoesNotKillRest(t *testing.T) {
	a := NewAggregator()
	a.Register(stubSource{name: "abuseipdb", score: 80})
	a.Register(stubSource{name: "broken", err: errStubFailed})

	got, err := a.Score(context.Background(), "1.2.3.4")
	if err != nil {
		t.Fatal(err) // aggregator should swallow per-source errors
	}
	if got.AggregatedScore != 80 {
		t.Fatalf("expected score=80, got %d", got.AggregatedScore)
	}
}

func TestAggregator_ZeroScoreIsNoSignal(t *testing.T) {
	a := NewAggregator()
	a.Register(stubSource{name: "rspamd", score: 0})
	a.Register(stubSource{name: "abuseipdb", score: 60})

	got, err := a.Score(context.Background(), "1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	if got.AggregatedScore != 60 {
		t.Fatalf("expected the zero from rspamd to leave 60, got %d", got.AggregatedScore)
	}
}

func TestAggregator_AllZeroIsZero(t *testing.T) {
	a := NewAggregator()
	a.Register(stubSource{name: "a", score: 0})
	a.Register(stubSource{name: "b", score: 0})

	got, err := a.Score(context.Background(), "1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	if got.AggregatedScore != 0 {
		t.Fatalf("expected 0, got %d", got.AggregatedScore)
	}
}

func TestAggregator_ExpiryFollowsDecidingScore(t *testing.T) {
	early, late := time.Unix(1000, 0), time.Unix(2000, 0)
	for _, tc := range []struct {
		name string
		a, b expiringSource
		want time.Time
	}{
		{"higher score expires later", expiringSource{"a", 90, late}, expiringSource{"b", 40, early}, late},
		{"higher score expires earlier", expiringSource{"a", 90, early}, expiringSource{"b", 40, late}, early},
		{"higher score has no expiry", expiringSource{"a", 90, time.Time{}}, expiringSource{"b", 40, early}, time.Time{}},
		{"equal scores", expiringSource{"a", 90, late}, expiringSource{"b", 90, early}, early},
		{"equal scores, one without expiry", expiringSource{"a", 90, late}, expiringSource{"b", 90, time.Time{}}, late},
	} {
		for _, order := range [][2]expiringSource{{tc.a, tc.b}, {tc.b, tc.a}} {
			agg := NewAggregator()
			agg.Register(order[0])
			agg.Register(order[1])
			got, err := agg.Score(context.Background(), "192.0.2.4")
			if err != nil {
				t.Fatal(err)
			}
			if got.AggregatedScore != 90 || !got.Expires.Equal(tc.want) {
				t.Errorf("%s, %s first: score %d expires %v, want 90 and %v", tc.name, order[0].name, got.AggregatedScore, got.Expires, tc.want)
			}
		}
	}
}

type expiringSource struct {
	name    string
	score   int
	expires time.Time
}

func (s expiringSource) Name() string { return s.name }
func (s expiringSource) Score(context.Context, string) (int, error) {
	return s.score, nil
}
func (s expiringSource) scoreWithExpiry(context.Context, string) (int, time.Time, error) {
	return s.score, s.expires, nil
}

type stubSource struct {
	name  string
	score int
	err   error
}

func (s stubSource) Name() string { return s.name }
func (s stubSource) Score(_ context.Context, _ string) (int, error) {
	return s.score, s.err
}

var errStubFailed = errors.New("boom")
