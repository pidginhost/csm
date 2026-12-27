// Package threatintel defines a pluggable interface for IP reputation
// providers and an Aggregator that combines their scores. CSM uses this
// to consult AbuseIPDB plus optional rspamd / upstream sources without
// hardcoding multiple lookup paths in the reputation check.
package threatintel

import (
	"context"
	"time"
)

// Source is a single scoring provider. Score returns 0..100 (higher is
// worse). A source that has no opinion on the IP must return 0, nil.
// Errors are per-source and non-fatal at the aggregator level (other
// sources still run).
type Source interface {
	Name() string
	Score(ctx context.Context, ip string) (int, error)
}

// Aggregator runs every registered source and keeps the highest score.
type Aggregator struct {
	sources []Source
}

// NewAggregator constructs an empty Aggregator.
func NewAggregator() *Aggregator { return &Aggregator{} }

// Register adds a Source to the aggregator. Order matters only for the
// `Sources` field of Result (which preserves registration order); the
// aggregated score is order-independent.
func (a *Aggregator) Register(s Source) { a.sources = append(a.sources, s) }

// Result holds the aggregated value and per-source breakdown.
type Result struct {
	AggregatedScore int            `json:"aggregated_score"`
	Sources         map[string]int `json:"sources"`
	// Expires belongs to the source that decided the score, or is the
	// earliest among sources that tie for it. Zero means no expiry.
	Expires time.Time `json:"-"`
}

// Score queries every registered source. Per-source errors are swallowed
// (the source contributes "no signal"). The aggregated score is the highest
// one, so a source can never clear an address that another one lists.
func (a *Aggregator) Score(ctx context.Context, ip string) (Result, error) {
	out := Result{Sources: map[string]int{}}
	for _, s := range a.sources {
		var score int
		var expires time.Time
		var err error
		if bounded, ok := s.(interface {
			scoreWithExpiry(context.Context, string) (int, time.Time, error)
		}); ok {
			score, expires, err = bounded.scoreWithExpiry(ctx, ip)
		} else {
			score, err = s.Score(ctx, ip)
		}
		if err != nil {
			continue
		}
		out.Sources[s.Name()] = score
		if score > out.AggregatedScore {
			out.AggregatedScore, out.Expires = score, expires
		} else if score > 0 && score == out.AggregatedScore && !expires.IsZero() && (out.Expires.IsZero() || expires.Before(out.Expires)) {
			out.Expires = expires
		}
	}
	return out, nil
}
