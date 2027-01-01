package admission

import (
	"bytes"
	"math"
	"reflect"
	"testing"
	"time"
)

// The optional selected lifetime survives encoding and keeps the same
// storage bound. Existing rows with no lifetime remain byte-for-byte equal.
func TestCandidatePreviewLifetimeCodec(t *testing.T) {
	for _, ttl := range []time.Duration{0, 7 * 24 * time.Hour, time.Duration(math.MaxInt64)} {
		c := queuedCandidate(t)
		c.PreviewTTL = ttl
		data, err := c.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		back, err := UnmarshalCandidate(data)
		if err != nil || !reflect.DeepEqual(back, c) {
			t.Fatalf("lifetime %v round trip = %+v, %v", ttl, back, err)
		}
		bound, err := c.MaxBytes()
		if err != nil || bound > MaxCandidateBytes || len(data) > bound {
			t.Fatalf("lifetime %v: actual %d, bound %d, %v", ttl, len(data), bound, err)
		}
		if ttl == 0 && bytes.Contains(data, []byte(`"preview_ttl"`)) {
			t.Fatal("an existing row gained an optional lifetime field")
		}
	}
	c := queuedCandidate(t)
	c.PreviewTTL = -time.Second
	rec, err := queuedCandidate(t).record()
	if err != nil {
		t.Fatal(err)
	}
	rec.PreviewTTL = int64(c.PreviewTTL)
	assertCandidateRefused(t, c, rec)
}

func TestCandidateBlockRequestTime(t *testing.T) {
	first := queuedCandidate(t)
	for _, delay := range []time.Duration{0, time.Minute} {
		c := first
		if delay == 0 {
			c.RequestLease = c.FirstQueued.Add(time.Hour)
		} else {
			c.RequestDelay, c.Transitions = delay, 2
		}
		data, err := c.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		got, err := UnmarshalCandidate(data)
		if err != nil || !reflect.DeepEqual(got, c) {
			t.Fatalf("request time round trip = %+v, %v, want %+v", got, err, c)
		}
		if size, err := c.MaxBytes(); err != nil || size > MaxCandidateBytes || size < len(data) {
			t.Fatalf("request time size = %d, bound %d, %v", len(data), size, err)
		}
	}
	for _, delay := range []time.Duration{-1, first.AgeOut.Sub(first.FirstQueued)} {
		c := first
		c.Transitions = 2
		rec, err := c.record()
		if err != nil {
			t.Fatal(err)
		}
		c.RequestDelay, rec.RequestDelay = delay, delay
		assertCandidateRefused(t, c, rec)
	}
	c := first
	c.RequestLease = c.FirstQueued.Add(time.Minute)
	c.Transitions = 2
	rec, err := c.record()
	if err != nil {
		t.Fatal(err)
	}
	c.RequestDelay, rec.RequestDelay = time.Minute, time.Minute
	assertCandidateRefused(t, c, rec)
	c = first
	c.Key.Kind, c.Scope.Effect = KindChallenge, KindChallenge.Effect()
	rec, err = c.record()
	if err != nil {
		t.Fatal(err)
	}
	c.RequestLease, rec.RequestLease = t0, t0.UnixNano()
	assertCandidateRefused(t, c, rec)
	c = first
	c.State, c.Disposition, c.Transitions = StateDryRun, DispositionDryRun, 2
	rec, err = c.record()
	if err != nil {
		t.Fatal(err)
	}
	c.RequestDelay, rec.RequestDelay = time.Minute, time.Minute
	assertCandidateRefused(t, c, rec)
	c = first
	c.State, c.Attempts, c.ExpiresAt, c.Transitions = StateReserved, 1, first.FirstQueued.Add(time.Hour), 2
	rec, err = c.record()
	if err != nil {
		t.Fatal(err)
	}
	c.RequestLease, rec.RequestLease = t0, t0.UnixNano()
	assertCandidateRefused(t, c, rec)
}
