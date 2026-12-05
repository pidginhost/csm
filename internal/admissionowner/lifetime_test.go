package admissionowner

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
)

// A first attempt lasts its entry's lifetime, up to the long lifetime or
// the block expiry when that is longer.
func TestExpiryOfKeepsEachEntrysLifetime(t *testing.T) {
	for _, tc := range []struct {
		lease, ttl, want time.Duration
	}{
		{24 * time.Hour, time.Hour, time.Hour},
		{24 * time.Hour, 7 * 24 * time.Hour, 7 * 24 * time.Hour},
		{24 * time.Hour, 90 * 24 * time.Hour, admission.LongLifetime},
		{60 * 24 * time.Hour, 90 * 24 * time.Hour, 60 * 24 * time.Hour},
	} {
		f := newOwnerFixture(t)
		p := validPolicy(1)
		p.BlockExpiry = tc.lease
		o, _, _ := policyOwner(t, f, newFakeBlocks(), p)
		turn(t, o)
		now := f.host.now()
		var got time.Duration
		if err := o.do(func() error {
			got = o.expiryOf(admission.Candidate{Key: admission.CandidateKey{Kind: admission.KindBlockIP}, PreviewTTL: tc.ttl}, now).Sub(now)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("lease %v, lifetime %v: expiry in %v, want %v", tc.lease, tc.ttl, got, tc.want)
		}
	}
}

// A dry-run forecast models a block with its entry's lifetime.
func TestForecastModelsPerEntryLifetime(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	o, _, _ := policyOwner(t, f, newFakeBlocks(), dryPolicy(1))
	queuedRequest(t, o, p, f.host, "192.0.2.40", "offset=40", func(req *admission.CandidateRequest) { req.PreviewTTL = 7 * 24 * time.Hour })
	turn(t, o)
	if fc := forecastOf(t, o); !fc.entries["192.0.2.40"].expires.Equal(f.host.now().Add(7 * 24 * time.Hour)) {
		t.Fatalf("forecast = %+v; want the week the entry asked for", fc)
	}
}

// Review focus 4: an unknown attempt that outlasts the lease is checked
// once the lease has passed. Gone, it retires early and frees its slot and
// target. Still held, it waits for its expiry, not a minute.
func TestOwnerDrainsAnUnknownLongerThanTheLease(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, _, mono := policyOwner(t, f, blocks, validPolicy(1))
	turn(t, o)
	blocks.set(func(b *fakeBlocks) {
		b.results["192.0.2.41"] = firewall.BlockResult{Effect: firewall.BlockUnknown}
		b.results["192.0.2.42"] = firewall.BlockResult{Effect: firewall.BlockUnknown}
		b.present["192.0.2.42"] = true
	})
	week := func(req *admission.CandidateRequest) { req.PreviewTTL = 7 * 24 * time.Hour }
	gone := queuedRequest(t, o, p, f.host, "192.0.2.41", "offset=41", week)
	held := queuedRequest(t, o, p, f.host, "192.0.2.42", "offset=42", week)
	turn(t, o)
	if err := o.do(o.deliverAudit); err != nil {
		t.Fatal(err)
	}
	mono.advance(25 * time.Hour)
	f.host.advance(25 * time.Hour)
	turn(t, o)
	if a := attemptOf(t, o, candidate(t, o, gone)); !a.Retired {
		t.Fatalf("gone unknown after the lease = %+v; want retired", a)
	}
	if a := attemptOf(t, o, candidate(t, o, held)); a.Retired {
		t.Fatalf("held unknown = %+v; its element remains", a)
	}
	calls := len(blocks.retireCalls())
	mono.advance(2 * time.Minute)
	f.host.advance(2 * time.Minute)
	turn(t, o)
	if got := len(blocks.retireCalls()); got != calls {
		t.Fatalf("engine asked %d more times before the held unknown's expiry", got-calls)
	}
}
