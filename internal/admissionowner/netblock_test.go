package admissionowner

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// An epoch published again with another netblock rule is another policy.
func TestExecutionPolicySameComparesTheNetblockRule(t *testing.T) {
	p, q := validPolicy(1), validPolicy(1)
	q.Netblock = admission.NetblockPolicy{Enabled: true, Threshold: 3, Window: admission.HistoryRetention}
	if p.same(q) {
		t.Fatal("another netblock rule is the same policy")
	}
}

// The netblock rule reaches the ledger with each live policy, so a reload
// turns the index on without a restart. The C2 lookup reaches it from the
// options: a listed address's verified block is never indexed.
func TestOwnerIndexesVerifiedBlocksUnderTheNetblockRule(t *testing.T) {
	for _, listed := range []bool{false, true} {
		p := withTestRegistry(t)
		f := newOwnerFixture(t)
		r := &policyReader{p: validPolicy(1)}
		opts := executeOptions(f, newFakeBlocks())
		opts.Policy = r.read
		second := netip.MustParseAddr("203.0.113.2")
		opts.C2Listed = func(a netip.Addr) bool { return listed && a == second }
		o := f.start(opts)
		mono := heldMono(t, o)
		turn(t, o)
		verify := func(addr, cursor string) {
			t.Helper()
			id := queuedRequest(t, o, p, f.host, addr, cursor, nil)
			// The turn schedules at a later reading.
			mono.advance(time.Minute)
			f.host.advance(time.Minute)
			turn(t, o)
			if c := candidate(t, o, id); c.State != admission.StateVerified {
				t.Fatalf("block of %s = %v, want verified", addr, c.State)
			}
		}
		verify("203.0.113.1", "first")
		if f.db.HasBucket("adm:netblock") {
			t.Fatal("a verified block was indexed with the rule off")
		}
		next := validPolicy(2)
		next.Netblock = admission.NetblockPolicy{Enabled: true, Threshold: 3, Window: admission.HistoryRetention}
		r.publish(next)
		if err := o.Reload(); err != nil {
			t.Fatal(err)
		}
		verify(second.String(), "second")
		if got := f.db.HasBucket("adm:netblock"); got == listed {
			t.Fatalf("listed %v: index written = %v", listed, got)
		}
	}
}

// A netblock range the ledger derives from verified blocks is a preview
// unless the live policy lists the netblock entry among those admission
// executes.
func TestOwnerNetblockRangeExecutesOnlyWhenListed(t *testing.T) {
	for _, listed := range []bool{false, true} {
		p := withTestRegistry(t)
		f := newOwnerFixture(t)
		policy := validPolicy(1)
		policy.Netblock = admission.NetblockPolicy{Enabled: true, Threshold: 3, Window: admission.HistoryRetention}
		if listed {
			policy.ExecutableEntries = append(policy.ExecutableEntries, admission.EntryNetblock)
		}
		opts := executeOptions(f, newFakeBlocks())
		opts.Policy = func() ExecutionPolicy { return policy }
		o := f.start(opts)
		mono := heldMono(t, o)
		turn(t, o)
		for _, addr := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
			id := queuedRequest(t, o, p, f.host, addr, "block-"+addr, nil)
			mono.advance(time.Minute)
			f.host.advance(time.Minute)
			turn(t, o)
			if c := candidate(t, o, id); c.State != admission.StateVerified {
				t.Fatalf("block of %s = %v, want verified", addr, c.State)
			}
		}
		var ranges []admission.Candidate
		for _, c := range queuedCandidates(t, o) {
			if c.Entry == admission.EntryNetblock {
				ranges = append(ranges, c)
			}
		}
		if len(ranges) != 1 || ranges[0].Key.Target.Key() != "net:203.0.113.0/24" || ranges[0].Preview == listed {
			t.Fatalf("listed %v: netblock ranges = %+v", listed, ranges)
		}
	}
}

// A restart can drain a local claim before the first scheduling turn.
// A dry run still accepts the claim but must leave rollback available.
func TestNetblockClaimBeforeFirstTurn(t *testing.T) {
	for _, dry := range []bool{false, true} {
		p := blockMetricsRegistry(t)
		f := newOwnerFixture(t)
		opts := executeOptions(f, newFakeBlocks())
		o := f.start(opts)
		const addr = "192.0.2.81"
		centralBlock(t, o, p, f, addr)
		o.Stop()

		policy := validPolicy(1)
		policy.Netblock = admission.NetblockPolicy{Enabled: true, Threshold: 3, Window: admission.HistoryRetention}
		policy.DryRun = dry
		opts.Policy = func() ExecutionPolicy { return policy }
		var claims []admission.BlockClaim
		opts.Claimed = func(cs []admission.BlockClaim) { claims = append(claims, cs...) }
		o = f.start(opts)
		submitObservation(t, o, p, addr, "offset=2", f.host.now())
		if err := o.do(o.drain); err != nil {
			t.Fatal(err)
		}
		if len(claims) != 1 || claims[0].IP != addr {
			t.Fatalf("first drain claims = %+v, want only %s", claims, addr)
		}
		if got := f.db.HasBucket("adm:netblock"); got == dry {
			t.Errorf("dry run %v: first claim indexed = %v", dry, got)
		}
	}
}

// A refused policy holds execution, so it also stops the netblock rule the
// policy before it installed, even for a claim on a once-live ledger.
func TestNetblockClaimUnderRefusedPolicy(t *testing.T) {
	p := blockMetricsRegistry(t)
	f := newOwnerFixture(t)
	policy := validPolicy(1)
	policy.Netblock = admission.NetblockPolicy{Enabled: true, Threshold: 3, Window: admission.HistoryRetention}
	r := &policyReader{p: policy}
	opts := executeOptions(f, newFakeBlocks())
	opts.Policy = r.read
	var claims []admission.BlockClaim
	opts.Claimed = func(cs []admission.BlockClaim) { claims = append(claims, cs...) }
	o := f.start(opts)
	const addr = "192.0.2.82"
	centralBlock(t, o, p, f, addr)

	refused := policy
	refused.Epoch, refused.BlockExpiry = 2, 0
	r.publish(refused)
	if err := o.Reload(); !errors.Is(err, ErrPolicy) {
		t.Fatalf("Reload = %v, want ErrPolicy", err)
	}
	submitObservation(t, o, p, addr, "offset=2", f.host.now())
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	if len(claims) != 1 || claims[0].IP != addr {
		t.Fatalf("claims = %+v, want only %s", claims, addr)
	}
	if f.db.HasBucket("adm:netblock") {
		t.Fatal("a claim under a refused policy was indexed")
	}
}
