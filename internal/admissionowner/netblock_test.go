package admissionowner

import (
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
