package admissionowner

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

// queuedRequest queues a block of addr from a root observed now, with
// edit applied to the request before it is enqueued.
func queuedRequest(t testing.TB, o *Owner, p *admission.Producer, host *fakeHost, addr, cursor string, edit func(*admission.CandidateRequest)) admission.CandidateID {
	t.Helper()
	host.mu.Lock()
	now := host.wall
	host.mu.Unlock()
	var id admission.CandidateID
	if err := o.do(func() error {
		target, err := admission.CanonicalAddress(addr, admission.Caps{IPv6: true})
		if err != nil {
			return err
		}
		e, err := p.Mint(admission.EvidenceInput{
			Check: "ssh_brute", Attribution: admission.AttributionPeer, FindingID: "0123456789abcdef", Severity: admission.SeverityHigh,
			Observation: admission.ObservationRef{Stream: "log:sshd_log", Cursor: cursor, Version: 1},
			ObservedAt:  now, Parser: admission.ParserRef{Name: "sshd", Version: 1}, Target: target,
		})
		if err != nil {
			return err
		}
		if _, err = o.ledger.PublishEvidence(e); err != nil {
			return err
		}
		ep, err := admission.ParseEpisodeID("00000000000000000000000000000001")
		if err != nil {
			return err
		}
		req := admission.CandidateRequest{Kind: admission.KindBlockIP, Target: target, Episode: ep, Generation: 1, Primary: e.ID()}
		if edit != nil {
			edit(&req)
		}
		c, _, err := o.ledger.Enqueue(req)
		if err != nil {
			return err
		}
		id, err = c.ID()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// One reading answers both questions a funnel asks: whether admission
// runs blocks at all, and whether it runs this entry's block of this
// lifetime. Zero lifetime is the entry's own.
func TestOwnerExecutesBlocksPerEntryAndLifetime(t *testing.T) {
	f := newOwnerFixture(t)
	p := validPolicy(1)
	p.BlockEntries = func() []admission.Entry { return []admission.Entry{admission.EntryScan, admission.EntryIncident} }
	o, _, _ := policyOwner(t, f, newFakeBlocks(), p)
	turn(t, o)
	for _, tc := range []struct {
		entry    admission.Entry
		lifetime time.Duration
		executes bool
	}{
		{admission.EntryScan, 0, true},
		{admission.EntryIncident, 24 * time.Hour, true},
		{admission.EntryIncident, 7 * 24 * time.Hour, false},
		{admission.EntryScan, 720 * time.Hour, false},
		{admission.EntryCentral, 24 * time.Hour, false},
	} {
		if live, executes := o.ExecutesBlock(tc.entry, tc.lifetime); !live || executes != tc.executes {
			t.Errorf("ExecutesBlock(%v, %v) = %v, %v; want true, %v", tc.entry, tc.lifetime, live, executes, tc.executes)
		}
	}
	o.Stop()
	if live, executes := o.ExecutesBlock(admission.EntryScan, 0); live || executes {
		t.Fatal("a stopped owner still executes blocks")
	}
}

// Review focus 1: a block a funnel left to admission stays admission's
// after a reload lowers the lease below its lifetime. A preview-stamped
// block of the same turn is only previewed, since legacy applied it.
func TestOwnerExecutesStampedClassAfterLeaseDrop(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, r, _ := policyOwner(t, f, blocks, validPolicy(1))
	turn(t, o)
	owned := queuedRequest(t, o, p, f.host, "192.0.2.30", "offset=30", func(req *admission.CandidateRequest) { req.PreviewTTL = 24 * time.Hour })
	previewed := queuedRequest(t, o, p, f.host, "192.0.2.31", "offset=31", func(req *admission.CandidateRequest) { req.Preview = true })
	lower := validPolicy(2)
	lower.BlockExpiry = time.Hour
	r.publish(lower)
	turn(t, o)
	if _, applies := blocks.calls(); len(applies) != 1 || len(applies[0]) != 1 || applies[0][0].IP != "192.0.2.30" {
		t.Fatalf("applies = %+v; want only the owned block", applies)
	}
	if c := candidate(t, o, owned); c.State != admission.StateVerified {
		t.Fatalf("owned = %+v", c)
	}
	if c := candidate(t, o, previewed); c.State == admission.StateVerified {
		t.Fatalf("previewed = %+v; a preview-stamped block ran", c)
	}
}
