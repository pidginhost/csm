package admissionowner

import (
	"net/netip"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
)

func TestForecastLeavesASNCrawlRangeToLegacy(t *testing.T) {
	producer := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	policy := dryPolicy(1)
	policy.ExecutableEntries = append(policy.ExecutableEntries, admission.EntryASNCrawl)
	o, _, _ := policyOwner(t, f, blocks, policy)
	id, _ := queuedThrough(t, o, producer, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t), admission.EntryASNCrawl)
	turn(t, o)
	fc := forecastOf(t, o)
	if c := candidate(t, o, id); c.State != admission.StateDryRun || c.Attempts != 0 || fc.picks[admission.PredictNotModelled] != 1 || len(blocks.snapshots) != 0 || len(fc.entries) != 0 {
		t.Fatalf("crawl state %s, attempts %d, predictions %v, snapshots %d, entries %d", c.State, c.Attempts, fc.picks, len(blocks.snapshots), len(fc.entries))
	}
}

// A queued retry retains its earlier attempt and charge on restart.
func TestOwnerLeavesASNCrawlRetryToLegacy(t *testing.T) {
	producer := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	policy := validPolicy(1)
	policy.ExecutableEntries = append(policy.ExecutableEntries, admission.EntryASNCrawl)
	opts := executeOptions(f, blocks)
	opts.Policy = func() ExecutionPolicy { return policy }
	o := f.start(opts)
	id, _ := queuedThrough(t, o, producer, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t), admission.EntryASNCrawl)
	if err := o.do(func() error {
		_, a, _, err := o.ledger.Reserve(id, admission.LaneGeneral, o.now.Add(time.Hour))
		if err != nil {
			return err
		}
		_, _, err = o.ledger.Finish(a.Attempt.ID, admission.DispositionFailed)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	due := candidate(t, o, id).NotBefore
	o.Stop()
	f.host.advance(due.Sub(f.host.now()))
	blocks.temp, blocks.limit = 4, 4
	o = f.start(opts)
	turn(t, o)
	c := candidate(t, o, id)
	if _, applies := blocks.calls(); c.State != admission.StateDryRun || c.Attempts != 1 || liveUsed(t, o) != 1 || len(applies) != 0 {
		t.Fatalf("restored crawl state %s, attempts %d, applies %d", c.State, c.Attempts, len(applies))
	}
}

func TestOwnerStampsASNCrawlRangeOnSubmission(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	policy := validPolicy(1)
	policy.ExecutableEntries = append(policy.ExecutableEntries, admission.EntryASNCrawl)
	o, _, _ := policyOwner(t, f, blocks, policy)
	finding := sshFinding(f.host.now(), "offset=1", alert.High)
	finding.SourceIP = "198.51.100.7"
	root, err := o.Mint(finding)
	if err != nil {
		t.Fatal(err)
	}
	if err = o.Respond(admission.KindBlockSubnet, testRange, root, admission.EntryASNCrawl); err != nil {
		t.Fatal(err)
	}
	if err = o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	q := queuedCandidates(t, o)
	if len(q) != 1 || !q[0].Preview || q[0].Entry != admission.EntryASNCrawl {
		t.Fatalf("queued crawl = %+v, want one preview", q)
	}
}

// A queue from an earlier writer can contain an unstamped crawl range.
func TestOwnerRestoresASNCrawlRangeAsPreview(t *testing.T) {
	producer := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	policy := validPolicy(1)
	policy.ExecutableEntries = append(policy.ExecutableEntries, admission.EntryASNCrawl)
	opts := executeOptions(f, blocks)
	opts.Policy = func() ExecutionPolicy { return policy }
	o := f.start(opts)
	id, _ := queuedThrough(t, o, producer, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t), admission.EntryASNCrawl)
	o.Stop()
	o = f.start(opts)
	turn(t, o)
	c := candidate(t, o, id)
	if _, applies := blocks.calls(); !c.Preview || c.Attempts != 0 || len(applies) != 0 {
		t.Fatalf("restored crawl preview %v, attempts %d, applies %d", c.Preview, c.Attempts, len(applies))
	}
}

func TestForecastRangeCoverage(t *testing.T) {
	s := testShadow(t, freshCeiling(t, 2000), nil)
	for _, tc := range []struct {
		key      string
		lifetime time.Duration
	}{
		{"192.0.2.0/25", time.Hour},
		{"192.0.2.0/26", time.Minute},
		{"2001:db8::/64", time.Hour},
	} {
		s.entries[tc.key] = shadowEntry{kind: admission.KindBlockSubnet, expires: shadowT0.Add(tc.lifetime)}
	}
	for _, tc := range []struct {
		key      string
		lifetime time.Duration
		want     admission.Prediction
	}{
		{"192.0.2.0/26", time.Hour, admission.PredictExistingShadow},
		{"2001:db8::/96", time.Hour + time.Second, admission.PredictExistingShadow},
		{"192.0.2.0/25", 2 * time.Hour, admission.PredictPendingRecovery},
		{"192.0.2.0/27", 2 * time.Hour, 0},
		{"192.0.2.0/24", time.Minute, 0},
		{"192.0.2.128/25", time.Minute, 0},
		{"192.0.2.1", time.Minute, 0},
	} {
		m := firewall.BlockMember{ExpiresAt: shadowT0.Add(tc.lifetime)}
		if prefix, err := netip.ParsePrefix(tc.key); err == nil {
			m.Net = prefix
		} else {
			m.IP = netip.MustParseAddr(tc.key).String()
		}
		if got := s.covering(m); got != tc.want {
			t.Errorf("%s for %s: got %s, want %s", tc.key, tc.lifetime, got, tc.want)
		}
	}
}

func TestForecastCountsRangeGuardWithholds(t *testing.T) {
	for _, reason := range []admission.Reason{admission.ReasonCollateral, admission.ReasonCustomerStanding} {
		t.Run(reason.String(), func(t *testing.T) {
			producer := withTestRegistry(t)
			f := newOwnerFixture(t)
			comparisonClock(t, f.host.now)
			blocks := newFakeBlocks()
			blocks.refuse[testRange] = firewall.BlockRefusedAllowed
			opts := executeOptions(f, blocks)
			opts.Policy = func() ExecutionPolicy { return dryPolicy(1) }
			opts.Standing = func(admission.Target) (string, bool) {
				// Standing arrives during the firewall check, after selection.
				blocks.mu.Lock()
				defer blocks.mu.Unlock()
				return "alice", reason == admission.ReasonCustomerStanding && len(blocks.snapshots) > 0
			}
			o := f.start(opts)
			id, _ := queuedTarget(t, o, producer, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
			turn(t, o)
			c := candidate(t, o, id)
			key := compareKey{entry: c.Entry, check: registeredCheck(c.Check), kind: c.Key.Kind, decision: decisionRefused, reason: reason}
			o.compare.mu.Lock()
			count := o.compare.counts[key]
			o.compare.mu.Unlock()
			if c.State != admission.StateWithheld || c.Reason != reason || c.Attempts != 0 || count != 1 {
				t.Fatalf("state %s, reason %s, attempts %d, comparison count %d", c.State, c.Reason, c.Attempts, count)
			}
		})
	}
}

// A shorter real row at the exact prefix leaves its member pending in
// isolation. A separate enclosing forecast block can already cover it.
func TestForecastEnclosingRangeBesidePendingRow(t *testing.T) {
	producer := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, _, _ := policyOwner(t, f, blocks, dryPolicy(1))
	queuedTarget(t, o, producer, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	turn(t, o)
	const child = "198.51.100.0/25"
	childTarget, err := admission.CanonicalPrefix(child, admission.Caps{})
	if err != nil {
		t.Fatal(err)
	}
	blocks.set(func(b *fakeBlocks) { b.refuse[child] = firewall.BlockRefusedPending })
	id, _ := queuedTarget(t, o, producer, f.host, admission.SeverityHigh, "198.51.100.9", admission.KindBlockSubnet, childTarget)
	turn(t, o)
	fc := forecastOf(t, o)
	if c := candidate(t, o, id); c.State != admission.StateDryRun || fc.picks[admission.PredictExistingShadow] != 1 || fc.ceiling.General.Used+fc.ceiling.Reserved.Used != 1 {
		t.Fatalf("child state %s, predictions %v, ceiling %+v", c.State, fc.picks, fc.ceiling)
	}
}
