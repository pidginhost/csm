package admissionowner

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/verdict"
)

const testRange = "198.51.100.0/24"

// legacySubnets is a legacy blocker that records the subnets it writes.
type legacySubnets struct {
	funnelBlocker
	mu   sync.Mutex
	nets []string
}

func (b *legacySubnets) BlockSubnet(cidr, _ string, _ time.Duration) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nets = append(b.nets, cidr)
	return nil
}

func (b *legacySubnets) written() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.nets
}

// rangeOwner starts a live executing owner behind the scan funnels, its
// policy edited by edit, with a legacy blocker that records subnets.
func rangeOwner(t *testing.T, edit func(*ExecutionPolicy)) (*Owner, *ownerFixture, *fakeBlocks, *legacySubnets, *actionSink) {
	t.Helper()
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	sink := &actionSink{}
	policy := validPolicy(1)
	if edit != nil {
		edit(&policy)
	}
	opts := executeOptions(f, blocks)
	opts.Caps = func() admission.Caps { return admission.Caps{} }
	opts.Policy, opts.WriteAudit = (&policyReader{p: policy}).read, sink.write
	o := f.start(opts)
	turn(t, o)
	checks.SetResponseAdmission(checks.AdmitFindings(o))
	t.Cleanup(func() { checks.SetResponseAdmission(nil) })
	legacy := &legacySubnets{}
	checks.SetIPBlocker(legacy)
	t.Cleanup(func() { checks.SetIPBlocker(nil) })
	checks.SetChallengeIPList(nil)
	return o, f, blocks, legacy, sink
}

// executesMailSubnet lists the mail subnet entry as executable.
func executesMailSubnet(p *ExecutionPolicy) {
	p.ExecutableEntries = append(p.ExecutableEntries, admission.EntryMailSubnet)
}

// spray hands the funnels a mail spray from three addresses inside the
// test range and serves the turn.
func spray(t *testing.T, o *Owner, f *ownerFixture) {
	t.Helper()
	dryRun := false
	cfg := &config.Config{StatePath: f.statePath}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs, cfg.AutoResponse.DryRun = true, true, &dryRun
	at := f.host.now()
	finding := alert.Finding{
		Check: "mail_subnet_spray", Severity: alert.Critical, Timestamp: at, CIDRs: []string{testRange},
		Message:     "Mail password spray from " + testRange,
		Observation: alert.Observation{Producer: string(checkpolicy.ProducerMailJournal), Stream: "maillog", Cursor: "crossing", ObservedAt: at},
	}
	for i := 1; i <= 3; i++ {
		finding.SprayConstituents = append(finding.SprayConstituents, alert.SprayConstituent{
			Address: fmt.Sprintf("198.51.100.%d", i), LastSeen: at,
			Observation: alert.Observation{Producer: string(checkpolicy.ProducerMailJournal), Stream: "maillog", Cursor: fmt.Sprintf("line-%d", i), ObservedAt: at},
			Attribution: admission.AttributionPeer,
		})
	}
	checks.AutoBlockIPs(cfg, []alert.Finding{finding})
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
}

func testPrefix(t testing.TB) admission.Target {
	t.Helper()
	prefix, err := admission.CanonicalPrefix(testRange, admission.Caps{})
	if err != nil {
		t.Fatal(err)
	}
	return prefix
}

func attemptByID(t *testing.T, o *Owner, id string) admission.AttemptRecord {
	t.Helper()
	var a admission.AttemptRecord
	if err := o.do(func() (err error) { a, err = o.ledger.Attempt(admission.ActionID(id)); return err }); err != nil {
		t.Fatal(err)
	}
	return a
}

// With the mail subnet entry executable, admission runs a spray's range:
// one prefix member reaches the engine with the configured block lifetime,
// never the long one and without asking the panel, as legacy never asks
// about a subnet. The effect is verified and the audit names the prefix;
// legacy writes nothing.
func TestOwnerExecutesRange(t *testing.T) {
	o, f, blocks, legacy, sink := rangeOwner(t, func(p *ExecutionPolicy) {
		executesMailSubnet(p)
		p.Long = admission.LongPolicy{Enabled: true, Count: 1, Interval: 48 * time.Hour}
		p.VerdictEnabled = true
		p.AskVerdict = func(context.Context, string, string) (verdict.Response, error) {
			t.Error("a range asked the panel")
			return verdict.Response{}, errNoCallback
		}
	})
	start := f.host.now()
	spray(t, o, f)
	if nets := legacy.written(); len(nets) != 0 {
		t.Fatalf("legacy wrote %v for a range admission runs", nets)
	}
	_, applies := blocks.calls()
	if len(applies) != 1 || len(applies[0]) != 1 {
		t.Fatalf("applies = %+v, want one range member", applies)
	}
	m := applies[0][0]
	if m.Net != testPrefix(t).Prefix() || m.IP != "" || !m.ExpiresAt.Equal(start.Add(24*time.Hour)) {
		t.Fatalf("member = %+v, want %s for the block lifetime", m, testRange)
	}
	if a := attemptByID(t, o, m.Action); a.State != admission.StateVerified {
		t.Fatalf("attempt = %+v, want verified", a)
	}
	if st := ledgerStatus(t, o); st.Effects.General != 2 {
		t.Fatalf("effects = %+v, want the range's two slots", st.Effects)
	}
	if err := o.do(o.deliverAudit); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	for _, r := range sink.recs {
		if r.ActionID == m.Action && r.Result == "applied" {
			if r.Target != "net:"+testRange || r.Op != "respond.block_ip" || r.Action != admission.KindBlockSubnet.String() {
				t.Fatalf("audit row = %+v, want the prefix", r)
			}
			return
		}
	}
	t.Fatalf("no applied audit row for %s in %+v", m.Action, sink.recs)
}

// With the entry not executable the range is a stamped preview: legacy
// writes the subnet, admission applies nothing and writes its observe step
// under the subnet block action, with no flip: the comparison matches the
// range with its entry.
func TestOwnerRangePreviewWhenNotExecutable(t *testing.T) {
	o, f, blocks, legacy, sink := rangeOwner(t, nil)
	spray(t, o, f)
	if nets := legacy.written(); !reflect.DeepEqual(nets, []string{testRange}) {
		t.Fatalf("legacy wrote %v, want the range", nets)
	}
	if _, applies := blocks.calls(); len(applies) != 0 {
		t.Fatalf("admission applied %+v for a preview", applies)
	}
	steps := previewSteps(t, o, sink)
	if len(steps) != 1 {
		t.Fatalf("steps = %+v, want one for the range", steps)
	}
	if s := steps[0]; s.Op != "respond.block_ip" || s.Action != admission.KindBlockSubnet.String() || s.Target != "net:"+testRange ||
		s.Preview != "" || s.FindingID == "" || s.Error != "" {
		t.Fatalf("step = %+v, want an unlabelled observe step on the range", s)
	}
}

// rangeEngine counts each applied member in the set as the firewall does:
// an address is one element and a range's row two, verified or not.
func rangeEngine() *fakeBlocks {
	blocks := newFakeBlocks()
	blocks.limit = 5
	blocks.afterApply = func(b *fakeBlocks) {
		for _, m := range b.applies[len(b.applies)-1] {
			n := 1
			if m.Net.IsValid() {
				n = 2
			}
			b.temp += n
			b.admitted += n
		}
	}
	return blocks
}

// The set and the ledger count a range's row once, as two slots, whether
// its effect was verified or is still unknown: the next turn's snapshot
// adds nothing the ledger already holds.
func TestReadSetRangeTallyMatchesFirewall(t *testing.T) {
	for name, effect := range map[string]firewall.BlockEffect{"verified": firewall.BlockApplied, "unknown": firewall.BlockUnknown} {
		t.Run(name, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := rangeEngine()
			blocks.results[testRange] = firewall.BlockResult{Effect: effect}
			o := f.start(executeOptions(f, blocks))
			mono := heldMono(t, o)
			queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
			turn(t, o)
			if set, _ := ownerSet(t, o); set == nil || set.General.Used != 2 || set.Unclaimed != 0 {
				t.Fatalf("set after the range = %+v, want two slots used", set)
			}
			mono.advance(batchEvery)
			f.host.advance(batchEvery)
			queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
			turn(t, o)
			if set, _ := ownerSet(t, o); set == nil || set.General.Used != 3 || set.Unclaimed != 0 {
				t.Fatalf("set after an address = %+v, want three slots used and none unclaimed", set)
			}
		})
	}
}

// After a restart, an unknown range whose row the engine no longer holds
// is retired by its prefix once its expiry has passed.
func TestRetireRangeAfterRestart(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.results[testRange] = firewall.BlockResult{Effect: firewall.BlockUnknown}
	o := f.start(executeOptions(f, blocks))
	id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	turn(t, o)
	if err := o.do(o.deliverAudit); err != nil {
		t.Fatal(err)
	}
	c := candidate(t, o, id)
	if c.State != admission.StateUnknown {
		t.Fatalf("range = %+v, want an unknown outcome", c)
	}
	a := attemptOf(t, o, c)
	o.halt(false)
	o = f.start(executeOptions(f, blocks))
	mono := heldMono(t, o)
	mono.advance(25 * time.Hour)
	f.host.advance(25 * time.Hour)
	turn(t, o)
	want := firewall.BlockAction{Action: string(a.Attempt.ID), Net: testPrefix(t).Prefix()}
	if calls := blocks.retireCalls(); len(calls) != 1 || !reflect.DeepEqual(calls[0], []firewall.BlockAction{want}) {
		t.Fatalf("retirement calls = %+v, want %+v", calls, want)
	}
	if got := attemptOf(t, o, c); !got.Retired {
		t.Fatalf("attempt = %+v, want retired", got)
	}
	if st := ledgerStatus(t, o); st.Effects.General != 0 {
		t.Fatalf("effects = %+v, want the range's slots back", st.Effects)
	}
}

// The engine can refuse a range after its reservation, when an address it
// protects or allows arrived inside it since the check. The range ends
// withheld as the check would have ended it, keeping the reservation's one
// charge, and is never retried.
func TestOwnerRangeRefusedAfterReservation(t *testing.T) {
	for _, tc := range []struct {
		refusal  firewall.BlockRefusal
		standing bool
		want     admission.Reason
	}{
		{firewall.BlockRefusedProtected, false, admission.ReasonCollateral},
		{firewall.BlockRefusedAllowed, false, admission.ReasonCollateral},
		{firewall.BlockRefusedProtected, true, admission.ReasonCustomerStanding},
	} {
		t.Run(string(tc.refusal)+"/"+tc.want.String(), func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			comparisonClock(t, f.host.now)
			blocks.results[testRange] = firewall.BlockResult{Effect: firewall.BlockFailed, Refusal: tc.refusal}
			opts := executeOptions(f, blocks)
			standing := false
			if tc.standing {
				// Standing arrives with the refusal, after the reservation.
				opts.Standing = func(admission.Target) (string, bool) { return "alice", standing }
			}
			o := f.start(opts)
			id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
			blocks.set(func(b *fakeBlocks) {
				b.afterApply = func(*fakeBlocks) { standing = tc.standing }
			})
			turn(t, o)
			c := candidate(t, o, id)
			if c.State != admission.StateWithheld || c.Reason != tc.want || c.Attempts != 1 {
				t.Fatalf("range = state %s reason %s attempts %d, want withheld for %s after one attempt", c.State, c.Reason, c.Attempts, tc.want)
			}
			key := compareKey{entry: c.Entry, check: registeredCheck(c.Check), kind: c.Key.Kind, decision: decisionRefused, reason: tc.want}
			o.compare.mu.Lock()
			count := o.compare.counts[key]
			o.compare.mu.Unlock()
			if count != 1 {
				t.Errorf("hourly comparison counted %d refusals, want one", count)
			}
			s := ledgerStatus(t, o)
			if s.Ceiling.General.Used != 1 || s.Effects.General != 0 {
				t.Fatalf("general charges %d, effects %+v; want the one reservation charge and no slot", s.Ceiling.General.Used, s.Effects)
			}
		})
	}
}

// A verified range the firewall lost is asked about by its prefix and,
// missed twice, gives back both slots and has its row retired.
func TestOwnerMarksALostRangeGone(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	mono := heldMono(t, o)
	id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	turn(t, o)
	c := candidate(t, o, id)
	if c.State != admission.StateVerified {
		t.Fatalf("range = %+v, want verified", c)
	}
	want := firewall.BlockAction{Action: string(attemptOf(t, o, c).Attempt.ID), Net: testPrefix(t).Prefix()}
	if calls := blocks.heldCalls(); len(calls) != 1 || !reflect.DeepEqual(calls[0], []firewall.BlockAction{want}) {
		t.Fatalf("held checks = %+v, want one for %+v", calls, want)
	}
	blocks.set(func(b *fakeBlocks) { b.removed[testRange] = true })
	later(t, o, f, mono)
	later(t, o, f, mono)
	if st := ledgerStatus(t, o); st.Effects.General != 0 {
		t.Fatalf("effects after two misses = %+v, want both slots free", st.Effects)
	}
	if calls := blocks.retireCalls(); !reflect.DeepEqual(calls, [][]firewall.BlockAction{{want}}) {
		t.Fatalf("retirement calls = %+v, want the range's row", calls)
	}
}

// An address the engine refuses after its reservation keeps its ordinary
// retry: only a range ends withheld for what it would cut off.
func TestOwnerAddressRefusedAfterReservationRetries(t *testing.T) {
	for _, refusal := range []firewall.BlockRefusal{firewall.BlockRefusedProtected, firewall.BlockRefusedUnsupported} {
		t.Run(string(refusal), func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			blocks.results["192.0.2.10"] = firewall.BlockResult{Effect: firewall.BlockFailed, Refusal: refusal}
			o := f.start(executeOptions(f, blocks))
			id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
			turn(t, o)
			if c := candidate(t, o, id); c.State != admission.StateQueued || c.Attempts != 1 {
				t.Fatalf("address = state %s reason %s attempts %d, want queued for a retry", c.State, c.Reason, c.Attempts)
			}
		})
	}
}

// A range and an address picked in one turn each run, a turn apart, and
// the range runs alone in its batch.
func TestOwnerRunsRangeAloneBesideAddresses(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	mono := heldMono(t, o)
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	turn(t, o)
	mono.advance(batchEvery)
	f.host.advance(batchEvery)
	turn(t, o)
	_, applies := blocks.calls()
	if len(applies) != 2 || len(applies[0]) != 1 || len(applies[1]) != 1 || applies[0][0].Net.IsValid() == applies[1][0].Net.IsValid() {
		t.Fatalf("applies = %+v, want the address and the range in batches of their own", applies)
	}
}

func TestOwnerPreviewsUnstampedRangeFromEarlierRun(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o := f.start(executeOptions(f, blocks))
	id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	o.halt(false)
	o = f.start(executeOptions(f, blocks))
	turn(t, o)
	if c := candidate(t, o, id); !c.Preview || c.State != admission.StateDryRun || c.Attempts != 0 {
		t.Fatalf("out-of-scope range after restart = %s, preview %v, attempts %d", c.State, c.Preview, c.Attempts)
	}
	if _, applies := blocks.calls(); len(applies) != 0 {
		t.Fatalf("applied legacy range %+v", applies)
	}
}

func TestDeferredRangeAllowsOtherPicksToRun(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.refuse[testRange] = firewall.BlockRefusedPending
	o := f.start(executeOptions(f, blocks))
	mono := heldMono(t, o)
	stuck, _ := queuedTarget(t, o, p, f.host, admission.SeverityCritical, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	prefix, err := admission.CanonicalPrefix("192.0.2.0/24", admission.Caps{})
	if err != nil {
		t.Fatal(err)
	}
	f.host.advance(batchEvery)
	if err := o.do(o.tick); err != nil {
		t.Fatal(err)
	}
	ready, _ := queuedTarget(t, o, p, f.host, admission.SeverityCritical, "192.0.2.10", admission.KindBlockSubnet, prefix)
	for range 3 {
		turn(t, o)
		mono.advance(batchEvery)
		f.host.advance(batchEvery)
	}
	if c := candidate(t, o, stuck); c.State != admission.StateQueued || c.Attempts != 0 {
		t.Errorf("pending range = %s after %d attempts", c.State, c.Attempts)
	}
	if c := candidate(t, o, ready); c.State != admission.StateVerified {
		t.Errorf("ready range = %s, want verified despite the older pending range", c.State)
	}
}

// checkHook runs before every batch check of the fake engine.
type checkHook struct {
	*fakeBlocks
	before func()
}

func (h checkHook) CheckBlockBatchEffects(members []firewall.BlockMember) ([]firewall.BlockCheck, error) {
	h.before()
	return h.fakeBlocks.CheckBlockBatchEffects(members)
}

// A live range withheld for customer standing raises the customer alert
// once, whichever check withholds it: the schedule, the reservation, or
// the firewall before or after the reservation.
func TestOwnerAlertsLiveRangeWithheldForCustomer(t *testing.T) {
	for _, mode := range []string{"schedule", "reservation", "firewall check", "after reservation"} {
		t.Run(mode, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			var standing atomic.Bool
			standing.Store(mode == "schedule")
			opts := executeOptions(f, blocks)
			opts.Standing = func(admission.Target) (string, bool) { return "alice", standing.Load() }
			engine := checkHook{fakeBlocks: blocks, before: func() {
				if mode == "reservation" || mode == "firewall check" {
					standing.Store(true)
				}
			}}
			opts.Blocks = func() BlockEngine { return engine }
			switch mode {
			case "schedule":
				// One free slot defers a range, which needs two.
				blocks.limit = 1
			case "firewall check":
				blocks.refuse[testRange] = firewall.BlockRefusedProtected
			case "after reservation":
				blocks.results[testRange] = firewall.BlockResult{Effect: firewall.BlockFailed, Refusal: firewall.BlockRefusedProtected}
				blocks.afterApply = func(*fakeBlocks) { standing.Store(true) }
			}
			var calls [][]Withhold
			opts.Withheld = func(w []Withhold) { calls = append(calls, w) }
			o := f.start(opts)
			id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
			turn(t, o)
			c := candidate(t, o, id)
			if c.State != admission.StateWithheld || c.Reason != admission.ReasonCustomerStanding {
				t.Fatalf("range = %s/%s, want withheld for customer standing", c.State, c.Reason)
			}
			if checked, _ := blocks.calls(); (mode == "schedule") != (len(checked) == 0) {
				t.Fatalf("engine checks %+v; the schedule withholds before the engine, the others after", checked)
			}
			want := [][]Withhold{{{Target: testPrefix(t), Account: "alice", Check: c.Check, Entry: c.Entry, FindingID: c.FindingID}}}
			if !reflect.DeepEqual(calls, want) {
				t.Fatalf("withheld = %+v, want %+v", calls, want)
			}
			turn(t, o)
			if len(calls) != 1 {
				t.Fatalf("the range alerted again: %+v", calls[1:])
			}
		})
	}
}

// An ASN crawl finding names the addresses it counted, so admission can
// attribute its range. With the crawl entry listed executable, admission
// queues and applies the range like any other, the legacy writer applies
// nothing, and status lists the crawl entry as an admission block path.
func TestOwnerAppliesExecutableASNCrawlRange(t *testing.T) {
	prev := checks.CurrentHTTPRewrite()
	checks.SetHTTPRewrite(checks.HTTPRewrite{State: checks.RewriteNone})
	t.Cleanup(func() { checks.SetHTTPRewrite(prev) })
	o, f, blocks, legacy, _ := rangeOwner(t, func(p *ExecutionPolicy) {
		p.ExecutableEntries = append(p.ExecutableEntries, admission.EntryASNCrawl)
		p.BlockPaths = func() ([]admission.Entry, []string, []admission.Entry) {
			return []admission.Entry{admission.EntryScan, admission.EntryASNCrawl}, nil, nil
		}
	})
	if live, executes := o.ExecutesBlock(admission.EntryASNCrawl, 0); !live || !executes {
		t.Fatalf("live %v, executes %v; the test needs the crawl entry executable", live, executes)
	}
	dryRun := false
	cfg := &config.Config{StatePath: f.statePath}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.BlockIPs, cfg.AutoResponse.DryRun = true, true, &dryRun
	at := f.host.now()
	crawl := alert.Finding{Check: "http_asn_crawl", Severity: alert.Critical, Timestamp: at, Message: "crawl", CIDRs: []string{testRange},
		SprayConstituents: []alert.SprayConstituent{{Address: "198.51.100.7", LastSeen: at, Attribution: admission.AttributionHTTPPeer,
			Observation: alert.Observation{Producer: string(checkpolicy.ProducerDomlogScan), Stream: "domlog", Cursor: "crawl", ObservedAt: at}}}}
	checks.AutoBlockIPs(cfg, []alert.Finding{crawl})
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	if nets := legacy.written(); len(nets) != 0 {
		t.Fatalf("legacy wrote %v for a crawl range admission runs", nets)
	}
	if _, applies := blocks.calls(); len(applies) != 1 || len(applies[0]) != 1 || applies[0][0].Net != testPrefix(t).Prefix() {
		t.Fatalf("admission applied %+v, want the crawl range", applies)
	}
	if got := o.status().Owner.BlockEntries; !reflect.DeepEqual(got, []string{"scan", "asn_crawl"}) {
		t.Fatalf("status lists %v as admission block paths, want scan and asn_crawl", got)
	}
}

// A lifted row names a range by its prefix, as held and retired rows do.
func TestLiftedRowNamesRangeByPrefix(t *testing.T) {
	got := liftedRow(store.HeldEffect{Action: "act_range", Target: testPrefix(t)})
	if want := (firewall.BlockAction{Action: "act_range", Net: testPrefix(t).Prefix()}); got != want {
		t.Fatalf("lifted row = %+v, want %+v", got, want)
	}
}

func TestRetriedRangeWithholdDeliversWithoutSelection(t *testing.T) {
	for _, path := range []string{"maintenance", "shutdown", "lift"} {
		t.Run(path, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			opts := executeOptions(f, newFakeBlocks())
			var calls [][]Withhold
			opts.Withheld = func(w []Withhold) { calls = append(calls, w) }
			o := f.start(opts)
			target := testPrefix(t)
			id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, target)
			c := candidate(t, o, id)
			// A live recheck already returned. Only its ledger finish needs retry.
			if err := o.do(func() error {
				_, a, _, err := o.ledger.Reserve(id, admission.LaneGeneral, o.now.Add(time.Hour))
				if err != nil {
					return err
				}
				if _, _, _, err = o.ledger.Execute(a.Attempt.ID); err != nil {
					return err
				}
				o.finishes = []pendingFinish{{id: a.Attempt.ID, withheld: admission.ReasonCustomerStanding, account: "alice"}}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			switch path {
			case "maintenance":
				if err := o.do(func() error { return o.runTurn(false) }); err != nil {
					t.Fatal(err)
				}
			case "shutdown":
				o.Stop()
			case "lift":
				if _, err := o.LiftCentral(addressTarget(t, "192.0.2.1")); err != nil {
					t.Fatal(err)
				}
			}
			want := [][]Withhold{{{Target: target, Account: "alice", Check: c.Check, Entry: c.Entry, FindingID: c.FindingID}}}
			if !reflect.DeepEqual(calls, want) {
				t.Fatalf("committed finish delivered %+v, want %+v", calls, want)
			}
		})
	}
}

type unavailableOccupancy struct{ BlockEngine }

func (unavailableOccupancy) BlockAdmissionSnapshot([]firewall.BlockMember, []string) (firewall.BlockAdmission, error) {
	return firewall.BlockAdmission{}, errors.New("occupancy unavailable")
}

func TestRangeWaitsForSuccessfulOccupancyRead(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.limit, blocks.temp = 4, 4
	opts := executeOptions(f, blocks)
	engine := BlockEngine(unavailableOccupancy{blocks})
	opts.Blocks = func() BlockEngine { return engine }
	o := f.start(opts)
	id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	turn(t, o)
	if c := candidate(t, o, id); c.State != admission.StateQueued || c.Reason != admission.ReasonEngineUnavailable || c.Attempts != 0 {
		t.Fatalf("range after failed occupancy read = %s/%s with %d attempts", c.State, c.Reason, c.Attempts)
	}
	if err := o.do(func() error { engine = blocks; return nil }); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	if c := candidate(t, o, id); c.State != admission.StateQueued || c.Reason != admission.ReasonSetFull || c.Attempts != 0 {
		t.Fatalf("range after reading full set = %s/%s with %d attempts", c.State, c.Reason, c.Attempts)
	}
}
