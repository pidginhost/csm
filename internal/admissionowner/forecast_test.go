package admissionowner

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/verdict"
)

func dryPolicy(epoch uint64) ExecutionPolicy {
	p := validPolicy(epoch)
	p.DryRun = true
	return p
}

// policyOwner starts an executable owner under the policies r publishes.
func policyOwner(t *testing.T, f *ownerFixture, blocks *fakeBlocks, first ExecutionPolicy) (*Owner, *policyReader, *fakeMono) {
	t.Helper()
	r := &policyReader{p: first}
	opts := executeOptions(f, blocks)
	opts.Policy = r.read
	o := f.start(opts)
	return o, r, heldMono(t, o)
}

// forecastView is a copy of the owner's forecast session.
type forecastView struct {
	id      string
	reset   resetReason
	entries map[string]shadowEntry
	picks   [admission.PredictionSlots]uint64
	ceiling admission.CeilingState
	// replaced is the imports the session replaced, by name, until expiry.
	replaced map[admission.ActionID]time.Time
	// answered is the addresses whose forecast block left the model;
	// waiting and cursors are how the last turn shared the set.
	answered map[string]time.Time
	waiting  map[admission.Partition][]string
	cursors  admission.QueueCursors
}

// forecastOf reads the forecast session on the owner goroutine; nil when
// none runs.
func forecastOf(t *testing.T, o *Owner) *forecastView {
	t.Helper()
	var v *forecastView
	if err := o.do(func() error {
		if s := o.shadow; s != nil {
			v = &forecastView{id: s.id, reset: s.reset, entries: maps.Clone(s.entries), picks: s.picks, ceiling: s.ceiling, replaced: maps.Clone(s.replaced), answered: maps.Clone(s.answered),
				waiting: maps.Clone(s.waiting), cursors: s.cursors}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return v
}

func turn(t testing.TB, o *Owner) {
	t.Helper()
	if err := o.do(o.turn); err != nil {
		t.Fatal(err)
	}
}

// observe hands the ingress a new observation of addr and drains it, so
// the ledger names the episode and generation. An observation of an ended
// episode's target must be later than its ending.
func observe(t *testing.T, o *Owner, p *admission.Producer, f *ownerFixture, addr, cursor string) admission.CandidateID {
	t.Helper()
	submitObservation(t, o, p, addr, cursor, f.host.now())
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	for _, c := range queuedCandidates(t, o) {
		if c.Key.Target.Key() == "ip:"+addr {
			id, err := c.ID()
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
	}
	t.Fatalf("no queued candidate for %s", addr)
	return ""
}

func liveUsed(t *testing.T, o *Owner) uint32 {
	t.Helper()
	c := ceiling(t, o)
	return c.General.Used + c.Reserved.Used
}

// Under a dry-run policy each block pick ends as a dry run
// with a prediction and no attempt, charge, link or engine change. One
// read-only snapshot answers the turn. With real occupancy 8 of 11, of
// which the reserve keeps one slot, two
// distinct picks, of either family, fit the forecast and the third finds
// the modelled set full. Only the forecast's own ceiling is charged.
func TestOwnerEndsDryRunPicksAsForecasts(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.temp, blocks.limit = 8, 11
	o, _, _ := policyOwner(t, f, blocks, dryPolicy(1))
	var ids []admission.CandidateID
	for _, addr := range []string{"192.0.2.10", "2001:db8::10", "192.0.2.11"} {
		id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, addr)
		ids = append(ids, id)
	}
	history := ledgerStatus(t, o).Storage
	turn(t, o)
	for _, id := range ids {
		c := candidate(t, o, id)
		if c.State != admission.StateDryRun || c.Disposition != admission.DispositionDryRun || c.Reason != 0 || c.Attempts != 0 || c.Link != (admission.EffectLink{}) {
			t.Fatalf("dry-run pick = %+v", c)
		}
	}
	checks, applies := blocks.calls()
	if len(checks) != 0 || len(applies) != 0 || len(blocks.snapshots) != 1 || len(blocks.snapshots[0]) != 3 || blocks.marks != 0 || blocks.stateProbes != 0 {
		t.Fatalf("engine calls: %d checks, %d applies, %d snapshots, %d marks, %d probes", len(checks), len(applies), len(blocks.snapshots), blocks.marks, blocks.stateProbes)
	}
	if used := liveUsed(t, o); used != 0 {
		t.Fatalf("a forecast charged the live ceiling %d units", used)
	}
	if s := ledgerStatus(t, o).Storage; s.General.Used != history.General.Used || s.Reserved.Used != history.Reserved.Used || len(pendingAudit(t, o)) != 0 {
		t.Fatalf("a forecast allocated history or audit rows: %+v", s)
	}
	if n := outcomes(ledgerStatus(t, o), admission.DispositionDryRun); n != 3 {
		t.Fatalf("dry-run outcomes = %d", n)
	}
	fc := forecastOf(t, o)
	if fc == nil || fc.reset != resetStartup || len(fc.entries) != 2 || fc.picks[admission.PredictCapacityAdmit] != 2 || fc.picks[admission.PredictEqualTierWait] != 1 {
		t.Fatalf("forecast = %+v", fc)
	}
	if fc.ceiling.General.Used+fc.ceiling.Reserved.Used != 2 {
		t.Fatalf("forecast ceiling = %+v", fc.ceiling)
	}
	if s := verdictState(t, o); s.Pending != 0 || s.Asked != 0 {
		t.Fatalf("a forecast without a callback asked: %+v", s)
	}
}

// A forecast starts from the real ceiling, spent credit
// included, when the mode changes, and then lives apart from it. With L=5
// a live block spends the one general unit; the forecast of the next pick
// waits for the ceiling, fifteen minutes later one fits, and another at
// once waits again although live credit has refilled meanwhile: live
// credit is never copied over a running forecast.
func TestOwnerForecastStartsFromTheRealCeiling(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	live := validPolicy(1)
	live.CeilingLimit = 5
	o, r, mono := policyOwner(t, f, blocks, live)
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	turn(t, o)
	if _, applies := blocks.calls(); len(applies) != 1 || ceiling(t, o).Budget(admission.LaneGeneral) != 0 {
		t.Fatalf("fixture: the live block did not spend the general unit: %d applies", len(applies))
	}
	dry := dryPolicy(2)
	dry.CeilingLimit = 5
	r.publish(dry)
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11")
	turn(t, o)
	fc := forecastOf(t, o)
	if fc == nil || fc.reset != resetModeChange || fc.picks[admission.PredictCeiling] != 1 || len(fc.entries) != 0 || fc.ceiling.General.Used != 1 {
		t.Fatalf("forecast after a live block = %+v", fc)
	}
	mono.advance(15 * time.Minute)
	f.host.advance(15 * time.Minute)
	if err := o.do(o.tick); err != nil {
		t.Fatal(err)
	}
	// From other ranges: at this ceiling one range's share is one block.
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "198.51.100.12")
	turn(t, o)
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "203.0.113.13")
	turn(t, o)
	fc = forecastOf(t, o)
	if fc.picks[admission.PredictCapacityAdmit] != 1 || fc.picks[admission.PredictCeiling] != 2 || len(fc.entries) != 1 || fc.ceiling.General.Used != 2 {
		t.Fatalf("forecast = %+v", fc)
	}
	if budget := ceiling(t, o).Budget(admission.LaneGeneral); budget != 1 || liveUsed(t, o) != 1 {
		t.Fatalf("live budget %d, used %d: the forecast touched the ledger", budget, liveUsed(t, o))
	}
}

// A real block that already covers the address ends the pick
// as existing_actual, unlinked, without answering the episode. A forecast
// block that lasts as long answers a later generation as existing_shadow,
// a shorter one holds it as pending_recovery, neither renews it, and a
// dry-run policy change keeps the session. Once its lease ends on the
// engine's clock the address can be forecast again.
func TestOwnerForecastsExistingAndCoveringBlocks(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.refuse["192.0.2.20"] = firewall.BlockRefusedExisting
	o, r, mono := policyOwner(t, f, blocks, dryPolicy(1))
	existing := observe(t, o, p, f, "192.0.2.20", "offset=1")
	turn(t, o)
	if c := candidate(t, o, existing); c.State != admission.StateDryRun || c.Link != (admission.EffectLink{}) {
		t.Fatalf("existing pick = %+v", c)
	}
	f.host.advance(time.Second)
	if next := observe(t, o, p, f, "192.0.2.20", "offset=2"); next == existing {
		t.Fatal("an existing effect answered the episode")
	}
	first := f.host.now().Add(24 * time.Hour)
	observe(t, o, p, f, "192.0.2.10", "offset=1")
	turn(t, o)
	fc := forecastOf(t, o)
	if fc.picks[admission.PredictExistingActual] != 2 || fc.picks[admission.PredictCapacityAdmit] != 1 || !fc.entries["192.0.2.10"].expires.Equal(first) {
		t.Fatalf("forecast = %+v", fc)
	}
	session := fc.id
	shorter := dryPolicy(2)
	shorter.Expiry = func(admission.Candidate) time.Duration { return time.Hour }
	r.publish(shorter)
	mono.advance(time.Second)
	f.host.advance(time.Second)
	observe(t, o, p, f, "192.0.2.10", "offset=2")
	turn(t, o)
	longer := dryPolicy(3)
	longer.Expiry = func(admission.Candidate) time.Duration { return 48 * time.Hour }
	// The block expiry bounds every lifetime, so a longer response needs a
	// longer block expiry.
	longer.BlockExpiry = 48 * time.Hour
	r.publish(longer)
	f.host.advance(time.Second)
	observe(t, o, p, f, "192.0.2.10", "offset=3")
	turn(t, o)
	fc = forecastOf(t, o)
	if fc.id != session || fc.picks[admission.PredictExistingShadow] != 1 || fc.picks[admission.PredictPendingRecovery] != 1 || fc.picks[admission.PredictCapacityAdmit] != 1 || !fc.entries["192.0.2.10"].expires.Equal(first) {
		t.Fatalf("forecast after repeats = %+v", fc)
	}
	if shadows := blocks.shadows[len(blocks.shadows)-1]; len(shadows) != 1 || shadows[0] != "192.0.2.10" {
		t.Fatalf("the snapshot was not told the forecast blocks: %v", shadows)
	}
	f.host.advance(24 * time.Hour)
	mono.advance(24 * time.Hour)
	if err := o.do(o.tick); err != nil {
		t.Fatal(err)
	}
	observe(t, o, p, f, "192.0.2.10", "offset=4")
	turn(t, o)
	if fc = forecastOf(t, o); fc.picks[admission.PredictCapacityAdmit] != 2 || !fc.entries["192.0.2.10"].expires.Equal(f.host.now().Add(48*time.Hour)) {
		t.Fatalf("forecast after the lease ended = %+v", fc)
	}
}

// Kinds without a capacity model end as not_modelled dry runs
// without a snapshot, forecast block or charge; a challenge keeps its
// comparison preview. No kind reaches a mutating engine method or the
// live ceiling.
func TestOwnerForecastsEveryKindWithoutEffects(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, _, _ := policyOwner(t, f, blocks, dryPolicy(1))
	promote, _ := queuedKind(t, o, p, f.host, admission.SeverityHigh, "192.0.2.20", admission.KindPromote)
	challenge, _ := queuedKind(t, o, p, f.host, admission.SeverityHigh, "192.0.2.21", admission.KindChallenge)
	before := forecastOf(t, o)
	turn(t, o)
	if c := candidate(t, o, promote); c.State != admission.StateDryRun || c.Attempts != 0 {
		t.Fatalf("unmodelled pick = %+v", c)
	}
	if c := candidate(t, o, challenge); c.State != admission.StateObserved {
		t.Fatalf("challenge = %+v", c)
	}
	fc := forecastOf(t, o)
	if before != nil || fc == nil || fc.picks[admission.PredictNotModelled] != 1 || len(fc.entries) != 0 || fc.ceiling.General.Used+fc.ceiling.Reserved.Used != 0 {
		t.Fatalf("forecast = %+v", fc)
	}
	checks, applies := blocks.calls()
	if len(checks) != 0 || len(applies) != 0 || len(blocks.snapshots) != 0 || blocks.marks != 0 || liveUsed(t, o) != 0 {
		t.Fatalf("engine calls: %d checks, %d applies, %d snapshots, %d marks, live used %d", len(checks), len(applies), len(blocks.snapshots), blocks.marks, liveUsed(t, o))
	}
}

// Without an engine, with a degraded clock, or with
// a snapshot that fails or answers other members, block picks wait as an
// unavailable engine with no forecast change; nothing repairs or probes
// the engine. Unmodelled kinds need no engine, but a degraded clock
// freezes every prediction.
func TestOwnerForecastWaitsForTheEngineAndClock(t *testing.T) {
	for _, fault := range []string{"engine", "clock", "snapshot", "mismatch"} {
		t.Run(fault, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			r := &policyReader{p: dryPolicy(1)}
			opts := executeOptions(f, blocks)
			opts.Policy = r.read
			switch fault {
			case "engine":
				opts.Blocks = func() BlockEngine { return nil }
			case "snapshot":
				blocks.checkErr = errors.New("state file unreadable")
			case "mismatch":
				blocks.shortChecks = true
			}
			o := f.start(opts)
			heldMono(t, o)
			queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.9")
			turn(t, o)
			block, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
			promote, _ := queuedKind(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11", admission.KindPromote)
			before := forecastOf(t, o)
			if fault == "clock" {
				f.host.set(func(h *fakeHost) { h.wall = h.wall.Add(-time.Minute) })
			}
			snapshots := len(blocks.snapshots)
			turn(t, o)
			if c := candidate(t, o, block); c.State != admission.StateQueued || c.Reason != admission.ReasonEngineUnavailable || c.Attempts != 0 {
				t.Fatalf("block pick = %+v", c)
			}
			c := candidate(t, o, promote)
			if fault == "clock" {
				if c.State != admission.StateQueued || c.Reason != admission.ReasonEngineUnavailable {
					t.Fatalf("a degraded clock forecast %+v", c)
				}
				if len(blocks.snapshots) != snapshots {
					t.Fatal("a degraded clock read the engine")
				}
			} else if c.State != admission.StateDryRun {
				t.Fatalf("unmodelled pick = %+v", c)
			}
			after := forecastOf(t, o)
			if fault != "clock" {
				after.picks[admission.PredictNotModelled]--
			}
			if !maps.Equal(after.entries, before.entries) || after.picks != before.picks || after.ceiling != before.ceiling {
				t.Fatalf("forecast changed: before %+v, after %+v", before, after)
			}
			if checks, applies := blocks.calls(); len(checks) != 0 || len(applies) != 0 || blocks.marks != 0 || blocks.stateProbes != 0 {
				t.Fatalf("engine reached: %d checks, %d applies, %d marks, %d probes", len(checks), len(applies), blocks.marks, blocks.stateProbes)
			}
		})
	}
}

// A decision is installed only after its ending commits. A
// failed ending stops the turn with its pick and the rest queued; only
// the picks already ended changed the forecast. The retry charges each
// remaining pick once.
func TestOwnerForecastInstallsOnlyCommittedEndings(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, _, _ := policyOwner(t, f, blocks, dryPolicy(1))
	fail := errors.New("disk full")
	calls := 0
	end := endDryRunLedger
	setOwnerHook(t, o, &endDryRunLedger, func(l *store.AdmissionLedger, id admission.CandidateID) (admission.Candidate, bool, error) {
		calls++
		if calls == 2 {
			return admission.Candidate{}, false, fail
		}
		return end(l, id)
	})
	for _, addr := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"} {
		queuedAt(t, o, p, f.host, admission.SeverityHigh, addr)
	}
	if err := o.do(o.turn); !errors.Is(err, fail) {
		t.Fatalf("turn = %v", err)
	}
	if n := len(queuedCandidates(t, o)); n != 2 {
		t.Fatalf("%d picks still queued", n)
	}
	for _, c := range queuedCandidates(t, o) {
		if c.Attempts != 0 || c.Reason != 0 {
			t.Fatalf("an unended pick changed: %+v", c)
		}
	}
	fc := forecastOf(t, o)
	if len(fc.entries) != 1 || fc.picks[admission.PredictCapacityAdmit] != 1 || fc.ceiling.General.Used+fc.ceiling.Reserved.Used != 1 {
		t.Fatalf("forecast after a failed ending = %+v", fc)
	}
	turn(t, o)
	fc = forecastOf(t, o)
	if len(queuedCandidates(t, o)) != 0 || len(fc.entries) != 3 || fc.picks[admission.PredictCapacityAdmit] != 3 || fc.ceiling.General.Used+fc.ceiling.Reserved.Used != 3 {
		t.Fatalf("forecast after the retry = %+v", fc)
	}
	if n := outcomes(ledgerStatus(t, o), admission.DispositionDryRun); n != 3 {
		t.Fatalf("dry-run outcomes = %d", n)
	}
}

// A restart starts a new session from the real ceiling, without
// the forecast blocks or counts of the old one; the durable outcomes stay.
func TestOwnerRestartStartsANewForecast(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	r := &policyReader{p: dryPolicy(1)}
	opts := executeOptions(f, blocks)
	opts.Policy = r.read
	o := f.start(opts)
	observe(t, o, p, f, "192.0.2.10", "offset=1")
	turn(t, o)
	old := forecastOf(t, o)
	o.Stop()
	o = f.start(opts)
	f.host.advance(time.Second)
	observe(t, o, p, f, "192.0.2.10", "offset=2")
	turn(t, o)
	fc := forecastOf(t, o)
	if fc.id == old.id || fc.reset != resetStartup || fc.picks[admission.PredictCapacityAdmit] != 1 || fc.picks[admission.PredictExistingShadow] != 0 || len(fc.entries) != 1 {
		t.Fatalf("forecast after a restart = %+v, before %+v", fc, old)
	}
	if fc.ceiling.General.Used+fc.ceiling.Reserved.Used != 1 || liveUsed(t, o) != 0 {
		t.Fatalf("restart seeded simulated charges: %+v", fc.ceiling)
	}
	if n := outcomes(ledgerStatus(t, o), admission.DispositionDryRun); n != 2 {
		t.Fatalf("dry-run outcomes = %d", n)
	}
}

// Spent live ceiling and history budgets do not stop
// forecast selection, and nothing waits on them: picks reach the model,
// no ceiling deferral is recorded, and work left over by the member
// bound wakes the next turn without new input.
func TestOwnerForecastIgnoresLiveBudgets(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	live := validPolicy(1)
	live.CeilingLimit = 2
	o, r, mono := policyOwner(t, f, blocks, live)
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	turn(t, o)
	if budget := ceiling(t, o).Budget(admission.LaneGeneral); budget != 0 {
		t.Fatalf("fixture: live budget %d", budget)
	}
	dry := dryPolicy(2)
	dry.CeilingLimit = 2
	r.publish(dry)
	// Each in its own /64: the started ledger caps one range's queued work.
	for i := range admission.MaxBatchMembers + 1 {
		queuedAt(t, o, p, f.host, admission.SeverityHigh, fmt.Sprintf("2001:db8:%x::1", i+1))
	}
	mono.advance(time.Second)
	if err := o.do(func() error { o.scheduleDue = true; o.schedule(); return o.scheduleErr }); err != nil {
		t.Fatal(err)
	}
	if n := len(queuedCandidates(t, o)); n != 1 {
		t.Fatalf("%d picks left after one forecast turn", n)
	}
	mono.advance(time.Second)
	if err := o.do(func() error { o.schedule(); return o.scheduleErr }); err != nil {
		t.Fatal(err)
	}
	if n := len(queuedCandidates(t, o)); n != 0 {
		t.Fatalf("the forecast did not wake for the rest: %d queued", n)
	}
	if fc := forecastOf(t, o); fc.picks[admission.PredictCeiling] != admission.MaxBatchMembers+1 {
		t.Fatalf("forecast = %+v", fc)
	}
	for _, row := range ledgerStatus(t, o).Counters.Rows {
		if row.Reason == admission.ReasonCeiling.String() || row.Reason == admission.ReasonStorageShare.String() {
			t.Fatalf("a forecast recorded a live wait: %+v", row)
		}
	}
}

// The snapshot counts forecast addresses the real sets already
// hold. A manual timed block of a forecast address is not counted twice,
// an untimed one leaves the temporary set, and neither refunds the
// forecast's charge.
func TestOwnerForecastCountsRealBlocksOfForecastAddresses(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.temp, blocks.limit = 8, 11
	blocks.liveTemp, blocks.livePerm = map[string]bool{}, map[string]bool{}
	o, _, _ := policyOwner(t, f, blocks, dryPolicy(1))
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11")
	turn(t, o)
	blocks.set(func(b *fakeBlocks) { b.temp, b.liveTemp["192.0.2.10"] = 9, true })
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.12")
	turn(t, o)
	if fc := forecastOf(t, o); fc.picks[admission.PredictCapacityAdmit] != 2 || fc.picks[admission.PredictEqualTierWait] != 1 || fc.ceiling.General.Used+fc.ceiling.Reserved.Used != 2 {
		t.Fatalf("forecast after a manual timed block = %+v", fc)
	}
	blocks.set(func(b *fakeBlocks) { b.livePerm["192.0.2.11"] = true })
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.13")
	turn(t, o)
	if fc := forecastOf(t, o); fc.picks[admission.PredictCapacityAdmit] != 3 || fc.ceiling.General.Used+fc.ceiling.Reserved.Used != 3 {
		t.Fatalf("forecast after a manual untimed block = %+v", fc)
	}
}

func dryVerdictPolicy(epoch uint64, panel *fakePanel) ExecutionPolicy {
	p := verdictPolicy(epoch, panel)
	p.DryRun = true
	return p
}

// A dry run asks the panel about each pick the model
// would otherwise judge, and the pick waits for its answer with no
// forecast change. Block, an empty verdict or a failed exchange continues
// the forecast, which consumes the answer.
func TestOwnerForecastAsksThePanel(t *testing.T) {
	for name, answer := range map[string]func(string) (verdict.Response, error){
		"block": func(string) (verdict.Response, error) { return verdict.Response{Verdict: "block"}, nil },
		"empty": func(string) (verdict.Response, error) { return verdict.Response{}, nil },
		"error": func(string) (verdict.Response, error) {
			return unconfiguredClient.Ask(context.Background(), verdict.Request{})
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			panel := newFakePanel("")
			panel.answer = answer
			o, _, _ := policyOwner(t, f, blocks, dryVerdictPolicy(1, panel))
			id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
			turn(t, o)
			if c := candidate(t, o, id); c.State != admission.StateQueued || c.Reason != 0 || c.Attempts != 0 {
				t.Fatalf("asked pick = %+v", c)
			}
			if fc := forecastOf(t, o); len(fc.entries) != 0 || fc.picks != ([admission.PredictionSlots]uint64{}) {
				t.Fatalf("a pending pick changed the forecast: %+v", fc)
			}
			readyAnswers(t, o, 1)
			turn(t, o)
			if c := candidate(t, o, id); c.State != admission.StateDryRun || c.Attempts != 0 {
				t.Fatalf("answered pick = %+v", c)
			}
			if fc := forecastOf(t, o); fc.picks[admission.PredictCapacityAdmit] != 1 || len(fc.entries) != 1 {
				t.Fatalf("forecast = %+v", fc)
			}
			if s := verdictState(t, o); s.Asked != 1 || s.Ready != 0 || s.Pending != 0 {
				t.Fatalf("verdict status = %+v", s)
			}
			if _, applies := blocks.calls(); len(applies) != 0 || liveUsed(t, o) != 0 {
				t.Fatalf("a dry run applied %v", applies)
			}
		})
	}
}

// The forecast keeps the reserve for direct or corroborated
// work. With one automatic slot left, which the reserve holds, a general
// pick ends set_full and a direct-compromise pick is forecast into the
// reserved partition on its reserved lane.
func TestOwnerForecastKeepsTheReserve(t *testing.T) {
	for _, tc := range []struct {
		basis admission.Basis
		want  admission.Prediction
	}{
		{admission.BasisLocal, admission.PredictSetFull},
		{admission.BasisCompromise, admission.PredictCapacityAdmit},
	} {
		p := withTestRegistryBasis(t, tc.basis)
		f := newOwnerFixture(t)
		blocks := newFakeBlocks()
		blocks.temp, blocks.limit = 4, 5
		o, _, _ := policyOwner(t, f, blocks, dryPolicy(1))
		queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
		turn(t, o)
		fc := forecastOf(t, o)
		if fc.picks[tc.want] != 1 {
			t.Fatalf("basis %s: forecast = %+v, want one %s", tc.basis, fc, tc.want)
		}
		if tc.want == admission.PredictCapacityAdmit && (fc.entries["192.0.2.10"].partition != admission.PartitionReserved || fc.ceiling.Reserved.Used != 1) {
			t.Fatalf("basis %s: entry %+v, ceiling %+v", tc.basis, fc.entries["192.0.2.10"], fc.ceiling)
		}
	}
}

// A ready allow ends its pick as verdict_allow
// before any modelled capacity is judged, so it takes no forecast slot or
// charge, even once the set is full. Ready block answers then meet the
// model in order: a decision committed earlier in the turn fills the set
// for the next.
func TestOwnerForecastEndsPanelAllowsFirst(t *testing.T) {
	// Of 11 slots the reserve holds one the general picks never take.
	for name, temp := range map[string]int{"room": 9, "full": 10} {
		t.Run(name, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			blocks.temp, blocks.limit = 8, 11
			panel := newFakePanel("block")
			panel.answer = func(ip string) (verdict.Response, error) {
				if ip == "192.0.2.10" {
					return verdict.Response{Verdict: "allow"}, nil
				}
				return verdict.Response{Verdict: "block"}, nil
			}
			o, _, _ := policyOwner(t, f, blocks, dryVerdictPolicy(1, panel))
			allowed, _ := queuedAt(t, o, p, f.host, admission.SeverityCritical, "192.0.2.10")
			queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11")
			queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.12")
			turn(t, o)
			readyAnswers(t, o, 3)
			blocks.set(func(b *fakeBlocks) { b.temp = temp })
			turn(t, o)
			if c := candidate(t, o, allowed); c.State != admission.StateRefused || c.Reason != admission.ReasonVerdictAllow || c.Attempts != 0 {
				t.Fatalf("allowed pick = %+v", c)
			}
			fc := forecastOf(t, o)
			want := [admission.PredictionSlots]uint64{}
			want[admission.PredictCapacityAdmit], want[admission.PredictEqualTierWait] = 1, 1
			if temp == 10 {
				want[admission.PredictEqualTierWait] = 0
				want[admission.PredictCapacityAdmit], want[admission.PredictSetFull] = 0, 2
			}
			if fc.picks != want || uint64(len(fc.entries)) != want[admission.PredictCapacityAdmit] || uint64(fc.ceiling.General.Used+fc.ceiling.Reserved.Used) != want[admission.PredictCapacityAdmit] {
				t.Fatalf("forecast = %+v, want picks %v", fc, want)
			}
			if s := verdictState(t, o); s.AllowEndings != 1 || s.Asked != 3 || s.Ready != 0 {
				t.Fatalf("verdict status = %+v", s)
			}
			if len(queuedCandidates(t, o)) != 0 || liveUsed(t, o) != 0 {
				t.Fatal("picks left queued or the live ceiling was charged")
			}
		})
	}
}

// A pick waiting for its answer is passed over and takes no
// forecast slot, so later picks with answers fit before it.
func TestOwnerForecastPendingPicksTakeNoSlot(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.temp, blocks.limit = 8, 11
	gate := make(chan struct{})
	panel := newFakePanel("block")
	panel.answer = func(ip string) (verdict.Response, error) {
		if ip == "192.0.2.10" {
			<-gate
		}
		return verdict.Response{Verdict: "block"}, nil
	}
	o, _, _ := policyOwner(t, f, blocks, dryVerdictPolicy(1, panel))
	t.Cleanup(func() {
		select {
		case <-gate:
		default:
			close(gate)
		}
	})
	waiting, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11")
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.12")
	turn(t, o)
	readyAnswers(t, o, 2)
	turn(t, o)
	if c := candidate(t, o, waiting); c.State != admission.StateQueued || c.Reason != 0 {
		t.Fatalf("pending pick = %+v", c)
	}
	if fc := forecastOf(t, o); fc.picks[admission.PredictCapacityAdmit] != 2 || fc.picks[admission.PredictSetFull] != 0 {
		t.Fatalf("forecast = %+v", fc)
	}
	close(gate)
	readyAnswers(t, o, 1)
	turn(t, o)
	if fc := forecastOf(t, o); fc.picks[admission.PredictEqualTierWait] != 1 || len(queuedCandidates(t, o)) != 0 {
		t.Fatalf("forecast after the answer = %+v", fc)
	}
}

// A real block that covers the address, a forecast
// block that holds it, a full modelled set and a kind without a model end
// without a call.
func TestOwnerForecastAsksNothingItNeedNotAsk(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.refuse["192.0.2.11"] = firewall.BlockRefusedExisting
	panel := newFakePanel("block")
	o, _, mono := policyOwner(t, f, blocks, dryVerdictPolicy(1, panel))
	observe(t, o, p, f, "192.0.2.10", "offset=1")
	turn(t, o)
	readyAnswers(t, o, 1)
	turn(t, o)
	mono.advance(2 * time.Second)
	f.host.advance(2 * time.Second)
	if err := o.do(o.tick); err != nil {
		t.Fatal(err)
	}
	observe(t, o, p, f, "192.0.2.10", "offset=2")
	observe(t, o, p, f, "192.0.2.11", "offset=1")
	queuedKind(t, o, p, f.host, admission.SeverityHigh, "192.0.2.12", admission.KindPromote)
	turn(t, o)
	blocks.set(func(b *fakeBlocks) { b.temp, b.limit = 4, 4 })
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.13")
	turn(t, o)
	fc := forecastOf(t, o)
	// The repeat asks a day from two seconds later, beyond the readback
	// slack: the forecast block holds it.
	if fc.picks[admission.PredictCapacityAdmit] != 1 || fc.picks[admission.PredictPendingRecovery] != 1 || fc.picks[admission.PredictExistingActual] != 1 || fc.picks[admission.PredictNotModelled] != 1 || fc.picks[admission.PredictSetFull] != 1 {
		t.Fatalf("forecast = %+v", fc)
	}
	if asked, _, _, _ := panel.state(); len(asked) != 1 || len(queuedCandidates(t, o)) != 0 {
		t.Fatalf("asked %v", asked)
	}
}

// No answer from a dry run authorizes a live attempt. A live
// epoch drops it, and the pick asks again before it runs. Work queued
// before the ledger's first live start ends there, so the case that
// remains is a ledger that went live, ran a dry run and returned.
func TestOwnerForecastAnswersDoNotCarryIntoLive(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	panel := newFakePanel("allow")
	o, r, _ := policyOwner(t, f, blocks, verdictPolicy(1, panel))
	if err := o.do(func() error {
		if !o.ledger.LiveStarted() {
			return errors.New("the first live policy did not start live")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.publish(dryVerdictPolicy(2, panel))
	if err := o.Reload(); err != nil {
		t.Fatal(err)
	}
	// A turn asks nothing while the live stage retires, and only this test runs turns.
	eventually(t, "the live stage to retire", func() bool { return !verdictState(t, o).StageRetiring })
	id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	turn(t, o)
	readyAnswers(t, o, 1)
	panel.set(func(p *fakePanel) {
		p.answer = func(string) (verdict.Response, error) { return verdict.Response{Verdict: "block"}, nil }
	})
	r.publish(verdictPolicy(3, panel))
	if err := o.Reload(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the dry-run stage to retire", func() bool { return !verdictState(t, o).StageRetiring })
	turn(t, o)
	if c := candidate(t, o, id); c.State != admission.StateQueued || c.Reason != 0 {
		t.Fatalf("a dry-run allow ended a live pick: %+v", c)
	}
	readyAnswers(t, o, 1)
	turn(t, o)
	if c := candidate(t, o, id); c.State != admission.StateVerified {
		t.Fatalf("live pick = %+v", c)
	}
	if asked, _, _, _ := panel.state(); len(asked) != 2 {
		t.Fatalf("asked %v", asked)
	}
}

// A flip to dry run first finishes the live outcome a
// failed write left pending, without a refund or a second dispatch, and
// the forecast then starts from the ceiling that includes its charge. An
// unknown attempt from live work is still retired once its expiry passes,
// a bookkeeping write about earlier real work, not a new effect.
func TestOwnerFinishesLiveWorkAfterAFlipToDryRun(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.results["192.0.2.11"] = firewall.BlockResult{Effect: firewall.BlockUnknown}
	o, r, mono := policyOwner(t, f, blocks, validPolicy(1))
	failed := false
	finish := finishLedger
	setOwnerHook(t, o, &finishLedger, func(l *store.AdmissionLedger, id admission.ActionID, d admission.Disposition, lead time.Duration) (admission.Candidate, admission.AttemptRecord, error) {
		if d == admission.DispositionApplied && !failed {
			failed = true
			return admission.Candidate{}, admission.AttemptRecord{}, errors.New("disk full")
		}
		return finish(l, id, d, lead)
	})
	applied, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	unknown, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11")
	if err := o.do(o.turn); err == nil {
		t.Fatal("a failed outcome write did not fail the turn")
	}
	if c := candidate(t, o, applied); c.State != admission.StateExecuting {
		t.Fatalf("pending outcome = %+v", c)
	}
	r.publish(dryPolicy(2))
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.12")
	turn(t, o)
	if c := candidate(t, o, applied); c.State != admission.StateVerified || c.Attempts != 1 {
		t.Fatalf("live outcome after the flip = %+v", c)
	}
	_, applies := blocks.calls()
	if len(applies) != 1 || liveUsed(t, o) != 2 {
		t.Fatalf("%d applies, live used %d after the flip", len(applies), liveUsed(t, o))
	}
	fc := forecastOf(t, o)
	if fc.reset != resetModeChange || fc.picks[admission.PredictCapacityAdmit] != 1 || fc.ceiling.General.Used+fc.ceiling.Reserved.Used != 3 {
		t.Fatalf("forecast = %+v", fc)
	}
	c := candidate(t, o, unknown)
	// Retirement waits for the attempt's audit rows to be delivered.
	if err := o.do(o.deliverAudit); err != nil {
		t.Fatal(err)
	}
	mono.advance(25 * time.Hour)
	f.host.advance(25 * time.Hour)
	turn(t, o)
	if a := attemptOf(t, o, c); !a.Retired || len(blocks.retireCalls()) != 1 {
		t.Fatalf("unknown attempt in a dry run = %+v, %d retirement calls", a, len(blocks.retireCalls()))
	}
	if _, applies = blocks.calls(); len(applies) != 1 || blocks.marks != 0 {
		t.Fatalf("a dry run dispatched or repaired: %d applies, %d marks", len(applies), blocks.marks)
	}
}

// A forecast neither probes nor repairs an engine a live
// hold names, so the hold's probe deadline does not run a turn every
// second while the dry run lasts; the hold stays for the next live turn.
func TestOwnerForecastLeavesALiveHoldAlone(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.results["192.0.2.10"] = firewall.BlockResult{Effect: firewall.BlockUnknown, Err: fmt.Errorf("%w: no space left on device", firewall.ErrBlockBatchState)}
	o, r, mono := policyOwner(t, f, blocks, validPolicy(1))
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	turn(t, o)
	if executionHeld(t, o) == "" {
		t.Fatal("fixture: no execution hold")
	}
	r.publish(dryPolicy(2))
	if err := o.Reload(); err != nil {
		t.Fatal(err)
	}
	selections := 0
	preview := previewLedger
	setOwnerHook(t, o, &previewLedger, func(l *store.AdmissionLedger, answers map[admission.CandidateID]admission.Answer) ([]admission.Pick, error) {
		selections++
		return preview(l, answers)
	})
	if err := o.do(func() error { o.schedule(); return o.scheduleErr }); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		mono.advance(maxProbeWait)
		if err := o.do(func() error { o.schedule(); return o.scheduleErr }); err != nil {
			t.Fatal(err)
		}
	}
	if selections != 1 || blocks.marks != 0 || blocks.stateProbes != 0 || executionHeld(t, o) == "" {
		t.Fatalf("%d forecast turns, %d repairs, %d probes, held %q", selections, blocks.marks, blocks.stateProbes, executionHeld(t, o))
	}
}

// Work a refused policy holds is served once a valid epoch is
// published, even without a reload: the schedule checks for a newer epoch
// while a refusal holds work.
func TestOwnerServesHeldWorkOnANewerEpochWithoutAReload(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, r, mono := policyOwner(t, f, blocks, validPolicy(1))
	id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	conflict := validPolicy(1)
	conflict.CeilingLimit = 100
	r.publish(conflict)
	if err := o.Reload(); !errors.Is(err, ErrPolicy) {
		t.Fatalf("conflicting reload = %v", err)
	}
	if err := o.do(func() error { o.schedule(); return o.scheduleErr }); err != nil {
		t.Fatal(err)
	}
	if c := candidate(t, o, id); c.Reason != admission.ReasonEngineUnavailable {
		t.Fatalf("held pick = %+v", c)
	}
	r.publish(validPolicy(2))
	mono.advance(time.Second)
	if err := o.do(func() error { o.schedule(); return o.scheduleErr }); err != nil {
		t.Fatal(err)
	}
	if c := candidate(t, o, id); c.State != admission.StateVerified {
		t.Fatalf("held pick after a newer epoch = %+v", c)
	}
}

// A refusal during a dry run keeps the forecast session and the work it
// held; a valid dry-run epoch continues the same session, and a live one
// ends it. Held work that leaves the queue leaves the hold.
func TestOwnerForecastSurvivesARefusal(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, r, _ := policyOwner(t, f, blocks, dryPolicy(1))
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	turn(t, o)
	before := forecastOf(t, o)
	conflict := dryPolicy(1)
	conflict.CeilingLimit = 100
	r.publish(conflict)
	held, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11")
	stale, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.12")
	turn(t, o)
	if err := o.do(func() error {
		if !o.policyHeld[held] || !o.policyHeld[stale] {
			return fmt.Errorf("held = %v", o.policyHeld)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := o.do(func() error { _, err := o.ledger.Terminate(stale, admission.ReasonStale); return err }); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	if err := o.do(func() error {
		if o.policyHeld[stale] || !o.policyHeld[held] {
			return fmt.Errorf("held after an ending = %v", o.policyHeld)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.publish(dryPolicy(2))
	turn(t, o)
	fc := forecastOf(t, o)
	if fc.id != before.id || len(fc.entries) != 2 || fc.picks[admission.PredictCapacityAdmit] != 2 {
		t.Fatalf("forecast after the refusal = %+v, before %+v", fc, before)
	}
	r.publish(validPolicy(3))
	turn(t, o)
	if fc = forecastOf(t, o); fc != nil {
		t.Fatalf("a live epoch kept the forecast: %+v", fc)
	}
}

// A real covering block comes before a ready allow, and
// a ready allow before a forecast block that covers the address. The
// forecast block here appears while the call runs.
func TestOwnerForecastOrdersAllowsBetweenRealAndForecastBlocks(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	o, _, _ := policyOwner(t, f, blocks, dryVerdictPolicy(1, newFakePanel("allow")))
	covered, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	existing, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11")
	turn(t, o)
	readyAnswers(t, o, 2)
	if err := o.do(func() error {
		o.shadow.entries["192.0.2.10"] = shadowEntry{kind: admission.KindBlockIP, expires: f.host.now().Add(48 * time.Hour)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	blocks.set(func(b *fakeBlocks) { b.refuse["192.0.2.11"] = firewall.BlockRefusedExisting })
	turn(t, o)
	if c := candidate(t, o, covered); c.State != admission.StateRefused || c.Reason != admission.ReasonVerdictAllow {
		t.Fatalf("allowed pick under a forecast block = %+v", c)
	}
	if c := candidate(t, o, existing); c.State != admission.StateDryRun {
		t.Fatalf("allowed pick under a real block = %+v", c)
	}
	fc := forecastOf(t, o)
	if fc.picks[admission.PredictExistingActual] != 1 || fc.picks[admission.PredictExistingShadow]+fc.picks[admission.PredictPendingRecovery] != 0 || verdictState(t, o).AllowEndings != 1 {
		t.Fatalf("forecast = %+v", fc)
	}
}

// A general pick cannot ask the panel when only the set reserve is free.
func TestOwnerForecastFullPartitionDoesNotAskPanel(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.temp, blocks.limit = 4, 5
	panel := newFakePanel("block")
	o, _, _ := policyOwner(t, f, blocks, dryVerdictPolicy(1, panel))
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.90")
	turn(t, o)
	if state := verdictState(t, o); state.Asked != 0 || state.Pending != 0 {
		t.Fatalf("full general partition asked the panel: %+v", state)
	}
	fc := forecastOf(t, o)
	if fc.picks[admission.PredictSetFull] != 1 || len(fc.entries) != 0 || fc.ceiling.General.Used != 0 || fc.ceiling.Reserved.Used != 0 {
		t.Fatalf("full partition changed forecast: %+v", fc)
	}
}

// After a live period each forecast turn reads the slots the ledger's
// records hold, so the record of a block the live period applied occupies
// its partition in the model.
func TestOwnerForecastSeedsTheLedgerRecordsAfterALivePeriod(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.limit = 50
	o, r, mono := policyOwner(t, f, blocks, validPolicy(1))
	applied, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	turn(t, o)
	if c := candidate(t, o, applied); c.State != admission.StateVerified {
		t.Fatalf("live block = %+v", c)
	}
	r.publish(dryPolicy(2))
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.12")
	turn(t, o)
	occ := dryRunState(t, o).Occupancy
	if occ == nil || occ.General.Used != 2 || occ.Reserved.Used != 0 {
		t.Fatalf("occupancy after the live period = %+v; want the record and the forecast block in general", occ)
	}
	session := forecastOf(t, o).id
	blocks.set(func(b *fakeBlocks) { b.removed["192.0.2.10"] = true })
	later(t, o, f, mono)
	later(t, o, f, mono)
	if st := ledgerStatus(t, o); st.Effects.General != 0 {
		t.Fatalf("live record did not end: %+v", st.Effects)
	}
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.13")
	turn(t, o)
	occ = dryRunState(t, o).Occupancy
	if forecastOf(t, o).id != session || occ == nil || occ.General.Used != 2 || occ.Reserved.Used != 0 {
		t.Fatalf("second turn kept the ended live record: %+v", occ)
	}
}

// A range is forecast as live admission would run it: the engine checks
// its prefix, it charges one ceiling unit and holds two slots of the
// set, and the panel is never asked about it. Of 11 slots the reserve
// holds one, so the range fills the general partition and a higher
// address then finds the set full: a range is never replaced. The next
// snapshot names the range by its prefix, and a range the real sets
// already hold takes no modelled slot.
func TestForecastModelsRange(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.temp, blocks.limit = 8, 11
	panel := newFakePanel("block")
	o, _, _ := policyOwner(t, f, blocks, dryVerdictPolicy(1, panel))
	id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	turn(t, o)
	if c := candidate(t, o, id); c.State != admission.StateDryRun || c.Attempts != 0 {
		t.Fatalf("range pick = %+v", c)
	}
	if len(blocks.snapshots) != 1 || len(blocks.snapshots[0]) != 1 || blocks.snapshots[0][0].Net != testPrefix(t).Prefix() || blocks.snapshots[0][0].IP != "" {
		t.Fatalf("snapshots = %+v; want the range checked by its prefix", blocks.snapshots)
	}
	fc := forecastOf(t, o)
	entry, ok := fc.entries[testRange]
	if !ok || len(fc.entries) != 1 || entry.kind != admission.KindBlockSubnet || entry.partition != admission.PartitionGeneral || fc.picks[admission.PredictCapacityAdmit] != 1 {
		t.Fatalf("forecast = %+v; want the range admitted under its prefix", fc)
	}
	if fc.ceiling.General.Used+fc.ceiling.Reserved.Used != 1 {
		t.Fatalf("forecast ceiling = %+v; want one unit", fc.ceiling)
	}
	if occ := dryRunState(t, o).Occupancy; occ == nil || occ.ShadowOnly != 2 || occ.General.Used != 2 || occ.General.Free != 0 {
		t.Fatalf("occupancy = %+v; want the range in two general slots", occ)
	}
	// The example store names addresses: a range is counted, not stored.
	if d := dryRunState(t, o); d.RecordErrors != 0 || d.ExamplesLost != 0 {
		t.Fatalf("examples: %d record errors, %d lost", d.RecordErrors, d.ExamplesLost)
	}
	queuedAt(t, o, p, f.host, admission.SeverityCritical, "192.0.2.10")
	turn(t, o)
	fc = forecastOf(t, o)
	if _, kept := fc.entries[testRange]; !kept || len(fc.entries) != 1 || fc.picks[admission.PredictSetFull] != 1 {
		t.Fatalf("forecast = %+v; want the address set_full beside the range", fc)
	}
	if shadows := blocks.shadows[len(blocks.shadows)-1]; len(shadows) != 1 || shadows[0] != testRange {
		t.Fatalf("snapshot forecast targets = %v; want the range prefix", shadows)
	}
	if asked, _, _, _ := panel.state(); len(asked) != 0 {
		t.Fatalf("the forecast asked the panel %v", asked)
	}
	// A new address pick takes the next snapshot; it finds room and waits
	// for the panel.
	blocks.set(func(b *fakeBlocks) { b.liveTemp = map[string]bool{testRange: true} })
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.11")
	turn(t, o)
	if occ := dryRunState(t, o).Occupancy; occ == nil || occ.ShadowOnly != 0 || occ.General.Free != 2 {
		t.Fatalf("occupancy = %+v; want no modelled slot for a range the sets hold", occ)
	}
	if _, applies := blocks.calls(); len(applies) != 0 || liveUsed(t, o) != 0 {
		t.Fatalf("a forecast applied %v", applies)
	}
}

// A range needs two free slots in one partition and never replaces a
// block: with one general and one reserved slot free, a Critical range
// beside a High forecast address is forecast set_full, charging nothing.
func TestForecastRangeDefersOnFullSet(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	blocks.temp, blocks.limit = 8, 11
	o, _, _ := policyOwner(t, f, blocks, dryPolicy(1))
	queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	turn(t, o)
	id, _ := queuedTarget(t, o, p, f.host, admission.SeverityCritical, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
	turn(t, o)
	if c := candidate(t, o, id); c.State != admission.StateDryRun || c.Attempts != 0 {
		t.Fatalf("range pick = %+v", c)
	}
	fc := forecastOf(t, o)
	if _, kept := fc.entries["192.0.2.10"]; !kept || len(fc.entries) != 1 || fc.picks[admission.PredictSetFull] != 1 || fc.picks[admission.PredictCapacityEvict] != 0 {
		t.Fatalf("forecast = %+v; want the range set_full and the address kept", fc)
	}
	if fc.ceiling.General.Used+fc.ceiling.Reserved.Used != 1 {
		t.Fatalf("forecast ceiling = %+v; want only the address's unit", fc.ceiling)
	}
}

// A range the ledger finds covering what must not be blocked, or one the
// engine guard refuses, is forecast as withheld for collateral: no
// forecast block, no charge and nothing applied.
func TestForecastRangeCollateralPredictsRefused(t *testing.T) {
	for _, layer := range []string{"ledger", "engine guard"} {
		t.Run(layer, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			opts := executeOptions(f, blocks)
			opts.Policy = func() ExecutionPolicy { return dryPolicy(1) }
			if layer == "ledger" {
				opts.Collateral = func(p netip.Prefix) (string, bool) { return "trusted_proxy_range", p == testPrefix(t).Prefix() }
			} else {
				blocks.refuse[testRange] = firewall.BlockRefusedProtected
			}
			o := f.start(opts)
			id, _ := queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, testPrefix(t))
			turn(t, o)
			if c := candidate(t, o, id); c.State != admission.StateWithheld || c.Reason != admission.ReasonCollateral || c.Attempts != 0 {
				t.Fatalf("range = state %s reason %s attempts %d, want withheld as collateral", c.State, c.Reason, c.Attempts)
			}
			fc := forecastOf(t, o)
			if fc == nil || len(fc.entries) != 0 || fc.picks[admission.PredictCapacityAdmit] != 0 || fc.ceiling.General.Used+fc.ceiling.Reserved.Used != 0 {
				t.Fatalf("forecast = %+v; want no forecast block or charge", fc)
			}
			if _, applies := blocks.calls(); len(applies) != 0 || liveUsed(t, o) != 0 {
				t.Fatalf("a collateral range applied %v", applies)
			}
		})
	}
}

// A forecast models each source range's share of the ceiling with the
// policy's netblock threshold as its floor: at a ceiling of 64 and a
// threshold of 3, the fourth single block from one /24 ends as range_share
// and charges nothing, while a block from another range still passes.
func TestForecastModelsRangeShare(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	policy := dryPolicy(1)
	policy.CeilingLimit = 64
	policy.Netblock = admission.NetblockPolicy{Threshold: 3, Window: admission.HistoryRetention}
	o, _, _ := policyOwner(t, f, blocks, policy)
	for _, addr := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "198.51.100.1", "2001:db8:1::1"} {
		queuedAt(t, o, p, f.host, admission.SeverityHigh, addr)
	}
	turn(t, o)
	fc := forecastOf(t, o)
	if fc.picks[admission.PredictCapacityAdmit] != 5 || fc.picks[admission.PredictRangeShare] != 1 || len(fc.entries) != 5 {
		t.Fatalf("forecast picks %v with %d entries, want 5 admitted and 1 range_share", fc.picks, len(fc.entries))
	}
	if used := fc.ceiling.General.Used + fc.ceiling.Reserved.Used; used != 5 {
		t.Fatalf("forecast ceiling used %d, want 5", used)
	}
	for _, addr := range []string{"198.51.100.1", "2001:db8:1::1"} {
		if _, ok := fc.entries[addr]; !ok {
			t.Fatalf("forecast entries %v lack %s", fc.entries, addr)
		}
	}
}
