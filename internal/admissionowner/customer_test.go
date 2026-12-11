package admissionowner

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/store"
)

// withIntelRegistry makes the owner register one producer whose check is
// outside intel, and an incident entry that wraps it.
func withIntelRegistry(t testing.TB) *admission.Producer {
	t.Helper()
	reg, err := admission.NewRegistry(func(check string) (string, admission.Policy, bool) {
		return check, admission.Policy{Family: admission.FamilyReputation, Basis: admission.BasisIntel, Attribution: admission.Attributions(admission.AttributionDerived)}, check == "reputation"
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := reg.Register(admission.ProducerSpec{ID: "reputation_scan", Entry: admission.EntryScan, Observation: admission.ObservationScanPass, Checks: []string{"reputation"},
		Claims: []admission.ClaimKind{admission.ClaimAccount}, Attribution: admission.Attributions(admission.AttributionDerived)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = reg.Register(admission.ProducerSpec{ID: "incident", Entry: admission.EntryIncident, Observation: admission.ObservationEventSeq, Checks: []string{"reputation"}}); err != nil {
		t.Fatal(err)
	}
	reg.Seal()
	prev := buildRegistry
	buildRegistry = func() (*admission.Registry, map[admission.ProducerID]*admission.Producer, error) {
		return reg, map[admission.ProducerID]*admission.Producer{p.ID(): p}, nil
	}
	t.Cleanup(func() { buildRegistry = prev })
	return p
}

// queuedIntel queues a block of addr whose one root is outside intel
// observed now, with edit applied to the request before it is enqueued.
func queuedIntel(t testing.TB, o *Owner, p *admission.Producer, host *fakeHost, addr string, edit func(*admission.CandidateRequest)) admission.CandidateID {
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
			Check: "reputation", Attribution: admission.AttributionDerived, FindingID: "0123456789abcdef", Severity: admission.SeverityHigh,
			Observation: admission.ObservationRef{Stream: "log:reputation_scan", Cursor: "intel=" + addr, Version: 1},
			ObservedAt:  now, Parser: admission.ParserRef{Name: "reputation", Version: 1}, Target: target,
			Intel: &admission.IntelRef{Source: "feed", Expires: now.Add(30 * time.Hour)},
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

// standingOf answers the account each listed address has standing for.
func standingOf(accounts map[string]string) admission.StandingLookup {
	return func(target admission.Target) (string, bool) {
		addr, ok := target.Addr()
		if !ok {
			return "", false
		}
		account, found := accounts[addr.String()]
		return account, found
	}
}

// addressTarget is addr as a candidate targets it.
func addressTarget(t testing.TB, addr string) admission.Target {
	t.Helper()
	target, err := admission.CanonicalAddress(addr, admission.Caps{IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	return target
}

// standingRefusals is how many intel blocks through entry the comparison
// counted refused for customer standing under the flip preview.
func standingRefusals(o *Owner, entry admission.Entry, preview string) uint64 {
	o.compare.mu.Lock()
	defer o.compare.mu.Unlock()
	return o.compare.counts[compareKey{entry: entry, check: registeredCheck("reputation"), kind: admission.KindBlockIP, decision: decisionRefused,
		reason: admission.ReasonCustomerStanding, preview: preview}]
}

// A live block resting on outside intel alone is withheld when a customer
// recently used its address for a trusted login: it never reaches the
// engine and the comparison counts it refused for customer standing. The
// daemon hears of every block a turn withheld in one call, with the
// account, after the endings commit. Work without standing runs, and a
// turn that withholds nothing hands over nothing.
func TestOwnerExecuteWithholdsForCustomer(t *testing.T) {
	p := withIntelRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	opts := executeOptions(f, blocks)
	opts.Standing = standingOf(map[string]string{"192.0.2.10": "alice", "192.0.2.12": "bob"})
	var o *Owner
	ids := map[string]admission.CandidateID{}
	var calls [][]Withhold
	opts.Withheld = func(w []Withhold) {
		for _, h := range w {
			addr, _ := h.Target.Addr()
			c, err := o.ledger.Candidate(ids[addr.String()])
			if err != nil || c.State != admission.StateWithheld || c.Reason != admission.ReasonCustomerStanding {
				t.Errorf("%s when the daemon heard of it: %+v, %v; want withheld for customer standing", addr, c, err)
			}
		}
		calls = append(calls, w)
	}
	o = f.start(opts)
	for _, addr := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"} {
		ids[addr] = queuedIntel(t, o, p, f.host, addr, nil)
	}
	turn(t, o)
	if _, applies := blocks.calls(); len(applies) != 1 || len(applies[0]) != 1 || applies[0][0].IP != "192.0.2.11" {
		t.Fatalf("applied = %+v, want only the block without standing", applies)
	}
	for _, addr := range []string{"192.0.2.10", "192.0.2.12"} {
		if c := candidate(t, o, ids[addr]); c.State != admission.StateWithheld || c.Reason != admission.ReasonCustomerStanding || c.Attempts != 0 {
			t.Fatalf("%s = state %s reason %s attempts %d, want withheld for customer standing", addr, c.State, c.Reason, c.Attempts)
		}
	}
	if n := standingRefusals(o, admission.EntryScan, ""); n != 2 {
		t.Fatalf("comparison counted %d customer standing refusals, want 2", n)
	}
	want := []Withhold{
		{Target: addressTarget(t, "192.0.2.10"), Account: "alice", Check: "reputation", Entry: admission.EntryScan, FindingID: "0123456789abcdef"},
		{Target: addressTarget(t, "192.0.2.12"), Account: "bob", Check: "reputation", Entry: admission.EntryScan, FindingID: "0123456789abcdef"},
	}
	if len(calls) != 1 {
		t.Fatalf("Withheld called %d times, want once for the turn: %+v", len(calls), calls)
	}
	got := slices.Clone(calls[0])
	slices.SortFunc(got, func(a, b Withhold) int { return strings.Compare(a.Account, b.Account) })
	if !slices.Equal(got, want) {
		t.Fatalf("withheld = %+v, want %+v", got, want)
	}
	turn(t, o)
	if len(calls) != 1 {
		t.Fatalf("a turn that withheld nothing called Withheld: %+v", calls[1:])
	}
}

// Local evidence lifts the rule: the block a local observation asks for
// runs at an address with customer standing, and nothing is withheld.
func TestOwnerLocalRootNotWithheld(t *testing.T) {
	p := withTestRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	opts := executeOptions(f, blocks)
	opts.Standing = standingOf(map[string]string{"192.0.2.10": "alice"})
	opts.Withheld = func(w []Withhold) { t.Errorf("withheld %+v", w) }
	o := f.start(opts)
	id, _ := queuedAt(t, o, p, f.host, admission.SeverityHigh, "192.0.2.10")
	turn(t, o)
	if _, applies := blocks.calls(); len(applies) != 1 || len(applies[0]) != 1 || applies[0][0].IP != "192.0.2.10" {
		t.Fatalf("applied = %+v, want the local block", applies)
	}
	if c := candidate(t, o, id); c.State != admission.StateVerified {
		t.Fatalf("candidate = %+v, want verified", c)
	}
}

// A dry run ends a withheld block as the live owner would and counts it
// refused for customer standing, so the dry-run comparison sees it. It
// forecasts no block for it and hands the daemon nothing.
func TestOwnerDryRunWithholdRaisesNothing(t *testing.T) {
	p := withIntelRegistry(t)
	f := newOwnerFixture(t)
	blocks := newFakeBlocks()
	opts := executeOptions(f, blocks)
	opts.Policy = (&policyReader{p: dryPolicy(1)}).read
	opts.Standing = standingOf(map[string]string{"192.0.2.10": "alice"})
	opts.Withheld = func(w []Withhold) { t.Errorf("a dry run handed over %+v", w) }
	o := f.start(opts)
	id := queuedIntel(t, o, p, f.host, "192.0.2.10", nil)
	turn(t, o)
	if c := candidate(t, o, id); c.State != admission.StateWithheld || c.Reason != admission.ReasonCustomerStanding {
		t.Fatalf("candidate = state %s reason %s, want withheld for customer standing", c.State, c.Reason)
	}
	if n := standingRefusals(o, admission.EntryScan, ""); n != 1 {
		t.Fatalf("comparison counted %d customer standing refusals, want 1", n)
	}
	fc := forecastOf(t, o)
	if fc == nil || len(fc.entries) != 0 || fc.picks != [admission.PredictionSlots]uint64{} {
		t.Fatalf("forecast = %+v, want a session with no block and no prediction", fc)
	}
	if _, applies := blocks.calls(); len(applies) != 0 {
		t.Fatalf("a dry run applied %+v", applies)
	}
}

// An owner without an engine previews its queue before the live start; a
// block withheld for customer standing ends withheld there too, counted
// refused, and the daemon hears of no preview.
func TestOwnerComparisonPreviewWithholdsForCustomer(t *testing.T) {
	p := withIntelRegistry(t)
	f := newOwnerFixture(t)
	opts := previewOptions(f)
	opts.Standing = standingOf(map[string]string{"192.0.2.10": "alice"})
	opts.Withheld = func(w []Withhold) { t.Errorf("a preview handed over %+v", w) }
	o := f.start(opts)
	id := queuedIntel(t, o, p, f.host, "192.0.2.10", nil)
	turn(t, o)
	if c := candidate(t, o, id); c.State != admission.StateWithheld || c.Reason != admission.ReasonCustomerStanding {
		t.Fatalf("candidate = state %s reason %s, want withheld for customer standing", c.State, c.Reason)
	}
	if n := standingRefusals(o, admission.EntryScan, ""); n != 1 {
		t.Fatalf("comparison counted %d customer standing refusals, want 1", n)
	}
}

// A range preview, stamped for legacy or ended by a dry run, is withheld
// for customer standing and counted, and raises no customer alert.
func TestOwnerRangePreviewWithCustomerStanding(t *testing.T) {
	for _, mode := range []string{"stamped preview", "dry run"} {
		t.Run(mode, func(t *testing.T) {
			p := withTestRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			opts := executeOptions(f, blocks)
			if mode == "dry run" {
				opts.Policy = (&policyReader{p: dryPolicy(1)}).read
			}
			customer := addressTarget(t, "198.51.100.42")
			opts.Standing = func(target admission.Target) (string, bool) {
				if target.Covers(customer) {
					return "alice", true
				}
				return "", false
			}
			opts.Withheld = func(w []Withhold) { t.Errorf("range preview delivered %+v", w) }
			o := f.start(opts)
			prefix, err := admission.CanonicalPrefix("198.51.100.0/24", admission.Caps{})
			if err != nil {
				t.Fatal(err)
			}
			var id admission.CandidateID
			if mode == "dry run" {
				id, _ = queuedTarget(t, o, p, f.host, admission.SeverityHigh, "198.51.100.7", admission.KindBlockSubnet, prefix)
			} else {
				turn(t, o)
				root := mintAt(t, o, f, "offset=range-standing", "198.51.100.7")
				if err = o.RespondPreview(admission.KindBlockSubnet, "198.51.100.0/24", root, admission.EntryMailSubnet); err != nil {
					t.Fatal(err)
				}
				if err = o.do(o.drain); err != nil {
					t.Fatal(err)
				}
				queued := queuedCandidates(t, o)
				if len(queued) != 1 || !queued[0].Preview {
					t.Fatalf("queued = %+v, want one stamped range preview", queued)
				}
				if id, err = queued[0].ID(); err != nil {
					t.Fatal(err)
				}
			}
			turn(t, o)
			if c := candidate(t, o, id); c.State != admission.StateWithheld || c.Reason != admission.ReasonCustomerStanding || c.Attempts != 0 {
				t.Fatalf("range preview = %+v, want withheld for standing without an attempt", c)
			}
			key := compareKey{entry: admission.EntryMailSubnet, check: registeredCheck("ssh_brute"), kind: admission.KindBlockSubnet,
				decision: decisionRefused, reason: admission.ReasonCustomerStanding}
			o.compare.mu.Lock()
			count := o.compare.counts[key]
			o.compare.mu.Unlock()
			if count != 1 {
				t.Errorf("comparison counted %d withheld ranges, want one", count)
			}
			if _, applied := blocks.calls(); len(applied) != 0 {
				t.Fatalf("range preview applied %+v", applied)
			}
		})
	}
}

func TestOwnerWithholdDeliveryAfterEndingFailure(t *testing.T) {
	p := withIntelRegistry(t)
	f := newOwnerFixture(t)
	opts := executeOptions(f, newFakeBlocks())
	opts.Standing = standingOf(map[string]string{"192.0.2.10": "alice", "192.0.2.12": "bob"})
	var calls [][]Withhold
	opts.Withheld = func(w []Withhold) { calls = append(calls, w) }
	o := f.start(opts)
	ids := map[string]admission.CandidateID{}
	for _, addr := range []string{"192.0.2.10", "192.0.2.12"} {
		ids[addr] = queuedIntel(t, o, p, f.host, addr, nil)
	}
	fault := errors.New("ending failed")
	writes := 0
	setOwnerHook(t, o, &terminateLedger, func(l *store.AdmissionLedger, id admission.CandidateID, reason admission.Reason) (admission.Candidate, error) {
		writes++
		if writes == 2 {
			return admission.Candidate{}, fault
		}
		return l.Terminate(id, reason)
	})
	if err := o.do(o.turn); !errors.Is(err, fault) {
		t.Fatalf("turn error = %v, want the second ending to fail", err)
	}
	if len(calls) != 1 || len(calls[0]) != 1 {
		t.Fatalf("first turn delivered %+v, want one committed ending", calls)
	}
	for addr, id := range ids {
		c := candidate(t, o, id)
		if calls[0][0].Target == c.Key.Target {
			if c.State != admission.StateWithheld || c.Reason != admission.ReasonCustomerStanding {
				t.Fatalf("delivered %s before the ending committed: %+v", addr, c)
			}
		} else if c.State != admission.StateQueued {
			t.Fatalf("failed ending for %s left state %s", addr, c.State)
		}
	}
	turn(t, o)
	turn(t, o)
	if len(calls) != 2 || len(calls[1]) != 1 || calls[1][0].Target == calls[0][0].Target {
		t.Fatalf("deliveries after retry = %+v, want one for each target", calls)
	}
	for _, call := range calls {
		addr, _ := call[0].Target.Addr()
		c := candidate(t, o, ids[addr.String()])
		if c.State != admission.StateWithheld || c.Reason != admission.ReasonCustomerStanding {
			t.Fatalf("delivered %s with state %s and reason %s", addr, c.State, c.Reason)
		}
	}
}

func TestOwnerWithholdDeliveryAfterApplyFailure(t *testing.T) {
	for _, failure := range []string{"error", "panic"} {
		t.Run(failure, func(t *testing.T) {
			p := withIntelRegistry(t)
			f := newOwnerFixture(t)
			blocks := newFakeBlocks()
			fault := errors.New("apply failed")
			if failure == "error" {
				blocks.applyErr = fault
			} else {
				blocks.afterApply = func(*fakeBlocks) { panic(fault) }
			}
			opts := executeOptions(f, blocks)
			opts.Standing = standingOf(map[string]string{"192.0.2.10": "alice"})
			var calls [][]Withhold
			opts.Withheld = func(w []Withhold) { calls = append(calls, w) }
			o := f.start(opts)
			id := queuedIntel(t, o, p, f.host, "192.0.2.10", nil)
			queuedIntel(t, o, p, f.host, "192.0.2.11", nil)
			err := o.do(func() (err error) {
				defer func() {
					if v := recover(); v != nil {
						if v != fault {
							panic(v)
						}
						err = fault
					}
				}()
				return o.turn()
			})
			switch failure {
			case "panic":
				if err != fault {
					t.Fatalf("recovered %v, want the apply panic", err)
				}
			case "error":
				if err != nil || o.status().Owner.ExecutionHeld == "" {
					t.Fatalf("turn error %v, want a completed turn with execution held", err)
				}
			}
			turn(t, o)
			c := candidate(t, o, id)
			if c.State != admission.StateWithheld || c.Reason != admission.ReasonCustomerStanding ||
				len(calls) != 1 || len(calls[0]) != 1 || calls[0][0].Target != c.Key.Target {
				t.Fatalf("ending = %+v, deliveries = %+v, want one committed withhold", c, calls)
			}
		})
	}
}

// Work the schedule withholds before it waits keeps the reservation's
// alert: an executing owner hands the daemon one Withhold with the
// account, after the ending commits, for the block it would have run.
// A stamped preview withheld the same way hands over nothing.
func TestOwnerScheduleWithholdAlerts(t *testing.T) {
	for _, mode := range []string{"block", "preview", "missing engine", "allowed", "mixed"} {
		t.Run(mode, func(t *testing.T) {
			p := withIntelRegistry(t)
			f := newOwnerFixture(t)
			opts := executeOptions(f, newFakeBlocks())
			if mode == "missing engine" {
				opts.Blocks = func() BlockEngine { return nil }
			}
			if mode == "allowed" {
				policy := validPolicy(1)
				policy.VerdictEnabled = true
				opts.Policy = func() ExecutionPolicy { return policy }
			}
			standing := false
			opts.Standing = func(target admission.Target) (string, bool) {
				if !standing {
					return "", false
				}
				return standingOf(map[string]string{"192.0.2.10": "alice", "192.0.2.11": "bob"})(target)
			}
			var o *Owner
			var id admission.CandidateID
			var calls [][]Withhold
			opts.Withheld = func(w []Withhold) {
				if c, err := o.ledger.Candidate(id); err != nil || c.State != admission.StateWithheld {
					t.Errorf("delivered before the ending committed: %+v, %v", c, err)
				}
				calls = append(calls, w)
			}
			o = f.start(opts)
			// A running attempt on the address holds it, so later work on
			// it waits for recovery.
			running := queuedIntel(t, o, p, f.host, "192.0.2.10", nil)
			if err := o.do(func() error {
				_, a, _, err := o.ledger.Reserve(running, admission.LaneGeneral, o.now.Add(time.Hour))
				if err != nil {
					return err
				}
				_, _, _, err = o.ledger.Execute(a.Attempt.ID)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			id = queuedIntel(t, o, p, f.host, "192.0.2.10", func(req *admission.CandidateRequest) {
				req.Generation, req.Preview = 2, mode == "preview"
			})
			if mode == "mixed" {
				queuedIntel(t, o, p, f.host, "192.0.2.11", nil)
			}
			if err := o.do(func() error {
				standing = true
				if mode == "allowed" {
					o.verdicts.ready = map[admission.CandidateID]verdictResult{
						id: {Key: jobKey{Candidate: id, Attempt: 1, Epoch: o.policy.Epoch}, IP: "192.0.2.10",
							Reason: "CSM auto-block: reputation", Answer: answerAllow, completed: monoNow()},
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			turn(t, o)
			if c := candidate(t, o, id); c.State != admission.StateWithheld || c.Reason != admission.ReasonCustomerStanding || c.Attempts != 0 {
				t.Fatalf("held work = %s/%s, %d attempts; want withheld for customer standing", c.State, c.Reason, c.Attempts)
			}
			if mode == "preview" || mode == "missing engine" || mode == "allowed" {
				if len(calls) != 0 {
					t.Fatalf("%s handed over %+v", mode, calls)
				}
				return
			}
			want := []Withhold{{Target: addressTarget(t, "192.0.2.10"), Account: "alice", Check: "reputation", Entry: admission.EntryScan, FindingID: "0123456789abcdef"}}
			if mode == "mixed" {
				want = append(want, Withhold{Target: addressTarget(t, "192.0.2.11"), Account: "bob", Check: "reputation", Entry: admission.EntryScan, FindingID: "0123456789abcdef"})
			}
			if len(calls) != 1 || !slices.Equal(calls[0], want) {
				t.Fatalf("withheld = %+v, want one call with %+v", calls, want)
			}
			turn(t, o)
			if len(calls) != 1 {
				t.Fatalf("a later turn handed over %+v again", calls[1:])
			}
		})
	}
}
