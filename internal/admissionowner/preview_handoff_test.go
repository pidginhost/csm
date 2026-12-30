package admissionowner

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

func TestBlockLifetimeAcrossIngressHandoff(t *testing.T) {
	for _, tc := range []struct {
		name              string
		first, next, want time.Duration
	}{
		{"longer", time.Hour, 3 * time.Hour, 3 * time.Hour},
		{"shorter", 3 * time.Hour, time.Hour, 3 * time.Hour},
		{"default first", 0, time.Hour, day},
		{"default last", time.Hour, 0, day},
		{"longer than default", 0, 2 * day, 2 * day},
	} {
		for _, taken := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/taken=%t", tc.name, taken), func(t *testing.T) {
				withTestRegistry(t)
				f := newOwnerFixture(t)
				blocks := newFakeBlocks()
				policy := validPolicy(1)
				policy.BlockExpiry = 2 * day
				o := stepOwner(t, f, &actionSink{}, blocks, policy)
				root := mintNamed(t, o, f, "block", "192.0.2.51")
				submit := func(ttl time.Duration) {
					t.Helper()
					if err := o.Respond(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, ttl); err != nil {
						t.Fatal(err)
					}
				}
				submit(tc.first)
				if taken {
					first := o.ingress.Take(1)
					submit(tc.next)
					if err := o.do(func() error { _, err := drainGroupOf(o.ingress, o.ledger, first); return err }); err != nil {
						t.Fatal(err)
					}
				} else {
					submit(tc.next)
				}
				respondPreview(t, o, root, 7*day)
				turn(t, o)
				if _, applies := blocks.calls(); len(applies) != 1 || len(applies[0]) != 1 || !applies[0][0].ExpiresAt.Equal(f.host.now().Add(tc.want)) {
					t.Fatalf("want one block lasting %v, got %+v", tc.want, applies)
				}
			})
		}
	}
}

func TestScanPreviewAcrossIngressHandoff(t *testing.T) {
	for _, taken := range []bool{false, true} {
		t.Run(fmt.Sprint(taken), func(t *testing.T) {
			withTestRegistry(t)
			f := newOwnerFixture(t)
			sink := &actionSink{}
			blocks := newFakeBlocks()
			o := stepOwner(t, f, sink, blocks, validPolicy(1))
			root := mintNamed(t, o, f, "both", "192.0.2.52")
			if err := o.Respond(admission.KindBlockIP, targetOf(root), root, admission.EntryScan, time.Hour); err != nil {
				t.Fatal(err)
			}
			first := o.ingress.Take(1)
			if !taken {
				o.ingress.Release(first)
			}
			for range 2 {
				if err := o.RespondPreview(admission.KindBlockIP, targetOf(root), root, admission.EntryScan, 4*time.Hour); err != nil {
					t.Fatal(err)
				}
			}
			if taken {
				if err := o.do(func() error { _, err := drainGroupOf(o.ingress, o.ledger, first); return err }); err != nil {
					t.Fatal(err)
				}
			}
			if err := o.do(o.drain); err != nil {
				t.Fatal(err)
			}
			turn(t, o)
			steps := previewSteps(t, o, sink)
			if len(steps) != 1 || steps[0].Preview != admission.FlipMailLoginSpray || steps[0].Reason != "general lane, expires "+f.host.now().Add(4*time.Hour).UTC().Format(time.RFC3339) {
				t.Fatalf("want one four hour spray preview, got %+v", steps)
			}
			if _, applies := blocks.calls(); len(applies) != 1 || len(applies[0]) != 1 || !applies[0][0].ExpiresAt.Equal(f.host.now().Add(time.Hour)) {
				t.Fatalf("applied %+v", applies)
			}
		})
	}
}

func TestMergedPreviewWaitsForRetryDecision(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	sink, blocks := &actionSink{}, newFakeBlocks()
	r := &policyReader{p: validPolicy(1)}
	opts := executeOptions(f, blocks)
	opts.Policy, opts.WriteAudit = r.read, sink.write
	o := f.start(opts)
	turn(t, o)
	const addr = "192.0.2.53"
	blocks.set(func(b *fakeBlocks) { b.results[addr] = firewall.BlockResult{Effect: firewall.BlockFailed} })
	root := mintNamed(t, o, f, "retry", addr)
	if err := o.Respond(admission.KindBlockIP, addr, root, admission.EntryScan); err != nil {
		t.Fatal(err)
	}
	respondPreview(t, o, root, 7*day)
	turn(t, o)
	if _, calls := blocks.calls(); len(calls) != 1 {
		t.Fatalf("attempts %v", calls)
	}
	off := validPolicy(2)
	off.Allows = func(admission.Candidate, func() []admission.Evidence) bool { return false }
	r.publish(off)
	if err := o.Reload(); err != nil {
		t.Fatal(err)
	}
	steps, refused := mergedRows(t, o, sink)
	if len(steps) != 0 || refused[admission.FlipIncident7d+" disabled"] != 1 {
		t.Fatalf("retry was refused, steps %v refused %v", steps, refused)
	}
}

func TestDrainSettlesExpiredMergedPreviews(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	sink := &actionSink{}
	o := stepOwner(t, f, sink, newFakeBlocks(), validPolicy(1))
	addr := "192.0.2.54"
	root := mintNamed(t, o, f, "old", addr)
	if err := o.Respond(admission.KindBlockIP, addr, root, admission.EntryScan); err != nil {
		t.Fatal(err)
	}
	respondPreview(t, o, root, 7*day)
	f.host.advance(admission.QueueAgeLimit + time.Second)
	if err := o.do(o.drainHeld); err != nil {
		t.Fatal(err)
	}
	steps, refused := mergedRows(t, o, sink)
	if len(steps) != 0 || refused[admission.FlipIncident7d+" "+admission.ReasonStale.String()] != 1 {
		t.Fatalf("expired preview steps %v refused %v", steps, refused)
	}
}

func TestMergedPreviewTrackingBoundAndReadLoss(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	sink := &actionSink{}
	o := stepOwner(t, f, sink, newFakeBlocks(), validPolicy(1))
	addr := "192.0.2.55"
	for i := range admission.MaxRoots + 1 {
		respondPreview(t, o, mintNamed(t, o, f, fmt.Sprint(i), addr), 7*day)
	}
	if err := o.do(func() error {
		if len(o.mergedPreviews) != 1 {
			return fmt.Errorf("tracked %d candidates, want one", len(o.mergedPreviews))
		}
		for id, held := range o.mergedPreviews {
			if len(held) != admission.MaxRoots || o.compare.droppedRows() != 1 {
				return fmt.Errorf("tracked %d, dropped %d", len(held), o.compare.droppedRows())
			}
			delete(o.mergedPreviews, id)
			o.mergedPreviews["cand_00000000000000000000000000000000"] = slices.Clone(held[:1])
			break
		}
		o.settlePreviews()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	steps, refused := mergedRows(t, o, sink)
	if len(steps) != 0 || len(refused) != 0 || o.compare.droppedRows() != 2 || !o.status().Owner.DryRun.ComparisonIncomplete {
		t.Fatalf("read loss invented decisions: %v %v, lost %d", steps, refused, o.compare.droppedRows())
	}
}

func TestIngressPreviewsKeepLaterFinding(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	sink := &actionSink{}
	o := stepOwner(t, f, sink, newFakeBlocks(), validPolicy(1))
	finding := sshFinding(f.host.now(), "offset=same", alert.High)
	var want []string
	var id admission.EvidenceID
	for _, name := range []string{"first", "second"} {
		finding.Message = name
		root, err := mintFinding(o, finding)
		if err != nil {
			t.Fatal(err)
		}
		if id != "" && id != root.ID() {
			t.Fatal("different evidence")
		}
		id = root.ID()
		if err = o.RespondPreview(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, 7*day); err != nil {
			t.Fatal(err)
		}
		want = append(want, root.FindingID()+" observe "+admission.FlipIncident7d+" ")
	}
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	steps, _ := mergedRows(t, o, sink)
	slices.Sort(want)
	if want[0] == want[1] || !slices.Equal(steps, want) {
		t.Fatalf("steps %q, want %q", steps, want)
	}
}

func TestMergedPreviewSurvivesEngineHold(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	sink, blocks := &actionSink{}, newFakeBlocks()
	var engine BlockEngine = blocks
	opts := executeOptions(f, blocks)
	opts.Blocks = func() BlockEngine { return engine }
	opts.WriteAudit = sink.write
	o := f.start(opts)
	mono := heldMono(t, o)
	turn(t, o)
	root := mintNamed(t, o, f, "held", "192.0.2.56")
	if err := o.Respond(admission.KindBlockIP, targetOf(root), root, admission.EntryScan); err != nil {
		t.Fatal(err)
	}
	if err := o.RespondPreview(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, 7*day); err != nil {
		t.Fatal(err)
	}
	if err := o.do(func() error { engine = nil; return o.drain() }); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	if steps, _ := mergedRows(t, o, sink); len(steps) != 0 {
		t.Fatalf("held steps %v", steps)
	}
	if err := o.do(func() error { engine = blocks; return nil }); err != nil {
		t.Fatal(err)
	}
	mono.advance(time.Minute)
	turn(t, o)
	steps, refused := mergedRows(t, o, sink)
	want := []string{root.FindingID() + " observe " + admission.FlipIncident7d + " "}
	if !slices.Equal(steps, want) || len(refused) != 0 {
		t.Fatalf("after recovery steps %q refusals %v, want %q", steps, refused, want)
	}
}

func TestMergedPreviewDryRunReload(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	sink, blocks := &actionSink{}, newFakeBlocks()
	r := &policyReader{p: validPolicy(1)}
	opts := executeOptions(f, blocks)
	opts.Policy, opts.WriteAudit = r.read, sink.write
	o := f.start(opts)
	turn(t, o)
	root := mintNamed(t, o, f, "reload", "192.0.2.57")
	if err := o.Respond(admission.KindBlockIP, targetOf(root), root, admission.EntryScan); err != nil {
		t.Fatal(err)
	}
	respondPreview(t, o, root, 7*day)
	r.publish(dryPolicy(2))
	turn(t, o)
	if err := o.do(func() error {
		if len(o.mergedPreviews) != 0 {
			t.Errorf("%d previews remain after forecast", len(o.mergedPreviews))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.publish(validPolicy(3))
	turn(t, o)
	steps, refused := mergedRows(t, o, sink)
	if _, calls := blocks.calls(); len(calls) != 0 || len(steps) != 0 || len(refused) != 0 {
		t.Fatalf("forecast recorded live decisions: %v %v %v", calls, steps, refused)
	}
}

func TestPreviewDuringRefusedDrainSharesRefusal(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	sink, blocks := &actionSink{}, newFakeBlocks()
	o := stepOwner(t, f, sink, blocks, validPolicy(1))
	root := mintNamed(t, o, f, "standing", "192.0.2.58")
	submit := func() {
		t.Helper()
		if err := o.Respond(admission.KindBlockIP, targetOf(root), root, admission.EntryScan); err != nil {
			t.Fatal(err)
		}
	}
	submit()
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	submit()
	taken := o.ingress.Take(1)
	if err := o.RespondPreview(admission.KindBlockIP, targetOf(root), root, admission.EntryScan, 4*time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := o.do(func() error {
		result, err := drainGroupOf(o.ingress, o.ledger, taken)
		if result.Refused != 1 {
			t.Errorf("standing block did not refuse arrival: %v", result)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	steps, refused := mergedRows(t, o, sink)
	if len(steps) != 0 || refused[admission.FlipMailLoginSpray+" existing_effect"] != 1 || refused[" existing_effect"] != 1 || len(refused) != 2 || o.compare.droppedRows() != 0 {
		t.Fatalf("standing effect: steps %q refusals %v dropped %d", steps, refused, o.compare.droppedRows())
	}
}

func TestMergedPreviewLiveFinishAcrossDryRunReload(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	sink, blocks := &actionSink{}, newFakeBlocks()
	r := &policyReader{p: validPolicy(1)}
	opts := executeOptions(f, blocks)
	opts.Policy, opts.WriteAudit = r.read, sink.write
	o := f.start(opts)
	turn(t, o)
	root := mintNamed(t, o, f, "finishing", "192.0.2.59")
	if err := o.Respond(admission.KindBlockIP, targetOf(root), root, admission.EntryScan); err != nil {
		t.Fatal(err)
	}
	respondPreview(t, o, root, 7*day)
	finish := finishLedger
	failure := errors.New("finish unavailable")
	tries := 0
	setOwnerHook(t, o, &finishLedger, func(l *store.AdmissionLedger, id admission.ActionID, d admission.Disposition, lead time.Duration) (admission.Candidate, admission.AttemptRecord, error) {
		tries++
		if tries == 1 {
			return admission.Candidate{}, admission.AttemptRecord{}, failure
		}
		return finish(l, id, d, lead)
	})
	if err := o.do(o.turn); !errors.Is(err, failure) {
		t.Fatalf("first finish: %v", err)
	}
	if steps, _ := mergedRows(t, o, sink); len(steps) != 0 {
		t.Fatalf("uncommitted outcome wrote steps %v", steps)
	}
	r.publish(dryPolicy(2))
	turn(t, o)
	turn(t, o)
	steps, refused := mergedRows(t, o, sink)
	want := []string{root.FindingID() + " observe " + admission.FlipIncident7d + " "}
	if _, calls := blocks.calls(); len(calls) != 1 || tries != 2 || !slices.Equal(steps, want) || len(refused) != 0 {
		t.Fatalf("calls %d, finishes %d, steps %q refusals %v, want %q", len(calls), tries, steps, refused, want)
	}
}

func TestMergedStandingRefusalAcrossDryRunReload(t *testing.T) {
	p := withIntelRegistry(t)
	f := newOwnerFixture(t)
	sink := &actionSink{}
	r := &policyReader{p: validPolicy(1)}
	opts := executeOptions(f, newFakeBlocks())
	opts.Policy, opts.WriteAudit = r.read, sink.write
	const addr = "192.0.2.60"
	opts.Standing = standingOf(map[string]string{addr: "alice"})
	o := f.start(opts)
	turn(t, o)
	target, err := admission.CanonicalAddress(addr, admission.Caps{})
	if err != nil {
		t.Fatal(err)
	}
	now := f.host.now()
	root, err := p.Mint(admission.EvidenceInput{
		Check: "reputation", Attribution: admission.AttributionDerived, FindingID: "0123456789abcdef", Severity: admission.SeverityHigh,
		Observation: admission.ObservationRef{Stream: "log:reputation_scan", Cursor: "intel", Version: 1},
		ObservedAt:  now, Parser: admission.ParserRef{Name: "reputation", Version: 1}, Target: target,
		Intel: &admission.IntelRef{Source: "feed", Expires: now.Add(30 * time.Hour)},
	})
	if err != nil {
		t.Fatal(err)
	}
	respondPreview(t, o, root, 7*day)
	respondPreview(t, o, root, admission.LongLifetime)
	r.publish(dryPolicy(2))
	turn(t, o)
	steps, refused := mergedRows(t, o, sink)
	want := []string{root.FindingID() + " refused incident_7d customer_standing", root.FindingID() + " refused long customer_standing"}
	if !slices.Equal(steps, want) || len(refused) != 2 || refused["incident_7d customer_standing"] != 1 || refused["long customer_standing"] != 1 {
		t.Fatalf("steps %q refused %v, want one refusal per label", steps, refused)
	}
}
