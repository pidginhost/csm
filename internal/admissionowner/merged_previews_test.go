package admissionowner

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
)

// mintNamed mints a root of addr with a finding of its own.
func mintNamed(t *testing.T, o *Owner, f *ownerFixture, name, addr string) admission.Evidence {
	t.Helper()
	finding := sshFinding(f.host.now(), "offset="+name, alert.High)
	finding.SourceIP, finding.Message = addr, name
	root, err := mintFinding(o, finding)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// mergedRows writes the comparison and splits the action log into each
// preview step, as finding, decision, flip and refusal, and the refused
// counts of each flip.
func mergedRows(t *testing.T, o *Owner, sink *actionSink) (steps []string, refused map[string]uint64) {
	t.Helper()
	if err := o.do(func() error { o.writeComparison(true); return nil }); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	refused = map[string]uint64{}
	for _, r := range sink.recs {
		switch {
		case r.Count == 0 && (r.Result == decisionObserve || r.Result == decisionRefused):
			steps = append(steps, fmt.Sprintf("%s %s %s %s", r.FindingID, r.Result, r.Preview, r.Error))
		case r.Result == decisionRefused:
			refused[r.Preview+" "+r.Error] += r.Count
		}
	}
	slices.Sort(steps)
	return steps, refused
}

// A preview that merges with another request for its address still writes
// its own step once the merged candidate is decided, whichever came first.
func TestMergedPreviewWritesItsOwnStep(t *testing.T) {
	const addr = "192.0.2.41"
	for _, order := range []string{"block first", "preview first"} {
		t.Run(order, func(t *testing.T) {
			withTestRegistry(t)
			f := newOwnerFixture(t)
			comparisonClock(t, f.host.now)
			blocks, sink := newFakeBlocks(), &actionSink{}
			o := stepOwner(t, f, sink, blocks, validPolicy(1))
			block := mintNamed(t, o, f, "block", addr)
			week := mintNamed(t, o, f, "week", addr)
			month := mintNamed(t, o, f, "month", addr)
			respondBlock := func() {
				t.Helper()
				if err := o.Respond(admission.KindBlockIP, targetOf(block), block, admission.EntryScan); err != nil {
					t.Fatal(err)
				}
				if err := o.do(o.drain); err != nil {
					t.Fatal(err)
				}
			}
			if order == "block first" {
				respondBlock()
			}
			respondPreview(t, o, week, 7*day)
			respondPreview(t, o, week, 7*day)
			respondPreview(t, o, month, admission.LongLifetime)
			if order == "preview first" {
				respondBlock()
			}
			if steps, _ := mergedRows(t, o, sink); len(steps) != 0 {
				t.Fatalf("steps before the candidate was decided = %q", steps)
			}
			turn(t, o)
			turn(t, o)
			if _, applies := blocks.calls(); len(applies) != 1 || len(applies[0]) != 1 || applies[0][0].IP != addr {
				t.Fatalf("applied = %+v, want one block", applies)
			}
			want := []string{
				week.FindingID() + " observe " + admission.FlipIncident7d + " ",
				month.FindingID() + " observe " + admission.FlipLong + " ",
			}
			slices.Sort(want)
			steps, refused := mergedRows(t, o, sink)
			if !slices.Equal(steps, want) || len(refused) != 0 {
				t.Fatalf("steps = %q, refused = %v, want %q", steps, refused, want)
			}
		})
	}
}

// Two previews of one address share a candidate, which ends as the first.
func TestMergedPreviewsKeepTheirFindings(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	sink := &actionSink{}
	o := stepOwner(t, f, sink, newFakeBlocks(), validPolicy(1))
	week, month := mintNamed(t, o, f, "week", "192.0.2.42"), mintNamed(t, o, f, "month", "192.0.2.42")
	respondPreview(t, o, week, 7*day)
	respondPreview(t, o, month, admission.LongLifetime)
	turn(t, o)
	turn(t, o)
	steps := previewSteps(t, o, sink)
	if len(steps) != 2 || steps[0].ActionID == steps[1].ActionID {
		t.Fatalf("steps = %+v, want two with their own action", steps)
	}
	now := f.host.now()
	for i, want := range []struct {
		root     admission.Evidence
		flip     string
		lifetime time.Duration
	}{{week, admission.FlipIncident7d, 7 * day}, {month, admission.FlipLong, admission.LongLifetime}} {
		if s := steps[i]; s.FindingID != want.root.FindingID() || s.Preview != want.flip || s.ActionVersion == 0 ||
			s.Target != steps[0].Target || s.Reason != "general lane, expires "+now.Add(want.lifetime).UTC().Format(time.RFC3339) {
			t.Fatalf("step %d = %+v, want %s of %s", i, s, want.flip, want.root.FindingID())
		}
	}
}

// A refused candidate refuses the previews it absorbed. Only customer
// standing writes a step, as it does for a preview of its own.
func TestRefusedCandidateRefusesItsMergedPreviews(t *testing.T) {
	const addr = "192.0.2.43"
	for _, reason := range []admission.Reason{admission.ReasonCustomerStanding, admission.ReasonDisabled} {
		t.Run(reason.String(), func(t *testing.T) {
			standing := reason == admission.ReasonCustomerStanding
			// Only outside intelligence yields to a customer's login.
			var intel *admission.Producer
			if standing {
				intel = withIntelRegistry(t)
			} else {
				withTestRegistry(t)
			}
			f := newOwnerFixture(t)
			comparisonClock(t, f.host.now)
			r, sink := &policyReader{p: validPolicy(1)}, &actionSink{}
			opts := executeOptions(f, newFakeBlocks())
			opts.Policy, opts.WriteAudit = r.read, sink.write
			if standing {
				opts.Standing = standingOf(map[string]string{addr: "alice"})
			}
			o := f.start(opts)
			turn(t, o)
			mint := func(name, finding string) admission.Evidence {
				t.Helper()
				if !standing {
					return mintNamed(t, o, f, name, addr)
				}
				target, err := admission.CanonicalAddress(addr, admission.Caps{IPv6: true})
				if err != nil {
					t.Fatal(err)
				}
				now := f.host.now()
				e, err := intel.Mint(admission.EvidenceInput{
					Check: "reputation", Attribution: admission.AttributionDerived, FindingID: finding, Severity: admission.SeverityHigh,
					Observation: admission.ObservationRef{Stream: "log:reputation_scan", Cursor: name, Version: 1},
					ObservedAt:  now, Parser: admission.ParserRef{Name: "reputation", Version: 1}, Target: target,
					Intel: &admission.IntelRef{Source: "feed", Expires: now.Add(30 * time.Hour)},
				})
				if err != nil {
					t.Fatal(err)
				}
				return e
			}
			block, week := mint("block", "0123456789abcdef"), mint("week", "fedcba9876543210")
			if err := o.Respond(admission.KindBlockIP, targetOf(block), block, admission.EntryScan); err != nil {
				t.Fatal(err)
			}
			respondPreview(t, o, week, 7*day)
			if reason == admission.ReasonDisabled {
				off := validPolicy(2)
				off.Allows = func(admission.Candidate, func() []admission.Evidence) bool { return false }
				r.publish(off)
			}
			turn(t, o)
			turn(t, o)
			steps, refused := mergedRows(t, o, sink)
			var want []string
			if standing {
				want = []string{week.FindingID() + " refused " + admission.FlipIncident7d + " " + reason.String()}
			}
			if !slices.Equal(steps, want) || refused[admission.FlipIncident7d+" "+reason.String()] != 1 || refused[" "+reason.String()] != 1 {
				t.Fatalf("steps = %q, refused = %v, want steps %q and one refusal each", steps, refused, want)
			}
		})
	}
}

// Legacy places the previewed block while the candidate waits, so the
// candidate can meet it. That is the block the preview describes.
func TestMergedPreviewMeetsItsOwnBlock(t *testing.T) {
	const addr = "192.0.2.44"
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	blocks, sink := newFakeBlocks(), &actionSink{}
	o := stepOwner(t, f, sink, blocks, validPolicy(1))
	block, week := mintNamed(t, o, f, "block", addr), mintNamed(t, o, f, "week", addr)
	if err := o.Respond(admission.KindBlockIP, targetOf(block), block, admission.EntryScan); err != nil {
		t.Fatal(err)
	}
	respondPreview(t, o, week, 7*day)
	blocks.set(func(b *fakeBlocks) { b.refuse[addr] = firewall.BlockRefusedExisting })
	turn(t, o)
	turn(t, o)
	steps, refused := mergedRows(t, o, sink)
	want := []string{week.FindingID() + " observe " + admission.FlipIncident7d + " "}
	if !slices.Equal(steps, want) || len(refused) != 0 {
		t.Fatalf("steps = %q, refused = %v, want %q", steps, refused, want)
	}
	if _, applies := blocks.calls(); len(applies) != 0 {
		t.Fatalf("applied = %+v over the standing block", applies)
	}
}

// Requests for one observation merge before the ledger sees them, and the
// executable one leaves no trace of the preview's lifetime.
func TestPreviewMergedInTheIngressKeepsItsLifetime(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	sink := &actionSink{}
	o := stepOwner(t, f, sink, newFakeBlocks(), validPolicy(1))
	root := mintNamed(t, o, f, "both", "192.0.2.45")
	if err := o.RespondPreview(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, 7*day); err != nil {
		t.Fatal(err)
	}
	if err := o.Respond(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	now := f.host.now()
	turn(t, o)
	steps := previewSteps(t, o, sink)
	if len(steps) != 1 || steps[0].FindingID != root.FindingID() || steps[0].Preview != admission.FlipIncident7d ||
		steps[0].Reason != "general lane, expires "+now.Add(7*day).UTC().Format(time.RFC3339) {
		t.Fatalf("steps = %+v, want one seven day preview", steps)
	}
}

// The block can meet the one legacy placed a turn before the preview of
// the same finding is drained. The preview still describes that block.
func TestPreviewDrainedAfterItsBlockEndedTheCandidate(t *testing.T) {
	const addr = "192.0.2.45"
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	blocks, sink := newFakeBlocks(), &actionSink{}
	o := stepOwner(t, f, sink, blocks, validPolicy(1))
	root := mintNamed(t, o, f, "root", addr)
	if err := o.Respond(admission.KindBlockIP, targetOf(root), root, admission.EntryScan); err != nil {
		t.Fatal(err)
	}
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	blocks.set(func(b *fakeBlocks) { b.refuse[addr] = firewall.BlockRefusedExisting })
	turn(t, o)
	respondPreview(t, o, root, 7*day)
	turn(t, o)
	steps, refused := mergedRows(t, o, sink)
	want := []string{root.FindingID() + " observe " + admission.FlipIncident7d + " "}
	if !slices.Equal(steps, want) || len(refused) != 0 {
		t.Fatalf("steps = %q, refused = %v, want %q", steps, refused, want)
	}
	if _, applies := blocks.calls(); len(applies) != 0 {
		t.Fatalf("applied = %+v over the standing block", applies)
	}
}

// linkedPreviewOwner queues an address request and leaves the firewall
// reporting a standing block for the next turn.
func linkedPreviewOwner(t *testing.T, addr string) (*Owner, *ownerFixture, *fakeBlocks, *actionSink, admission.Evidence) {
	t.Helper()
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	blocks, sink := newFakeBlocks(), &actionSink{}
	o := stepOwner(t, f, sink, blocks, validPolicy(1))
	root := mintNamed(t, o, f, "root", addr)
	if err := o.Respond(admission.KindBlockIP, targetOf(root), root, admission.EntryScan, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	blocks.set(func(b *fakeBlocks) { b.refuse[addr] = firewall.BlockRefusedExisting })
	return o, f, blocks, sink, root
}

// A second drain must not publish the same action and version with a new
// timestamp and expiry. A different preview of the same root still counts.
func TestMergedPreviewRepeatedAfterExistingBlock(t *testing.T) {
	const addr = "192.0.2.46"
	for _, early := range []bool{false, true} {
		t.Run(fmt.Sprintf("before_ending=%t", early), func(t *testing.T) {
			o, f, _, sink, root := linkedPreviewOwner(t, addr)
			if early {
				respondPreview(t, o, root, 7*day)
			}
			turn(t, o)
			if !early {
				respondPreview(t, o, root, 7*day)
			}
			if steps := previewSteps(t, o, sink); len(steps) != 1 || steps[0].Preview != admission.FlipIncident7d {
				t.Fatalf("first preview = %+v", steps)
			}
			f.host.advance(time.Minute)
			respondPreview(t, o, root, 7*day)
			respondPreview(t, o, root, admission.LongLifetime)
			steps, refused := mergedRows(t, o, sink)
			want := []string{root.FindingID() + " observe " + admission.FlipIncident7d + " ", root.FindingID() + " observe " + admission.FlipLong + " "}
			if !slices.Equal(steps, want) || len(refused) != 0 || o.compare.droppedRows() != 0 {
				t.Fatalf("steps = %q, refused = %v, want %q without loss", steps, refused, want)
			}
		})
	}
}

func TestPreviewDrainedAfterLinkedLeaseExpired(t *testing.T) {
	const addr = "192.0.2.47"
	o, f, blocks, sink, root := linkedPreviewOwner(t, addr)
	end := f.host.now().Add(time.Minute)
	blocks.set(func(b *fakeBlocks) {
		b.existing[addr] = firewall.ExistingBlock{ID: fakeExisting.ID, ExpiresAt: end}
	})
	turn(t, o)
	// A wall step back can leave admission behind the lease clock.
	blocks.set(func(b *fakeBlocks) { b.lease = func() time.Time { return end } })
	respondPreview(t, o, root, 7*day)
	steps, refused := mergedRows(t, o, sink)
	if len(steps) != 0 || refused[admission.FlipIncident7d+" "+admission.ReasonStale.String()] != 1 {
		t.Fatalf("steps = %q, refused = %v, want one stale preview", steps, refused)
	}
}

func TestMergedPreviewLinkedAcrossRuns(t *testing.T) {
	const addr = "192.0.2.48"
	o, f, blocks, sink, root := linkedPreviewOwner(t, addr)
	turn(t, o)
	respondPreview(t, o, root, 7*day)
	o.Stop()

	f.host.advance(time.Minute)
	o = stepOwner(t, f, sink, blocks, validPolicy(1))
	respondPreview(t, o, root, 7*day)
	steps := previewSteps(t, o, sink)
	if len(steps) != 2 || steps[0].ActionID == "" || steps[1].ActionID != steps[0].ActionID ||
		steps[0].ActionVersion == 0 || steps[1].ActionVersion <= steps[0].ActionVersion {
		t.Fatalf("want one version per run of the same preview, got %+v", steps)
	}
}

func TestMergedPreviewRetainsOnlyRecentEndings(t *testing.T) {
	o, _, _, sink, root := linkedPreviewOwner(t, "192.0.2.49")
	turn(t, o)
	respondPreview(t, o, root, 7*day)
	if err := o.do(func() error {
		// Fill the cache with older candidates no longer in the ring.
		if len(o.observedPreviews) != 1 {
			return fmt.Errorf("tracked %d candidates, want one", len(o.observedPreviews))
		}
		for i := range 2*admission.MaxEndedCandidates - 1 {
			o.observedPreviews[admission.CandidateID(fmt.Sprintf("cand_%032x", i))] = nil
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	respondPreview(t, o, root, admission.LongLifetime)
	respondPreview(t, o, root, 7*day)
	if err := o.do(func() error {
		if n := len(o.observedPreviews); n != 1 {
			return fmt.Errorf("kept %d candidates, want only the linked ending", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if steps := previewSteps(t, o, sink); len(steps) != 2 || steps[0].ActionID == steps[1].ActionID || o.compare.droppedRows() != 0 {
		t.Fatalf("want two distinct steps after retention, got %+v", steps)
	}
}
