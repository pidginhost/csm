package admissionowner

import (
	"maps"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/store"
)

// previewRows reads the comparison rows now, keyed by entry, decision and
// refusal, with the flip each names.
func previewRows(t *testing.T, o *Owner, now time.Time) map[string]string {
	t.Helper()
	rows, _ := o.compare.take(now, true)
	got := map[string]string{}
	for _, r := range rows {
		if r.Count == 0 {
			continue
		}
		key := r.ActorDetail + " " + string(r.Result) + " " + r.Error
		if flip, seen := got[key]; seen && flip != r.Preview {
			t.Fatalf("%s rows name flips %q and %q", key, flip, r.Preview)
		}
		got[key] = r.Preview
	}
	return got
}

// A stamped preview's rows name the flip it previews under, from its
// arrival to its preview. An executable block's rows name none.
func TestStampedPreviewRowsNameTheirFlip(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	o, _, _ := policyOwner(t, f, newFakeBlocks(), validPolicy(1))
	turn(t, o)
	previewed := sshFinding(f.host.now(), "offset=preview", alert.High)
	previewed.SourceIP = "192.0.2.41"
	root, err := mintFinding(o, previewed)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = o.RespondPreview(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, 7*24*time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	executed := sshFinding(f.host.now(), "offset=execute", alert.High)
	executed.SourceIP = "192.0.2.42"
	other, err := mintFinding(o, executed)
	if err != nil {
		t.Fatal(err)
	}
	if err = o.Respond(admission.KindBlockIP, targetOf(other), other, admission.EntryScan, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err = o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	want := map[string]string{
		"incident queued ":    admission.FlipIncident7d,
		"incident coalesced ": admission.FlipIncident7d,
		"incident observe ":   admission.FlipIncident7d,
		"scan queued ":        "",
	}
	if got := previewRows(t, o, f.host.now()); !maps.Equal(got, want) {
		t.Fatalf("rows = %q, want %q", got, want)
	}
}

// A refusal of a stamped preview names its flip wherever it is refused:
// at the hand-off, on arrival, by a later ledger check or at its preview.
// The gate charges each refusal to the flip it judges.
func TestStampedPreviewRefusalsNameTheirFlip(t *testing.T) {
	mint := func(t *testing.T, o *Owner, f *ownerFixture, cursor, addr string) admission.Evidence {
		t.Helper()
		finding := sshFinding(f.host.now(), cursor, alert.High)
		finding.SourceIP = addr
		root, err := mintFinding(o, finding)
		if err != nil {
			t.Fatal(err)
		}
		return root
	}
	start := func(t *testing.T) (*Owner, *policyReader, *admission.Producer, *ownerFixture) {
		p := withTestRegistry(t)
		f := newOwnerFixture(t)
		comparisonClock(t, f.host.now)
		o, r, _ := policyOwner(t, f, newFakeBlocks(), validPolicy(1))
		turn(t, o)
		return o, r, p, f
	}
	t.Run("hand-off", func(t *testing.T) {
		o, _, _, f := start(t)
		root := mint(t, o, f, "offset=handoff", "192.0.2.41")
		if err := o.RespondPreview(admission.KindBlockIP, "192.0.2.99", root, admission.EntryIncident, 7*24*time.Hour); err == nil {
			t.Fatal("a target the root does not attribute was accepted")
		}
		if err := o.Respond(admission.KindBlockIP, "192.0.2.99", root, admission.EntryIncident, 7*24*time.Hour); err == nil {
			t.Fatal("a target the root does not attribute was accepted")
		}
		rows, _ := o.compare.take(f.host.now(), true)
		flips := map[string]uint64{}
		for _, r := range rows {
			if r.Result != actionlog.Refused {
				t.Fatalf("unexpected row %+v", r)
			}
			flips[r.Preview] += r.Count
		}
		if want := map[string]uint64{admission.FlipIncident7d: 1, "": 1}; !maps.Equal(flips, want) {
			t.Fatalf("refusals by flip = %v, want %v", flips, want)
		}
	})
	t.Run("arrival", func(t *testing.T) {
		o, _, _, f := start(t)
		root := mint(t, o, f, "offset=arrival", "192.0.2.42")
		if err := o.RespondPreview(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, 30*24*time.Hour); err != nil {
			t.Fatal(err)
		}
		setOwnerHook(t, o, &drainGroupOf, func(in *admission.Ingress, l *store.AdmissionLedger, items []admission.IngressItem) (admission.DrainReport, error) {
			return in.DrainTaken(l, items, func(s admission.Submission) (admission.CandidateRequest, error) {
				r, err := arrivalRequest(s)
				r.Target, _ = admission.CanonicalAddress("192.0.2.67", admission.Caps{IPv6: true})
				return r, err
			})
		})
		if err := o.do(o.drain); err != nil {
			t.Fatal(err)
		}
		if got, want := previewRows(t, o, f.host.now()), map[string]string{"incident refused attribution": admission.FlipLong}; !maps.Equal(got, want) {
			t.Fatalf("rows = %q, want %q", got, want)
		}
	})
	t.Run("later ledger check", func(t *testing.T) {
		o, r, _, f := start(t)
		root := mint(t, o, f, "offset=later", "192.0.2.43")
		if err := o.RespondPreview(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, 7*24*time.Hour); err != nil {
			t.Fatal(err)
		}
		if err := o.do(o.drain); err != nil {
			t.Fatal(err)
		}
		off := validPolicy(2)
		off.Allows = func(c admission.Candidate, _ func() []admission.Evidence) bool {
			return c.Entry != admission.EntryIncident
		}
		r.publish(off)
		turn(t, o)
		got := previewRows(t, o, f.host.now())
		delete(got, "incident queued ")
		if want := map[string]string{"incident refused disabled": admission.FlipIncident7d}; !maps.Equal(got, want) {
			t.Fatalf("rows = %q, want %q", got, want)
		}
	})
	t.Run("dry-run policy refuses a former preview", func(t *testing.T) {
		o, r, _, f := start(t)
		root := mint(t, o, f, "offset=mode-change", "192.0.2.45")
		if err := o.RespondPreview(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, 7*day); err != nil {
			t.Fatal(err)
		}
		if err := o.do(o.drain); err != nil {
			t.Fatal(err)
		}
		dry := dryPolicy(2)
		dry.Allows = func(admission.Candidate, func() []admission.Evidence) bool { return false }
		r.publish(dry)
		turn(t, o)
		want := map[string]string{"incident queued ": admission.FlipIncident7d, "incident refused disabled": ""}
		if got := previewRows(t, o, f.host.now()); !maps.Equal(got, want) {
			t.Fatalf("rows = %q, want %q", got, want)
		}
	})
	t.Run("live preview", func(t *testing.T) {
		o, _, p, f := start(t)
		id := queuedRequest(t, o, p, f.host, "192.0.2.44", "offset=live", func(req *admission.CandidateRequest) {
			req.Entry, req.PreviewTTL, req.Preview = admission.EntryIncident, 30*24*time.Hour, true
		})
		setOwnerHook(t, o, &endDryRunLedger, func(*store.AdmissionLedger, admission.CandidateID) (admission.Candidate, bool, error) {
			return admission.Candidate{}, false, &admission.Error{Reason: admission.ReasonStale, Detail: "fixture"}
		})
		pick := execPick{pick: admission.Pick{ID: id, Lane: admission.LaneGeneral, Tier: highTier}, c: candidate(t, o, id)}
		if err := o.do(func() error { return o.preview(pick) }); err != nil {
			t.Fatal(err)
		}
		if got, want := previewRows(t, o, f.host.now()), map[string]string{"incident refused stale": admission.FlipLong}; !maps.Equal(got, want) {
			t.Fatalf("rows = %q, want %q", got, want)
		}
	})
}

// A dry run forecasts a block longer than the lease with no flip: only a
// stamped preview on a live owner names one.
func TestDryRunRowsNameNoFlip(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	o, _, _ := policyOwner(t, f, newFakeBlocks(), dryPolicy(1))
	turn(t, o)
	root, err := mintFinding(o, sshFinding(f.host.now(), "offset=forecast", alert.High))
	if err != nil {
		t.Fatal(err)
	}
	if err = o.Respond(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if err = o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	turn(t, o)
	got := previewRows(t, o, f.host.now())
	if _, forecast := got["incident dry_run "]; !forecast {
		t.Fatalf("no dry-run row: %q", got)
	}
	for key, flip := range got {
		if flip != "" {
			t.Errorf("%s names flip %q", key, flip)
		}
	}
}

func TestMergedArrivalsKeepTheirPreviewLabels(t *testing.T) {
	for _, when := range []string{"before drain", "during drain", "released for retry"} {
		t.Run(when, func(t *testing.T) {
			withTestRegistry(t)
			f := newOwnerFixture(t)
			comparisonClock(t, f.host.now)
			o, _, _ := policyOwner(t, f, newFakeBlocks(), validPolicy(1))
			turn(t, o)
			root, err := mintFinding(o, sshFinding(f.host.now(), "offset=mixed", alert.High))
			if err != nil {
				t.Fatal(err)
			}
			if err := o.RespondPreview(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, 7*day); err != nil {
				t.Fatal(err)
			}
			var held []admission.IngressItem
			if when != "before drain" {
				held = o.ingress.Take(1)
				if len(held) != 1 {
					t.Fatalf("took %d items, want 1", len(held))
				}
			}
			for _, ttl := range []time.Duration{admission.LongLifetime, time.Hour, 7 * day} {
				respond := o.RespondPreview
				if ttl == time.Hour {
					respond = o.Respond
				}
				if err := respond(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, ttl); err != nil {
					t.Fatal(err)
				}
			}
			// The executable request creates the candidate unless the earlier
			// frozen preview commits first. Only the creator counts as queued.
			want := map[string]uint64{"queued ": 1, "coalesced incident_7d": 2, "coalesced long": 1}
			switch when {
			case "during drain":
				if err := o.do(func() error {
					_, err := o.ingress.DrainTaken(o.ledger, held, arrivalRequest)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				want = map[string]uint64{"queued incident_7d": 1, "coalesced ": 1, "coalesced incident_7d": 1, "coalesced long": 1}
			case "released for retry":
				o.ingress.Release(held)
			}
			if err := o.do(o.drain); err != nil {
				t.Fatal(err)
			}
			rows, _ := o.compare.take(f.host.now(), true)
			got := map[string]uint64{}
			for _, row := range rows {
				got[string(row.Result)+" "+row.Preview] += row.Count
			}
			if !maps.Equal(got, want) {
				t.Fatalf("arrivals = %v, want %v", got, want)
			}
		})
	}
}

func TestQueuedPreviewKeepsItsFlipAfterLeaseReload(t *testing.T) {
	withTestRegistry(t)
	f := newOwnerFixture(t)
	comparisonClock(t, f.host.now)
	o, policies, _ := policyOwner(t, f, newFakeBlocks(), validPolicy(1))
	turn(t, o)
	root, err := mintFinding(o, sshFinding(f.host.now(), "offset=reload", alert.High))
	if err != nil {
		t.Fatal(err)
	}
	if err := o.RespondPreview(admission.KindBlockIP, targetOf(root), root, admission.EntryIncident, 7*day); err != nil {
		t.Fatal(err)
	}
	if err := o.do(o.drain); err != nil {
		t.Fatal(err)
	}
	p := validPolicy(2)
	p.BlockExpiry = 7 * day
	policies.publish(p)
	turn(t, o)
	want := map[string]string{"incident queued ": admission.FlipIncident7d, "incident observe ": admission.FlipIncident7d}
	if got := previewRows(t, o, f.host.now()); !maps.Equal(got, want) {
		t.Fatalf("rows = %q, want %q", got, want)
	}
}
