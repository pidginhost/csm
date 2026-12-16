package store

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

func TestPreviewUpgradeDuringIngressHandoff(t *testing.T) {
	for _, when := range []string{"during initial write", "before report tail", "during report tail"} {
		t.Run(when, func(t *testing.T) {
			f := liveLedgerFixture(t)
			f.begin()
			in := f.ingress()
			s := f.submission(evidenceSpec{})
			submit := func(preview bool) {
				t.Helper()
				s.Preview = preview
				if err := in.Submit(s); err != nil {
					t.Fatal(err)
				}
			}
			drain := func(items []admission.IngressItem, want admission.DrainReport) {
				t.Helper()
				if got, err := in.DrainTaken(f.l, items, f.requestFor); err != nil || got != want {
					t.Fatalf("drain = %+v, %v; want %+v", got, err, want)
				}
			}
			submit(true)
			taken := in.Take(1)
			submit(when != "during initial write")
			drain(taken, admission.DrainReport{Queued: 1})
			row, _ := f.episodeAt("192.0.2.10")
			line, _ := row.Line(admission.KindBlockIP)
			if !f.candidateOf(line.Candidate).Preview {
				t.Fatal("first write lost the preview stamp")
			}
			switch when {
			case "before report tail":
				submit(false)
			case "during report tail":
				tail := in.Take(1)
				submit(false)
				drain(tail, admission.DrainReport{Coalesced: 1})
			}
			submit(true)
			drain(in.Take(1), admission.DrainReport{Coalesced: 1})
			if f.candidateOf(line.Candidate).Preview || in.Len() != 0 {
				t.Fatal("execute duplicate failed to upgrade the stored preview")
			}
		})
	}
}

// A report that could only be counted as overflow must be counted once,
// even when its preview is upgraded in a second transaction.
func TestPreviewUpgradeKeepsReportOverflow(t *testing.T) {
	f := liveLedgerFixture(t)
	f.begin()
	root := f.published(evidenceSpec{})
	for i := range admission.MaxReportLinks {
		if err := f.l.LinkReport(root, fmt.Sprintf("%016x", i)); err != nil {
			t.Fatal(err)
		}
	}
	in := f.ingress()
	s := f.submission(evidenceSpec{finding: "ffffffffffffffff"})
	s.Preview = true
	if err := in.Submit(s); err != nil {
		t.Fatal(err)
	}
	first := in.Take(1)
	s.Preview = false
	if err := in.Submit(s); err != nil {
		t.Fatal(err)
	}
	if got, err := in.DrainTaken(f.l, first, f.requestFor); err != nil || got.Queued != 1 {
		t.Fatalf("initial drain = %+v, %v", got, err)
	}
	if got, err := in.Drain(f.l, 1, f.requestFor); err != nil || got.Coalesced != 1 {
		t.Fatalf("upgrade drain = %+v, %v", got, err)
	}
	if _, dropped, err := f.l.Reports(root); err != nil || dropped != 1 {
		t.Fatalf("dropped = %d, %v; want one report", dropped, err)
	}
}

func TestInvalidPreviewCannotChangeQueue(t *testing.T) {
	for _, wantPositions := range []int{0, 1} {
		f := newLedgerFixture(t)
		f.begin()
		a := f.arrival(evidenceSpec{})
		a.Request.Kind = admission.KindChallenge
		if wantPositions == 1 {
			if result := f.arrive(a)[0]; !result.Created || result.Err != nil {
				t.Fatalf("creating challenge = %+v", result)
			}
		}
		a.Request.Preview = true
		result := f.arrive(a)[0]
		wantLedgerReason(t, "preview challenge", result.Err, admission.ReasonInvalid)
		snap, err := f.l.QueueSnapshot()
		if err != nil || len(snap.Items) != wantPositions {
			t.Fatalf("want %d positions after refusal: %+v, %v", wantPositions, snap, err)
		}
		if _, found := f.metaFeatures(); found {
			t.Fatal("refusal marked the ledger as containing previews")
		}
		if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
			t.Fatalf("reopening after refusal: %v", err)
		}
	}
}

func TestPreviewFeatureOnlyOnStoredStamp(t *testing.T) {
	f := liveLedgerFixture(t)
	req := f.previewRequest("192.0.2.19", "ordinary", false)
	_, id := f.enqueue(req)
	req.Preview = true
	if _, created, err := f.l.Enqueue(req); err != nil || created {
		t.Fatalf("merging preview into execute = %t, %v", created, err)
	}
	if bits, found := f.metaFeatures(); !found || bits != featureLive || f.candidateOf(id).Preview {
		t.Fatalf("merging into execute marked the ledger: features %#x", bits)
	}
}

func TestPreviewBeforeLiveNeedsSetBudget(t *testing.T) {
	f := newLedgerFixture(t)
	_, id := f.enqueue(f.previewRequest("192.0.2.18", "pre-live", true))
	if charged, err := f.l.HasChargedWork(); err != nil || !charged {
		t.Fatalf("pre-live preview needs a set read: %v, %v", charged, err)
	}
	if _, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(time.Hour)); granted || !errors.Is(err, admission.ErrTransitionConflict) {
		t.Fatalf("execution reservation before live start = %t, %v", granted, err)
	}
	if _, _, granted, err := f.l.Observe(id, admission.LaneGeneral, f.wall.Add(time.Hour)); err != nil || !granted {
		t.Fatalf("pre-live observation = %t, %v", granted, err)
	}
}

func TestPreviewRefusesAttemptOnLiveLedger(t *testing.T) {
	f := liveLedgerFixture(t)
	req := f.previewRequest("192.0.2.17", "reservation", true)
	_, id := f.enqueue(req)
	before := f.snapshot()
	expires := f.wall.Add(time.Hour)
	if _, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, expires); granted || !errors.Is(err, admission.ErrTransitionConflict) {
		t.Fatalf("execution reservation for live preview = %t, %v", granted, err)
	}
	if _, _, granted, err := f.l.Observe(id, admission.LaneGeneral, expires); granted || !errors.Is(err, admission.ErrTransitionConflict) {
		t.Fatalf("charged observation for live preview = %t, %v", granted, err)
	}
	if !reflect.DeepEqual(f.snapshot(), before) {
		t.Fatal("refused preview attempt mutated ledger")
	}
	req.Preview = false
	if _, _, err := f.l.Enqueue(req); err != nil {
		t.Fatal(err)
	}
	if _, _, granted, err := f.l.Reserve(id, admission.LaneGeneral, expires); err != nil || !granted {
		t.Fatalf("reservation after execute duplicate = %t, %v", granted, err)
	}
}

// A full set of preview roots cannot crowd out the observation that owns the block.
func TestExecutionReplacesPreviewPolicy(t *testing.T) {
	f := liveLedgerFixture(t)
	const addr = "192.0.2.20"
	for i := range admission.MaxRoots {
		root := f.published(evidenceSpec{
			target: addr, producer: f.mail, check: "mail_takeover",
			severity: admission.SeverityCritical, cursor: fmt.Sprint(i),
		})
		req := f.request(addr, root)
		req.Preview, req.PreviewTTL = true, 7*24*time.Hour
		if _, _, err := f.l.Enqueue(req); err != nil {
			t.Fatal(err)
		}
	}
	root := f.mint(evidenceSpec{target: addr, finding: "0000000000000001", cursor: "ssh"})
	if _, err := f.l.PublishEvidence(root); err != nil {
		t.Fatal(err)
	}
	req := f.request(addr, root.ID())
	req.Entry, req.PreviewTTL = admission.EntryChallengeTimeout, time.Hour
	c, created, err := f.l.Enqueue(req)
	if err != nil {
		t.Fatal(err)
	}
	if created || c.Preview || c.PreviewTTL != time.Hour ||
		c.Entry != req.Entry || c.Check != root.Check() || c.FindingID != root.FindingID() ||
		len(c.Roots) != admission.MaxRoots || !slices.Contains(c.Roots, root.ID()) {
		t.Fatalf("execution inherited the preview policy or lost its primary root: %+v", c)
	}
	if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
		t.Fatalf("reopening upgraded candidate: %v", err)
	}
}

// Merged executable requests keep the longest lifetime, named by the
// request that asked for it. A zero lifetime is the configured one.
func TestLongestExecutableRequestSetsTheLifetime(t *testing.T) {
	const day = 24 * time.Hour
	for _, tc := range []struct {
		name          string
		configured    time.Duration
		first, second time.Duration
		takes         bool
	}{
		{"longer than configured", day, 0, 7 * day, true},
		{"shorter than configured", 14 * day, 0, 7 * day, false},
		{"configured is longer", 2 * day, day, 0, true},
		{"configured is shorter", day, 7 * day, 0, false},
		{"equal", day, 0, day, false},
		{"longer than selected", day, 7 * day, 30 * day, true},
		{"no configured lifetime", 0, 0, 7 * day, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := liveLedgerFixture(t)
			if tc.configured > 0 {
				f.l.SetLifetime(func(admission.Candidate) time.Duration { return tc.configured })
			}
			first := f.previewRequest("192.0.2.20", "first", false)
			first.PreviewTTL = tc.first
			before, id := f.enqueue(first)
			root := f.mint(evidenceSpec{target: "192.0.2.20", finding: "00000000000000ab", cursor: "second"})
			if _, err := f.l.PublishEvidence(root); err != nil {
				t.Fatal(err)
			}
			second := f.request("192.0.2.20", root.ID())
			second.Entry, second.PreviewTTL = admission.EntryChallengeTimeout, tc.second
			if _, created, err := f.l.Enqueue(second); err != nil || created {
				t.Fatalf("merge = created %t, %v", created, err)
			}
			want := before
			if tc.takes {
				want.Entry, want.PreviewTTL, want.FindingID = second.Entry, tc.second, root.FindingID()
			}
			got := f.candidateOf(id)
			if got.Entry != want.Entry || got.PreviewTTL != want.PreviewTTL || got.FindingID != want.FindingID || got.Preview || len(got.Roots) != 2 ||
				!got.FirstQueued.Equal(before.FirstQueued) || !got.AgeOut.Equal(before.AgeOut) {
				t.Fatalf("merged = %+v, want entry %s, lifetime %s, finding %s", got, want.Entry, want.PreviewTTL, want.FindingID)
			}
			if _, err := OpenAdmissionLedger(f.db, f.reg); err != nil {
				t.Fatalf("reopening: %v", err)
			}
		})
	}
}

// What a merge may not lengthen: an executable block by a preview, whose
// lifetime legacy applies; a local block by central intelligence, whose
// entry earns no range evidence; and an attempted block, whose expiry its
// first attempt fixed.
func TestMergeKeepsTheLifetimeItMayNotLengthen(t *testing.T) {
	const week = 7 * 24 * time.Hour
	for _, name := range []string{"preview", "central", "attempted"} {
		t.Run(name, func(t *testing.T) {
			f := liveLedgerFixture(t)
			f.l.SetLifetime(func(admission.Candidate) time.Duration { return 24 * time.Hour })
			_, id := f.enqueue(f.previewRequest("192.0.2.21", "first", false))
			req := f.previewRequest("192.0.2.21", "second", name == "preview")
			switch name {
			case "preview":
				req.Entry = admission.EntryChallengeTimeout
			case "central":
				req = f.centralRequest("192.0.2.21", "second")
			case "attempted":
				_, a, _, err := f.l.Reserve(id, admission.LaneGeneral, f.wall.Add(24*time.Hour))
				if err != nil {
					t.Fatal(err)
				}
				if _, _, _, err = f.l.Execute(a.Attempt.ID); err != nil {
					t.Fatal(err)
				}
				if _, _, err = f.l.Finish(a.Attempt.ID, admission.DispositionFailed); err != nil {
					t.Fatal(err)
				}
			}
			req.PreviewTTL = week
			before := f.candidateOf(id)
			if _, _, err := f.l.Enqueue(req); err != nil {
				t.Fatal(err)
			}
			if got := f.candidateOf(id); got.PreviewTTL != 0 || got.Entry != before.Entry || got.FindingID != before.FindingID || !got.ExpiresAt.Equal(before.ExpiresAt) {
				t.Fatalf("merged = %+v, want the policy of %+v", got, before)
			}
		})
	}
}
