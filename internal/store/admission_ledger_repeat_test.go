package store

import (
	"testing"

	"github.com/pidginhost/csm/internal/admission"
)

func TestAdmissionLedgerDryRunRepeatNeedsTheSameEvidence(t *testing.T) {
	for _, tc := range []struct {
		name                                              string
		kind                                              admission.Kind
		preview, repeatPreview, different, extra, wantGap bool
	}{
		{name: "same challenge", kind: admission.KindChallenge},
		{name: "other observation at same time", kind: admission.KindChallenge, different: true, wantGap: true},
		{name: "new support", kind: admission.KindChallenge, extra: true, wantGap: true},
		{name: "address preview", kind: admission.KindBlockIP, preview: true, repeatPreview: true},
		{name: "range preview", kind: admission.KindBlockSubnet, preview: true, repeatPreview: true},
		{name: "live address after preview", kind: admission.KindBlockIP, preview: true, wantGap: true},
		{name: "live range after preview", kind: admission.KindBlockSubnet, preview: true, wantGap: true},
		{name: "live range", kind: admission.KindBlockSubnet, wantGap: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLedgerFixture(t)
			f.begin()
			if err := f.l.StartLive(admission.LegacyHandover{}); err != nil {
				t.Fatal(err)
			}
			a := f.arrival(evidenceSpec{severity: admission.SeverityCritical})
			a.Request.Kind, a.Request.Preview = tc.kind, tc.preview
			if tc.kind == admission.KindBlockSubnet {
				prefix, err := admission.CanonicalPrefix("192.0.2.0/24", admission.Caps{})
				if err != nil {
					t.Fatal(err)
				}
				a.Request.Target, a.Request.Entry = prefix, admission.EntryMailSubnet
			}
			first := f.arrive(a)[0]
			if first.Err != nil || !first.Created {
				t.Fatalf("first arrival = %+v", first)
			}
			if _, _, err := f.l.EndDryRun(first.Candidate); err != nil {
				t.Fatal(err)
			}
			a.Request.Preview = tc.repeatPreview
			if tc.different {
				a.Evidence = f.mint(evidenceSpec{cursor: "offset=2", severity: admission.SeverityCritical})
				a.Request.Primary = a.Evidence.ID()
			}
			if tc.extra {
				a.Request.Support = []admission.EvidenceID{f.published(evidenceSpec{cursor: "offset=3"})}
			}
			if tc.preview && !tc.repeatPreview {
				// The first executable arrival replaces a preview. Once it
				// ends, its own stale repeat must still raise a notice.
				live := f.arrive(a)[0]
				if live.Err != nil || !live.Created || f.candidateOf(live.Candidate).Preview {
					t.Fatalf("executable arrival = %+v", live)
				}
				if _, _, err := f.l.EndDryRun(live.Candidate); err != nil {
					t.Fatal(err)
				}
			}
			wantLedgerReason(t, "repeat", f.arrive(a)[0].Err, admission.ReasonStale)
			key := admission.NoticeKey{Kind: admission.NoticeWithheld, Reason: admission.ReasonStale, Check: "ssh_brute", Effect: tc.kind.Effect()}
			count := f.notices()[key].Count
			gap := !f.l.Status().Notices.LastCriticalGap.IsZero()
			if gap != tc.wantGap || tc.wantGap && count != 1 || !tc.wantGap && count != 0 {
				t.Fatalf("notices = %d, critical gap = %v, want gap = %v", count, gap, tc.wantGap)
			}
		})
	}
}
