package admissionowner

import (
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
)

// mergedPreview is a preview whose candidate may be decided as another
// request: merged requests share one candidate, which keeps the policy of
// only one of them. Legacy applies the previewed block either way, so the
// comparison needs the preview's own outcome. It is held in memory: a
// restart begins a new comparison.
type mergedPreview struct {
	flip     string
	entry    admission.Entry
	check    string
	finding  string
	lifetime time.Duration
}

// ownedBy reports that candidate c still is this preview, so its ending
// already recorded it.
func (m mergedPreview) ownedBy(c admission.Candidate) bool {
	return c.Preview && c.FindingID == m.finding && admission.StampedPreviewFlip(c.Entry, c.PreviewTTL) == m.flip
}

// trackPreview holds an accepted address preview until its candidate is
// decided.
func (o *Owner) trackPreview(a admission.DrainedArrival) {
	flip := o.livePreview(a.Preview)
	if flip == "" || a.Result.Err != nil || a.Submission.Kind != admission.KindBlockIP {
		return
	}
	s := a.Submission
	m := mergedPreview{flip: flip, entry: entryOf(s.Evidence, s.Via), check: s.Evidence.Check(), finding: s.Evidence.FindingID(), lifetime: s.PreviewTTL}
	// Requests merged in the ingress leave only one request's lifetime.
	if admission.StampedPreviewFlip(m.entry, m.lifetime) != flip {
		m.lifetime = admission.PreviewFlipLifetime(flip)
	}
	held := o.mergedPreviews[a.Result.Candidate]
	if slices.ContainsFunc(held, func(h mergedPreview) bool { return h.flip == m.flip && h.finding == m.finding }) {
		return
	}
	if o.mergedPreviews == nil {
		o.mergedPreviews = map[admission.CandidateID][]mergedPreview{}
	}
	o.mergedPreviews[a.Result.Candidate] = append(held, m)
}

// settlePreviews records the outcome of each held preview whose candidate
// is decided. An attempt shows admission would have placed the block.
func (o *Owner) settlePreviews() {
	for id, held := range o.mergedPreviews {
		c, err := o.ledger.Candidate(id)
		if err == nil && (c.State == admission.StateQueued && c.Attempts == 0 || c.State == admission.StateReserved || c.State == admission.StateExecuting) {
			continue
		}
		delete(o.mergedPreviews, id)
		for _, m := range held {
			if o.livePreview(m.flip) == "" || err == nil && m.ownedBy(c) {
				continue
			}
			o.settlePreview(id, c, m, err)
		}
	}
}

func (o *Owner) settlePreview(id admission.CandidateID, c admission.Candidate, m mergedPreview, err error) {
	k := compareKey{entry: m.entry, check: m.check, kind: admission.KindBlockIP, decision: decisionObserve, preview: m.flip}
	switch {
	case err != nil:
		k.decision, k.reason, k.cause = decisionRefused, reasonOf(err), admission.CauseOf(err)
	case c.Reason != admission.ReasonExistingEffect && (c.State == admission.StateRefused || c.State == admission.StateWithheld || c.State == admission.StateDropped):
		// A block that appeared while the candidate waited is the one
		// legacy placed for the preview: it refuses nothing.
		k.decision, k.reason = decisionRefused, c.Reason
	}
	if k.decision == decisionObserve || k.reason == admission.ReasonCustomerStanding {
		ended := c
		c.Entry, c.PreviewTTL, c.FindingID, c.Attempts = m.entry, m.lifetime, m.finding, 0
		step := stepRecord(c, admission.MergedPreviewActionID(id, m.finding, m.flip), admission.LaneGeneral, ended.Transitions, o.now, o.expiryOf(c, o.now))
		step.Preview = m.flip
		if k.decision == decisionRefused {
			step.Result, step.Error = actionlog.Refused, k.reason.String()
		}
		o.compare.addStep(step)
	}
	o.compare.addLedgerDecisionAt(k, o.now)
}
