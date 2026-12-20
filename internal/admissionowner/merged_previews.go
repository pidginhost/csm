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
	id := a.Result.Candidate
	held := o.mergedPreviews[id]
	o.losePreviews(a.LostPreviews)
	for _, selection := range a.Previews {
		if slices.ContainsFunc(held, func(h mergedPreview) bool { return h.flip == flip && h.finding == selection.Finding }) {
			continue
		}
		// Once the roots fill, further arrivals can still coalesce until
		// age-out. Bound their comparison data independently of volume.
		if len(held) >= admission.MaxRoots {
			o.losePreviews(1)
			continue
		}
		if o.mergedPreviews == nil {
			o.mergedPreviews = map[admission.CandidateID][]mergedPreview{}
		}
		held = append(held, mergedPreview{flip: flip, entry: entryOf(s.Evidence, s.Via), check: s.Evidence.Check(), finding: selection.Finding, lifetime: selection.Lifetime})
		o.mergedPreviews[id] = held
	}
}

func (o *Owner) losePreviews(n uint64) {
	if n != 0 {
		o.compare.mu.Lock()
		saturatingAdd(&o.compare.dropped, n)
		o.compare.mu.Unlock()
	}
}

// A proven failure can requeue and then meet a refusal. Wait for the
// terminal decision, even if a first attempt has already been charged.
func (o *Owner) settlePreviews() {
	for id, held := range o.mergedPreviews {
		c, err := o.ledger.Candidate(id)
		if err == nil && !c.State.Terminal() {
			continue
		}
		delete(o.mergedPreviews, id)
		if err != nil {
			// A missing decision is comparison loss, never a refusal.
			o.losePreviews(uint64(len(held)))
			continue
		}
		// A live attempt may finish just before the turn installs a
		// dry-run policy. Only a forecast has no live step to record.
		if o.forecasting() && c.State == admission.StateDryRun {
			continue
		}
		for _, m := range held {
			if m.ownedBy(c) {
				continue
			}
			o.settlePreview(id, c, m)
		}
	}
}

// A linked ending can answer again in a later drain, even after the
// comparison writer acknowledged its first step. Keep the same per-candidate
// bound across drains and amortize the ring read over a full ring of endings.
func (o *Owner) firstLinkedPreview(id admission.CandidateID, action admission.ActionID) bool {
	seen := o.observedPreviews[id]
	if slices.Contains(seen, action) {
		return false
	}
	if len(seen) >= admission.MaxRoots {
		o.losePreviews(1)
		return false
	}
	if o.observedPreviews == nil {
		o.observedPreviews = make(map[admission.CandidateID][]admission.ActionID)
	}
	if len(o.observedPreviews) >= 2*admission.MaxEndedCandidates {
		retained, err := o.ledger.RetainedEndings()
		if err != nil {
			o.losePreviews(1)
			return false
		}
		for old := range o.observedPreviews {
			if !retained[old] {
				delete(o.observedPreviews, old)
			}
		}
	}
	o.observedPreviews[id] = append(seen, action)
	return true
}

func (o *Owner) settlePreview(id admission.CandidateID, c admission.Candidate, m mergedPreview) {
	k := compareKey{entry: m.entry, check: m.check, kind: admission.KindBlockIP, decision: decisionObserve, preview: m.flip}
	if c.Reason != admission.ReasonExistingEffect && (c.State == admission.StateRefused || c.State == admission.StateWithheld || c.State == admission.StateDropped) {
		// A block that appeared while the candidate waited is the one
		// legacy placed for the preview: it refuses nothing.
		k.decision, k.reason = decisionRefused, c.Reason
		// As for the primary preview, a standing refusal keeps its
		// stamped step and label across a switch to forecasting.
		if o.forecasting() && k.reason != admission.ReasonCustomerStanding {
			k.preview = ""
		}
	}
	if k.decision == decisionObserve || k.reason == admission.ReasonCustomerStanding {
		action := admission.MergedPreviewActionID(id, m.finding, m.flip)
		linked := c.Attempts == 0 && c.Link != (admission.EffectLink{})
		if linked && !o.firstLinkedPreview(id, action) {
			return
		}
		c.Entry, c.PreviewTTL, c.FindingID, c.Attempts = m.entry, m.lifetime, m.finding, 0
		step := o.previewStep(execPick{pick: admission.Pick{ID: id, Lane: admission.LaneGeneral}, c: c}, c, o.now)
		step.ActionID = string(action)
		if linked {
			// A restart starts another comparison, but the ended
			// candidate's transition number never changes.
			step.ActionVersion = o.compare.epoch
		}
		if k.decision == decisionRefused {
			step.Result, step.Error = actionlog.Refused, k.reason.String()
		}
		o.compare.addStep(step)
	}
	o.compare.addLedgerDecisionAt(k, o.now)
}
