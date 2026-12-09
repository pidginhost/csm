package store

import (
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// A queued preview can be upgraded. A served one yields a new generation.
// Neither path may replay work that was stale before the preview arrived.
func previewBlockState(tx *bolt.Tx, state admission.LineState, c admission.Candidate, observed time.Time) (admission.LineState, error) {
	served := state == admission.LineEnded && c.State == admission.StateDryRun
	if c.Attempts != 0 || (!served && state != admission.LineQueued) {
		return state, nil
	}
	fresh, err := previewAllowsBlock(tx, c, observed)
	if err != nil {
		return state, err
	}
	if !fresh {
		return state, refusal(admission.ReasonStale, "block observation does not clear an earlier generation")
	}
	if served {
		return admission.LinePreviewEnded, nil
	}
	return state, nil
}

// Each preview after generation one had to start with a primary observation
// strictly newer than the preceding line. Its queue time bounds that primary
// from above. Older arrivals need proof from the retained generations.
func previewAllowsBlock(tx *bolt.Tx, preview admission.Candidate, observed time.Time) (bool, error) {
	for preview.Key.Generation > 1 && observed.Before(preview.FirstQueued) {
		key := preview.Key
		key.Generation--
		id, err := key.ID()
		if err != nil {
			return false, corruptRecord(err)
		}
		prev, err := loadCandidate(tx, id)
		if err != nil && err != errCandidateMissing {
			return false, err
		}
		if err == nil && prev.Preview && prev.State == admission.StateDryRun && prev.Attempts == 0 {
			preview = prev
			continue
		}

		// Even across a history gap, the preview retains its original
		// primary. A later report may share its finding ID, but the
		// original primary was already observed when the preview queued.
		var primary time.Time
		for _, root := range preview.Roots {
			e, loadErr := loadStoredEvidence(tx, root)
			if loadErr != nil {
				return false, corruptRecord(loadErr)
			}
			if e.Check() != preview.Check || e.FindingID() != preview.FindingID {
				continue
			}
			if at := e.ObservedAt(); !at.After(preview.FirstQueued) && at.After(primary) {
				primary = at
			}
		}
		if primary.IsZero() {
			return false, admission.ErrCorruptRecord
		}
		if !observed.Before(primary) {
			return true, nil
		}
		if err == errCandidateMissing {
			return false, nil
		}
		return afterEndedBlock(tx, id, prev, observed)
	}
	return true, nil
}

func afterEndedBlock(tx *bolt.Tx, id admission.CandidateID, c admission.Candidate, observed time.Time) (bool, error) {
	if !c.State.Terminal() {
		return false, admission.ErrCorruptRecord
	}
	// Placement has already checked the removal gate for this arrival.
	// A preview following a lifted block adds no executable frontier.
	if c.Central == admission.CentralLifted {
		return true, nil
	}
	// Answered lines can advance even after the recorded attempt ends.
	if c.State == admission.StateVerified || c.State == admission.StateObserved {
		return false, nil
	}
	if c.Attempts > 0 {
		h, found, err := loadHistoryEntry(tx, id)
		if err != nil {
			return false, err
		}
		if !found || h.Ended.IsZero() {
			return false, admission.ErrCorruptRecord
		}
		return observed.After(h.Ended), nil
	}
	// An unattempted candidate with room for roots retained every primary
	// it coalesced. Its queue time also bounds any inherited frontier.
	if len(c.Roots) == admission.MaxRoots || (c.Key.Generation > 1 && !observed.After(c.FirstQueued)) {
		return false, nil
	}
	for _, root := range c.Roots {
		e, err := loadStoredEvidence(tx, root)
		if err != nil {
			return false, corruptRecord(err)
		}
		if !observed.After(e.ObservedAt()) {
			return false, nil
		}
	}
	return true, nil
}
