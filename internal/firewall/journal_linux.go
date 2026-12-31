//go:build linux

package firewall

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
)

// AttachJournal records every later change the admission ledger does not
// own. A nil journal means it could not be opened: automatic blocks outside
// the ledger are then refused and all other changes run without a record.
func (e *Engine) AttachJournal(j Journal) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.journal, e.journalOn = j, true
	e.journalReadErr = nil
	if j == nil {
		e.noteJournalLocked(ErrJournalUnavailable)
	} else {
		e.noteJournalLocked(nil)
	}
}

// JournalError reports faults recording changes or reading pending work.
func (e *Engine) JournalError() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return errors.Join(e.journalErr, e.journalReadErr)
}

// noteJournalLocked logs a fault once, until it clears.
func (e *Engine) noteJournalLocked(err error) {
	if err != nil && e.journalErr == nil {
		fmt.Fprintf(os.Stderr, "firewall: action journal: %v. New changes may lack crash recovery, undo or a log entry until this clears.\n", err)
	}
	e.journalErr = err
}

// needsJournal reports an automatic block. Without a record nobody could
// tell later why the address was blocked, so it waits for the next finding.
func needsJournal(req ActionRequest) bool {
	switch req.Operation {
	case "block", "promote", "block_subnet":
		return req.Automatic
	}
	return false
}

// journalAction is one change between its intent and its outcome. A nil
// action is a change that is not journaled.
type journalAction struct {
	e              *Engine
	rec            JournalRecord
	undo           *undoEvidence
	mayHaveChanged bool
}

// beginActionLocked saves the intent of a change from prior to next, before
// either the store or the kernel sees it. The caller holds e.mu.
func (e *Engine) beginActionLocked(req ActionRequest, evicted string, prior, next FirewallState) (*journalAction, error) {
	if !rulesetAction(req.Operation) {
		if err := e.snapshotFaultLocked(next); err != nil {
			return nil, err
		}
	}
	switch req.Operation {
	case "temp_allow_expired", "temp_subnet_expired":
		return nil, nil // the end time is part of the original action
	}
	if !e.journalOn {
		return nil, nil
	}
	if e.journal == nil {
		return nil, e.journalBeginFailureLocked(req, ErrJournalUnavailable)
	}
	op := req.op
	req = normalizeActionRequest(req)
	if e.openActions && !rulesetAction(req.Operation) {
		// The new change would hide what became of the earlier one. A
		// journal fault is left to the write below.
		if silent, _ := e.settleOpenLocked(&req, evicted); silent != nil {
			return nil, silent
		}
	}
	req.op = nil
	if req.ID == "" {
		req.ID = rand.Text()
	}
	if op != nil && op.undo != nil {
		// A replacement during the set dumps invalidates the plan,
		// including the unrelated rows the undo would write back.
		saved, revision, err := e.savedRowsLocked()
		if err != nil {
			return nil, err
		}
		if revision != op.undo.revision {
			return nil, ErrActionStale
		}
		prior = saved
	} else if req.Operation != "apply" {
		var err error
		prior, err = e.savedJournalStateLocked()
		if err != nil {
			return nil, e.journalBeginFailureLocked(req, err)
		}
	}
	if !summarized(req.Operation) {
		next = e.prepareStateLocked(next)
	}
	a := &journalAction{e: e, rec: newJournalRecord(req, evicted, prior, next, time.Now())}
	if op != nil {
		a.undo = op.undo
		a.rec.AuditTarget, a.rec.AppliedTTL = op.auditTarget, op.appliedTTL
		op.record = &a.rec
	}
	if err := e.journal.BeginFirewallAction(a.rec); err != nil {
		if op != nil {
			op.record = nil
		}
		return nil, e.journalBeginFailureLocked(req, err)
	}
	return a, nil
}

// Recovery reads the saved rows. The cache uses the same address spelling
// as journalRows, but it can drop expired or duplicate rows and overlay
// pending ledger marks. Only those cases need a second read of current rows.
func (e *Engine) savedJournalStateLocked() (FirewallState, error) {
	if e.stateCache != nil && e.stateCache.rowCount() == e.stateCacheKey.savedRows &&
		len(e.unverifiedBlockActions) == 0 && len(e.failedBlockActions) == 0 && e.cacheCurrentLocked() {
		return *e.stateCache, nil
	}
	state, _, err := e.savedRowsLocked()
	return state, err
}

func (e *Engine) journalBeginFailureLocked(req ActionRequest, err error) error {
	// A sweep can remove the original or another undo can claim it.
	if req.UndoOf != "" && (errors.Is(err, ErrActionMissing) || errors.Is(err, ErrActionUndone)) {
		return err
	}
	if !errors.Is(err, ErrJournalUnavailable) {
		err = fmt.Errorf("%w: %w", ErrJournalUnavailable, err)
	}
	e.noteJournalLocked(err)
	if req.UndoOf != "" || needsJournal(req) {
		return err
	}
	return nil
}

// A lost reply can still be confirmed later. Keep the final timeout
// even when the outcome of the send is unknown.
func (a *journalAction) recordBlockTimeout(timeout time.Duration) {
	if a != nil && timeout != a.rec.Request.TTL {
		a.rec.AppliedTTL = &timeout
	}
}

// Each retry can prove only its own rejection. Never let a later rejection
// erase evidence that a previous batch could have taken effect.
func (a *journalAction) flushed(err error) error {
	if a != nil && !kernelRejected(err) {
		a.mayHaveChanged = true
	}
	return err
}

// Only a kernel rejection proves that the batch did nothing. A local
// receive error wrapping ENOENT cannot justify dropping a delete on retry.
func (a *journalAction) missingElement(err error) bool {
	return isNftNotFound(err) && (a == nil || kernelRejected(err))
}

// A failed sync can leave the old bytes visible until the next reboot.
func (a *journalAction) restored(err error) error {
	if a != nil && err != nil {
		a.mayHaveChanged = true
	}
	return err
}

// Only an explicit success can close an intent as applied. During panic
// unwinding a nil return value leaves it open. An audit warning already
// has a live outcome and must not finish the same intent twice.
func (a *journalAction) finishFailure(result *error) {
	if a != nil && a.rec.Phase == JournalPlanned && *result != nil {
		*result = a.finish(*result)
	}
}

// finish saves the outcome of a change that ended with err and delivers its
// audit. A change that is live but not fully recorded is still a success:
// it returns ErrActionAuditPending.
func (a *journalAction) finish(err error) error {
	if a == nil {
		return err
	}
	phase, detail := JournalApplied, ""
	if err != nil {
		phase, detail = JournalUnknown, err.Error()
		if a.rejected(err) {
			phase = JournalFailed
		}
	}
	// Release hooks need the live outcome even if recording it fails.
	a.rec.Phase = phase
	rec, saveErr := a.e.journal.FinishFirewallAction(a.rec.Request.ID, phase, detail, time.Now(), a.rec.AppliedTTL)
	if saveErr != nil && a.rec.AppliedTTL != nil {
		// The saved deadline proves the outcome, but cannot tell us
		// how much time was left when the last batch was sent.
		if a.e.unsavedTTL == nil {
			a.e.unsavedTTL = make(map[string]*time.Duration)
		}
		a.e.unsavedTTL[a.rec.Request.ID] = a.rec.AppliedTTL
	}
	if saveErr != nil && phase == JournalApplied && rulesetAction(a.rec.Request.Operation) {
		// A successful rebuild cannot supersede itself if only the outcome
		// write failed. The heartbeat can retry it without another rebuild.
		a.e.keepVerdictLocked(a.rec.Request.ID, journalVerdict{phase, detail})
	}
	if saveErr != nil || phase == JournalUnknown {
		a.e.openActions = true
		if s := a.e.settlement; s != nil && s.later != nil {
			s.later[a.rec.Request.ID] = a.rec
		}
	}
	if saveErr == nil {
		a.rec = rec
		saveErr = a.e.deliverJournalAuditLocked(rec)
	}
	a.rec.AuditPending = saveErr != nil
	a.e.noteJournalLocked(saveErr)
	// A logging fault must never trigger another rollback.
	if err == nil && saveErr != nil && a.rec.Request.Operation != "restore_ruleset" {
		return fmt.Errorf("%w: %w", ErrActionAuditPending, saveErr)
	}
	return err
}

// rejected reports a failed change proven to have left nothing behind:
// the store holds the earlier rows and the kernel refused, or was never
// asked.
func (a *journalAction) rejected(err error) bool {
	if a.mayHaveChanged {
		return false
	}
	var uncertain *stateDurabilityError
	if errors.As(err, &uncertain) && !uncertain.restored {
		return false
	}
	// A failed revision check proves this intent was never saved, even
	// when the replacement changed the same target.
	if errors.Is(err, ErrStateConflict) || rulesetAction(a.rec.Request.Operation) {
		return true
	}
	saved, _, readErr := a.e.savedRowsLocked()
	return readErr == nil && a.rec.unchanged(saved)
}

// deliverJournalAuditLocked writes the audit records of an outcome and
// marks them delivered. It repeats them if only the mark was lost.
func (e *Engine) deliverJournalAuditLocked(rec JournalRecord) error {
	records, entries := rec.audit()
	var err error
	if len(records) == 1 {
		err = actionlog.WriteDurable(records[0])
	} else {
		err = actionlog.WriteDurableBatch(records)
	}
	if err != nil {
		return fmt.Errorf("action log: %w", err)
	}
	if err := writeAudit(e.statePath, entries, true); err != nil {
		return err
	}
	return e.journal.AckFirewallAudit(rec.Request.ID, rec.Version)
}
