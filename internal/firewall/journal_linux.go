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

// newOp returns the marker for one public call, nil without a journal.
func (e *Engine) newOp() *journalOp {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.journalOn {
		return nil
	}
	return &journalOp{}
}

// AttachJournal records every later change the admission ledger does not
// own. A nil journal means it could not be opened: automatic blocks outside
// the ledger are then refused and all other changes run without a record.
func (e *Engine) AttachJournal(j Journal) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.journal, e.journalOn, e.journalErr = j, true, nil
	if j == nil {
		e.journalErr = ErrJournalUnavailable
	}
}

// JournalError is the fault that keeps changes from being recorded, nil
// once a write succeeds again.
func (e *Engine) JournalError() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.journalErr
}

// noteJournalLocked logs a fault once, until it clears.
func (e *Engine) noteJournalLocked(err error) {
	if err != nil && e.journalErr == nil {
		fmt.Fprintf(os.Stderr, "firewall: action journal: %v; crash recovery and undo are not available for new changes\n", err)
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
	e         *Engine
	id        string
	rec       JournalRecord
	sent      bool
	kernelErr error
}

// beginActionLocked saves the intent of a change from prior to next, before
// either state.json or the kernel sees it. The caller holds e.mu.
func (e *Engine) beginActionLocked(req ActionRequest, evicted string, prior, next FirewallState) (*journalAction, error) {
	switch req.Operation {
	case "temp_allow_expired", "temp_subnet_expired":
		return nil, nil // the end time is part of the original action
	}
	if !e.journalOn {
		return nil, nil
	}
	op := req.op
	req = normalizeActionRequest(req)
	req.op = nil
	if req.ID == "" {
		req.ID = rand.Text()
	}
	if !summarized(req.Operation) {
		prior, next = e.prepareStateLocked(prior), e.prepareStateLocked(next)
	}
	a := &journalAction{e: e, id: req.ID, rec: newJournalRecord(req, evicted, prior, next, time.Now())}
	err := ErrJournalUnavailable
	if e.journal != nil {
		err = e.journal.BeginFirewallAction(a.rec)
	}
	if err == nil {
		e.noteJournalLocked(nil)
		if op != nil {
			op.recorded = true
		}
		return a, nil
	}
	if req.UndoOf != "" {
		return nil, err
	}
	if !errors.Is(err, ErrJournalUnavailable) {
		err = fmt.Errorf("%w: %w", ErrJournalUnavailable, err)
	}
	e.noteJournalLocked(err)
	if needsJournal(req) {
		return nil, err
	}
	return nil, nil
}

// flushed notes and returns the kernel's answer to the last batch sent.
func (a *journalAction) flushed(err error) error {
	if a != nil {
		a.sent, a.kernelErr = true, err
	}
	return err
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
		if a.rejected() {
			phase = JournalFailed
		}
	}
	rec, saveErr := a.e.journal.FinishFirewallAction(a.id, phase, detail, time.Now())
	a.e.noteJournalLocked(saveErr)
	if saveErr == nil {
		saveErr = a.e.deliverJournalAuditLocked(rec)
	}
	if err == nil && saveErr != nil {
		return fmt.Errorf("%w: %w", ErrActionAuditPending, saveErr)
	}
	return err
}

// rejected reports a failed change proven to have left nothing behind:
// state.json holds the earlier rows and the kernel refused, or was never
// asked.
func (a *journalAction) rejected() bool {
	if a.sent && !kernelRejected(a.kernelErr) {
		return false
	}
	saved, ok := a.e.loadStateFileRawLocked()
	return ok && a.rec.unchanged(saved)
}

// deliverJournalAuditLocked writes the audit records of an outcome and
// marks them delivered. It repeats them if only the mark was lost.
func (e *Engine) deliverJournalAuditLocked(rec JournalRecord) error {
	records, entries := rec.audit()
	// Without a durable sink there is no log to deliver to.
	if err := actionlog.WriteDurableBatch(records); err != nil && !errors.Is(err, actionlog.ErrDurableUnavailable) {
		return fmt.Errorf("action log: %w", err)
	}
	for _, entry := range entries {
		if err := writeAudit(e.statePath, entry); err != nil {
			return err
		}
	}
	return e.journal.AckFirewallAudit(rec.Request.ID, rec.Version)
}
