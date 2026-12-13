package admissionowner

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// ErrLiftUnavailable means the owner cannot judge a lift now: it has not
// started, may not retire blocks or has stopped. Ask again later.
var ErrLiftUnavailable = errors.New("the admission owner cannot lift blocks now")

// LiftCentral withdraws the verified block at target that central
// intelligence alone asked for. True means the ledger lifted it, freeing
// its slot, and its firewall row is queued for removal. False means a
// local request holds the address or nothing central stands to lift; it
// never means the owner could not tell, which is an error.
func (o *Owner) LiftCentral(target admission.Target) (bool, error) {
	var lifted bool
	err := o.do(func() error {
		defer o.deliverWithheld()
		if !o.started || !o.executable() {
			return ErrLiftUnavailable
		}
		// This request can arrive before the scheduler sees a reload.
		epoch := o.seenEpoch
		policyErr := o.refreshPolicy()
		if o.seenEpoch != epoch {
			o.scheduleDue = true
		}
		if policyErr != nil {
			return errors.Join(ErrLiftUnavailable, policyErr)
		}
		// An applied central block may still be waiting for its ledger write.
		if err := o.finishPending(); err != nil {
			return errors.Join(ErrLiftUnavailable, err)
		}
		// The recorded removal time separates old central observations from
		// new ones. The previous timer tick can predate the withdrawal.
		if err := o.tick(); err != nil {
			return errors.Join(ErrLiftUnavailable, err)
		}
		if o.ingress.HoldsLocal(target) {
			return nil
		}
		h, ok, err := o.ledger.LiftCentral(target)
		if err != nil || !ok {
			return err
		}
		lifted = true
		// The freed slot may let queued work run now.
		o.scheduleDue = true
		o.lifted = slices.Insert(o.lifted, 0, liftedRow(h))
		o.liftedWait = retryBackoff{}
		// A failed pass keeps the row queued and schedules its retry.
		o.retireLifted()
		return nil
	})
	if errors.Is(err, errStopped) {
		err = fmt.Errorf("%w: %w", ErrLiftUnavailable, err)
	}
	return lifted, err
}

func liftedRow(h store.HeldEffect) firewall.BlockAction {
	return blockAction(h.Action, h.Target)
}

// A verified firewall row can still cover another generation after the ledger
// has lifted it, or a range has replaced it. Only a different block can
// answer new work at that address.
func (o *Owner) checkLifted(check firewall.BlockCheck) firewall.BlockCheck {
	if check.Refusal == firewall.BlockRefusedExisting {
		for _, rows := range [...][]firewall.BlockAction{o.lifted, o.replaced} {
			for _, row := range rows {
				if row.Action == check.Existing.ID {
					return firewall.BlockCheck{Refusal: firewall.BlockRefusedPending}
				}
			}
		}
	}
	return check
}

// retireLifted removes one batch of lifted central blocks and returns its
// next monotonic wake.
func (o *Owner) retireLifted() time.Time {
	previous := o.liftedErr
	at, _ := o.liftRows(&o.lifted, &o.liftedErr, &o.liftedWait, "", "lifting central blocks")
	// A central withdrawal can release a ledger slot between set reads.
	// Account for any row still pending before publishing a lift fault.
	if o.set != nil {
		countPendingRows(o.set, o.lifted)
	}
	if previous != o.liftedErr {
		o.refreshStatus()
	}
	return at
}

// retireReplaced removes one batch of the address blocks verified ranges
// replaced and returns its next monotonic wake.
func (o *Owner) retireReplaced() time.Time {
	previous := o.replacedErr
	at, _ := o.liftRows(&o.replaced, &o.replacedErr, &o.replacedWait, firewall.RangeReplacementReason, "removing replaced blocks")
	if previous != o.replacedErr {
		o.refreshStatus()
	}
	return at
}

var readReplacedBlocks = (*store.AdmissionLedger).ReplacedBlocks

// queueReplaced queues the rows of the address blocks the verified range
// action replaced ahead of the rows already waiting, so the next pass
// tries them at once. Their ledger slots are free, but any remaining
// elements count against capacity until removal.
func (o *Owner) queueReplaced(action admission.ActionID) error {
	replaced, err := readReplacedBlocks(o.ledger, action)
	if err != nil {
		return fmt.Errorf("reading the blocks range %s replaced: %w", action, err)
	}
	if len(replaced) == 0 {
		return nil
	}
	rows := make([]firewall.BlockAction, len(replaced))
	for i, h := range replaced {
		rows[i] = blockAction(h.Action, h.Target)
	}
	if o.set != nil {
		countPendingRows(o.set, rows)
	}
	o.replaced = append(rows, o.replaced...)
	o.replacedWait = retryBackoff{}
	o.scheduleDue = true
	return nil
}

// liftRows removes one batch of *rows, records its fault, prefixed by what,
// in *fault, and returns its next monotonic wake and whether it attempted
// the batch. A deferred batch leaves *fault unchanged.
func (o *Owner) liftRows(rows *[]firewall.BlockAction, fault *error, wait *retryBackoff, reason, what string) (time.Time, bool) {
	if len(*rows) == 0 || !o.mayRetire() {
		return time.Time{}, false
	}
	now := monoNow()
	stateHeld := errors.Is(o.execHold, firewall.ErrBlockBatchState)
	if stateHeld && now.Before(o.probeAt) {
		return o.probeAt, false
	}
	if !wait.due(now) {
		return wait.at, false
	}
	engine := o.opts.Blocks()
	if engine == nil {
		return now.Add(defaultScheduleEvery), false
	}
	batch := (*rows)[:min(len(*rows), firewall.MaxBlockBatchMembers)]
	var gone []bool
	var err error
	if stateHeld {
		// The engine rejects the lift until its pending safe state is durable.
		// No queued row needs marking.
		_, err = engine.MarkBlockActionsUnverified(nil)
	}
	if err == nil {
		gone, err = engine.LiftBlockActions(batch, reason)
		if err == nil && len(gone) != len(batch) {
			err = fmt.Errorf("%d lift answers for %d blocks", len(gone), len(batch))
		}
	}
	if err != nil {
		err = fmt.Errorf("%s: %w", what, err)
		if errors.Is(err, firewall.ErrBlockBatchState) {
			o.hold(err, false)
		}
	}
	*fault = err
	// A failed or short answer proves no row clear. Put unresolved rows
	// behind the untried tail so one address cannot starve the next batch.
	rest := (*rows)[len(batch):]
	for i, row := range batch {
		if err != nil || !gone[i] {
			rest = append(rest, row)
		}
	}
	if len(rest) < len(*rows) {
		*wait = retryBackoff{}
	} else {
		wait.fail(monoNow(), defaultScheduleEvery, maxProbeWait)
	}
	*rows = rest
	if len(rest) == 0 {
		*rows = nil
		return time.Time{}, true
	}
	at := monoNow().Add(defaultScheduleEvery)
	if errors.Is(o.execHold, firewall.ErrBlockBatchState) && o.probeAt.After(at) {
		at = o.probeAt
	}
	if wait.at.After(at) {
		at = wait.at
	}
	return at, true
}
