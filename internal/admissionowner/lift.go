package admissionowner

import (
	"errors"
	"fmt"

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
		if !o.started || !o.mayRetire() {
			return ErrLiftUnavailable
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
		o.queueLifted(h)
		// A failed pass keeps the row queued and schedules its retry.
		_ = o.retireLifted()
		return nil
	})
	if errors.Is(err, errStopped) {
		err = fmt.Errorf("%w: %w", ErrLiftUnavailable, err)
	}
	return lifted, err
}

// queueLifted adds h's row for removal ahead of the rows already waiting.
func (o *Owner) queueLifted(h store.HeldEffect) {
	addr, _ := h.Target.Addr()
	o.lifted = append([]firewall.BlockAction{{Action: string(h.Action), IP: addr.String()}}, o.lifted...)
	o.liftedWait = retryBackoff{}
}

// retireLifted removes the rows of lifted central blocks, with
// retireEvicted's batching and backoff. The ledger already counts them
// gone, so a row left by a fault stays queued, and startup removes it.
func (o *Owner) retireLifted() (err error) {
	if len(o.lifted) == 0 || !o.mayRetire() {
		return nil
	}
	if errors.Is(o.execHold, firewall.ErrBlockBatchState) && monoNow().Before(o.probeAt) {
		o.noteRetirementRetry(o.probeAt)
		return nil
	}
	if !o.liftedWait.due(monoNow()) {
		o.noteRetirementRetry(o.liftedWait.at)
		return nil
	}
	engine := o.opts.Blocks()
	if engine == nil {
		o.noteRetirementRetry(monoNow().Add(defaultScheduleEvery))
		return nil
	}
	batch := o.lifted[:min(len(o.lifted), firewall.MaxBlockBatchMembers)]
	var gone []bool
	defer func() {
		// An error (including a short answer) proves no row clear.
		rest := o.lifted[len(batch):]
		for i, a := range batch {
			if err != nil || !gone[i] {
				rest = append(rest, a)
			}
		}
		if len(rest) < len(o.lifted) {
			o.liftedWait = retryBackoff{}
		} else {
			o.liftedWait.fail(monoNow(), defaultScheduleEvery, maxProbeWait)
		}
		o.lifted = rest
		if errors.Is(err, firewall.ErrBlockBatchState) {
			o.hold(err, false)
		}
		if o.liftedErr != err {
			o.liftedErr = err
			o.refreshStatus()
		}
		if len(o.lifted) > 0 {
			at := monoNow().Add(defaultScheduleEvery)
			if at.Before(o.liftedWait.at) {
				at = o.liftedWait.at
			}
			o.noteRetirementRetry(at)
		}
	}()
	gone, err = engine.LiftBlockActions(batch)
	if err == nil && len(gone) != len(batch) {
		err = fmt.Errorf("%d lift answers for %d lifted blocks", len(gone), len(batch))
	}
	if err != nil {
		return fmt.Errorf("lifting central blocks: %w", err)
	}
	return nil
}
