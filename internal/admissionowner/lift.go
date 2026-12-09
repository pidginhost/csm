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
	addr, _ := h.Target.Addr()
	return firewall.BlockAction{Action: string(h.Action), IP: addr.String()}
}

// A verified firewall row can still cover another generation after the ledger
// has lifted it. Only a different block can answer new work at that address.
func (o *Owner) checkLifted(check firewall.BlockCheck) firewall.BlockCheck {
	if check.Refusal == firewall.BlockRefusedExisting {
		for _, row := range o.lifted {
			if row.Action == check.Existing.ID {
				return firewall.BlockCheck{Refusal: firewall.BlockRefusedPending}
			}
		}
	}
	return check
}

// retireLifted removes one batch and returns its next monotonic wake.
// Other retirement work has independent faults and retry deadlines.
func (o *Owner) retireLifted() time.Time {
	if len(o.lifted) == 0 || !o.mayRetire() {
		return time.Time{}
	}
	now := monoNow()
	stateHeld := errors.Is(o.execHold, firewall.ErrBlockBatchState)
	if stateHeld && now.Before(o.probeAt) {
		return o.probeAt
	}
	if !o.liftedWait.due(now) {
		return o.liftedWait.at
	}
	engine := o.opts.Blocks()
	if engine == nil {
		return now.Add(defaultScheduleEvery)
	}
	batch := o.lifted[:min(len(o.lifted), firewall.MaxBlockBatchMembers)]
	var gone []bool
	var err error
	if stateHeld {
		// The engine rejects the lift until its pending safe state is durable.
		// No lifted row needs marking.
		_, err = engine.MarkBlockActionsUnverified(nil)
	}
	if err == nil {
		gone, err = engine.LiftBlockActions(batch)
		if err == nil && len(gone) != len(batch) {
			err = fmt.Errorf("%d lift answers for %d lifted blocks", len(gone), len(batch))
		}
	}
	if err != nil {
		err = fmt.Errorf("lifting central blocks: %w", err)
		if errors.Is(err, firewall.ErrBlockBatchState) {
			o.hold(err, false)
		}
	}
	if o.liftedErr != err {
		o.liftedErr = err
		o.refreshStatus()
	}
	// A failed or short answer proves no row clear. Put unresolved rows
	// behind the untried tail so one address cannot starve the next batch.
	rest := o.lifted[len(batch):]
	for i, row := range batch {
		if err != nil || !gone[i] {
			rest = append(rest, row)
		}
	}
	if len(rest) < len(o.lifted) {
		o.liftedWait = retryBackoff{}
	} else {
		o.liftedWait.fail(monoNow(), defaultScheduleEvery, maxProbeWait)
	}
	o.lifted = rest
	if len(rest) == 0 {
		o.lifted = nil
		return time.Time{}
	}
	at := monoNow().Add(defaultScheduleEvery)
	if errors.Is(o.execHold, firewall.ErrBlockBatchState) && o.probeAt.After(at) {
		at = o.probeAt
	}
	if o.liftedWait.at.After(at) {
		at = o.liftedWait.at
	}
	return at
}
