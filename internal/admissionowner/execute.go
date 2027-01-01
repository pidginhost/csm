package admissionowner

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/firewall"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/store"
)

// BlockEngine runs batches of timed full-address blocks. The firewall
// engine is one on every platform; only Linux runs them.
type BlockEngine interface {
	CheckBlockBatchEffects(members []firewall.BlockMember) ([]firewall.BlockCheck, error)
	// RetireBlockActions reports which unknown attempts left nothing in the
	// kernel and removes their own rows.
	RetireBlockActions(actions []firewall.BlockAction) ([]bool, error)
	// HeldBlockActions reports which verified blocks the kernel may still
	// hold, changing nothing.
	HeldBlockActions(actions []firewall.BlockAction) ([]bool, error)
	// LiftBlockActions removes named admission blocks before their expiry,
	// auditing each with reason, and reports which are gone.
	LiftBlockActions(actions []firewall.BlockAction, reason string) ([]bool, error)
	// BlockAdmissionSnapshot answers members' local checks and the
	// temporary occupancy without changing anything or giving any member
	// a slot.
	BlockAdmissionSnapshot(members []firewall.BlockMember, shadow []string) (firewall.BlockAdmission, error)
	ApplyBlockBatch(members []firewall.BlockMember) ([]firewall.BlockResult, error)
	// LeaseNow is the clock the engine turns expiries into kernel
	// timeouts against. A first attempt's expiry is set on it.
	LeaseNow() time.Time
	// MarkBlockActionsUnverified with no actions writes the safe state
	// again while a failed state write holds batches, and so releases it.
	MarkBlockActionsUnverified(actions []string) (int, error)
	ProbeBlockState() error
}

// errNoEngine holds execution while no firewall engine runs.
var errNoEngine = errors.New("the firewall engine is not running")

// Probe waits while execution is held (1 s doubling to 60 s).
const (
	firstProbeWait = time.Second
	maxProbeWait   = time.Minute
)

// batchEvery spaces batch starts (one a second at most).
const batchEvery = time.Second

// execPick is a block pick of the turn with its candidate.
type execPick struct {
	pick admission.Pick
	c    admission.Candidate
}

// A forecast counts each guard decision. A stamped range also needs a
// comparison step when the firewall can no longer contain its prefix.
func (p execPick) countWithhold(reason admission.Reason) bool {
	return reason.RangeGuard() || (p.c.Preview && p.c.Key.Kind == admission.KindBlockSubnet && reason == admission.ReasonUnsupportedContainment)
}

type pendingFinish struct {
	id          admission.ActionID
	disposition admission.Disposition
	rejected    bool
	refusal     firewall.BlockRefusal
	member      firewall.BlockMember
	// victim is what the batch did to the member's victim.
	victim admission.VictimOutcome
	// withheld ends a range the engine refused after its reservation for
	// what it would cut off, as its check would have ended it; account is
	// the customer a range withheld for standing would have cut off.
	withheld admission.Reason
	account  string
	// lead is how far the engine's lease clock ran ahead of admission
	// time when the member ran: its block ends that much earlier in
	// admission time.
	lead time.Duration
}

// refusalReasons are the admission reasons for the engine's refusals of a
// member before it is reserved: a full set or an unproven hold
// defers it; the rest end it without a charge. An existing effect ends
// linked to its block (endExisting). A refusal missing here (a duplicate
// address in the batch) leaves the pick queued for a later turn.
var refusalReasons = map[firewall.BlockRefusal]admission.Reason{
	firewall.BlockRefusedFull:        admission.ReasonSetFull,
	firewall.BlockRefusedPending:     admission.ReasonPendingRecovery,
	firewall.BlockRefusedInvalid:     admission.ReasonInvalid,
	firewall.BlockRefusedExpired:     admission.ReasonStale,
	firewall.BlockRefusedUnsupported: admission.ReasonUnsupportedContainment,
	firewall.BlockRefusedProtected:   admission.ReasonProtected,
	firewall.BlockRefusedAllowed:     admission.ReasonProtected,
}

// refusalReason is the admission reason for the engine's refusal of p's
// member, and the account of a range withheld for customer standing. The
// guard refuses a range that covers an address it protects or allows;
// blocking the range would cut that address off with the attack, so the
// range is collateral.
func (o *Owner) refusalReason(p execPick, refusal firewall.BlockRefusal) (reason admission.Reason, account string, known bool) {
	reason, known = refusalReasons[refusal]
	if known && reason == admission.ReasonProtected && p.c.Key.Kind == admission.KindBlockSubnet {
		// The engine checks its guard before reservation, where the ledger
		// would normally give a customer inside the range precedence.
		if o.opts.Standing != nil {
			if account, standing := o.opts.Standing(p.c.Key.Target); standing {
				return admission.ReasonCustomerStanding, account, true
			}
		}
		return admission.ReasonCollateral, "", true
	}
	return reason, "", known
}

// checkForReservation holds execution and returns nil if the live check
// could not answer every member. A forecast can run during a confirmation
// hold, so it cannot authorize a reservation.
func (o *Owner) checkForReservation(engine BlockEngine, members []firewall.BlockMember) []firewall.BlockCheck {
	answers, err := engine.CheckBlockBatchEffects(members)
	if err == nil && len(answers) != len(members) {
		err = fmt.Errorf("%d answers for %d members", len(answers), len(members))
		o.probeCheck = true
	}
	if err != nil {
		o.hold(fmt.Errorf("checking a block batch: %w", err), false)
		return nil
	}
	o.probeCheck = false
	return answers
}

// execute runs the turn's block picks as one batch (one batch
// start per turn, one in flight). The engine checks every member against
// one snapshot before anything is reserved; the members it accepts are
// reserved and charged, recorded as running with their intents, applied
// and finished by their own effect. Under an apply hold the batch is one
// member. Nothing runs again: a failure keeps its charge and the ledger
// retries it after its backoff, and an unknown outcome holds its address
// until recovery retires it.
func (o *Owner) execute(picks []execPick) error {
	if !o.mayExecute() {
		return nil
	}
	engine := o.opts.Blocks()
	if engine == nil {
		// The missing-engine wait must advance even when the clock cannot
		// support execution; otherwise every due turn spends a selection.
		o.ready(nil, true)
		if o.engineStarting() {
			return nil
		}
		return o.deferBlocks(picks, admission.ReasonEngineUnavailable)
	}
	// A degraded clock cannot bound a lease: the admission time stays at
	// its high-water mark while the wall clock is behind it or disagrees
	// with elapsed time. The engine encodes against its own lease clock.
	if o.degraded || !o.ready(engine, true) {
		return o.deferBlocks(picks, admission.ReasonEngineUnavailable)
	}
	// Picks before the next batch start stay queued as they are.
	if monoNow().Before(o.nextBatch) {
		return nil
	}
	// After a step back the engine's clock leads the wall clock: an expiry
	// set on the admission clock would lose that lead from its lifetime.
	lease := engine.LeaseNow()
	lead := lease.Sub(o.now)
	members, fallback, err := o.liveMembers(picks, lease)
	if err != nil {
		return err
	}
	// Legacy never asks the panel about a range.
	if o.policy.VerdictEnabled && picks[0].c.Key.Kind == admission.KindBlockIP {
		picks, members, err = o.gateVerdicts(engine, picks, members)
		if err != nil || len(picks) == 0 {
			return err
		}
	}
	// An apply probe already runs one member, so an isolated retry cannot
	// endanger its peers. Keep every pick for checks and refusal endings.
	if o.applyHold == nil {
		if i := o.isolatedIndex(picks); i >= 0 {
			picks, members = picks[i:i+1], members[i:i+1]
		}
	}
	answers := o.checkForReservation(engine, members)
	if answers == nil {
		return o.deferBlocks(picks, admission.ReasonEngineUnavailable)
	}
	if o.execHold != nil && o.applyHold == nil {
		o.release()
	}
	var run []int
	var stopped error
reservations:
	for i, p := range picks {
		refused, endErr := o.endRefused(&p, answers[i])
		if endErr != nil {
			stopped = endErr
			break
		}
		if refused {
			continue
		}
		// The range uses the ledger's slot budget. A successful member
		// check cannot recover a missing occupancy reading for this turn.
		if p.c.Key.Kind == admission.KindBlockSubnet && o.set == nil {
			if err = o.endPick(p, admission.ReasonEngineUnavailable); err != nil {
				stopped = err
				break
			}
			continue
		}
		// While an apply fault is unproven the probe is one member:
		// the other picks stay queued, uncharged, for the batch after it
		// applies. Refusals still end this turn.
		if o.applyHold != nil && len(run) > 0 {
			continue
		}
		normal, long := fallback[p.pick.ID]
		if !long {
			normal = members[i].ExpiresAt
		}
		a, granted, retryAt, reserveErr := o.reserveBlock(p, lease, members[i].ExpiresAt, normal)
		for !retryAt.IsZero() {
			// A subnet can cover the fallback without covering the grant.
			// The ledger has released its lock before this check.
			if stopped = o.setLifetime(&members[i], p, lease, retryAt); stopped != nil {
				break reservations
			}
			recheck := o.checkForReservation(engine, members[i:i+1])
			if recheck == nil {
				stopped = o.deferBlocks(picks[i:], admission.ReasonEngineUnavailable)
				if len(run) == 0 {
					return stopped
				}
				// Earlier reservations still need their outcomes.
				break reservations
			}
			check := recheck[0]
			if retryAt.Sub(engine.LeaseNow()) < time.Millisecond {
				check = firewall.BlockCheck{Refusal: firewall.BlockRefusedExpired}
			}
			if refused, err = o.endRefused(&p, check); err != nil {
				stopped = err
				break reservations
			}
			if refused {
				continue reservations
			}
			a, granted, retryAt, reserveErr = o.reserveBlock(p, lease, retryAt, normal)
		}
		if reserveErr != nil {
			if reason, refused := admission.ReasonOf(reserveErr); refused {
				if err = o.endCounted(p, reason, admission.CauseOf(reserveErr)); err != nil {
					stopped = err
					break
				}
				var w *admission.WithheldForCustomer
				if errors.As(reserveErr, &w) {
					o.noteWithhold(p.c, w.Account)
				}
				continue
			}
			if errors.Is(reserveErr, admission.ErrNotReady) || errors.Is(reserveErr, admission.ErrLaneIneligible) {
				continue
			}
			stopped = fmt.Errorf("reserving pick %s: %w", p.pick.ID, reserveErr)
			break
		}
		if !granted {
			stopped = fmt.Errorf("reserving pick %s: %w", p.pick.ID, admission.ErrTransitionConflict)
			break
		}
		// The reservation consumes the panel's answer for this attempt.
		delete(o.verdicts.ready, p.pick.ID)
		members[i].Action = string(a.Attempt.ID)
		run = append(run, i)
	}
	if len(run) == 0 {
		if o.execHold != nil && o.applyHold != nil {
			o.hold(o.execHold, true)
		}
		return stopped
	}
	ids := make([]admission.ActionID, len(run))
	batch := make([]firewall.BlockMember, len(run))
	for k, i := range run {
		ids[k], batch[k] = admission.ActionID(members[i].Action), members[i]
	}
	// A batch the ledger will not record as running dispatches nothing.
	intents, granted, executeErr := executeLedger(o.ledger, ids)
	// Keep the intent's victim even when execution was already recorded:
	// that outcome still finishes through the eviction path.
	victims := make(map[admission.ActionID]admission.Victim, len(intents))
	for _, in := range intents {
		victims[in.Action] = in.Victim
	}
	for k := range batch {
		if v := victims[ids[k]]; v != (admission.Victim{}) {
			addr, _ := v.Target.Addr()
			batch[k].Victim = firewall.BlockVictim{Action: string(v.Action), IP: addr.String(), ExpiresAt: v.ExpiresAt}
		}
	}
	if executeErr != nil || !granted {
		if o.execHold != nil && o.applyHold != nil {
			o.hold(o.execHold, true)
		}
		err = executeErr
		if executeErr == nil {
			return errors.Join(stopped, admission.ErrTransitionConflict, o.finishAll(batch, admission.DispositionUnknown, admission.VictimUnproven, lead))
		}
		failErr := o.finishAll(batch, admission.DispositionFailed, admission.VictimSpared, lead)
		if _, refused := admission.ReasonOf(err); refused {
			return errors.Join(stopped, failErr)
		}
		return errors.Join(fmt.Errorf("running a block batch: %w", err), stopped, failErr)
	}
	o.nextBatch = monoNow().Add(batchEvery)
	results, err := engine.ApplyBlockBatch(batch)
	o.observeBlockBatch(picks, run, results, err)
	if err == nil && len(results) != len(batch) {
		// Something may have run: no answer proves which members failed.
		o.hold(fmt.Errorf("applying a block batch: %d results for %d members", len(results), len(batch)), true)
		return errors.Join(stopped, o.finishAll(batch, admission.DispositionUnknown, admission.VictimUnproven, lead))
	}
	if err != nil {
		// An error means nothing was written or sent.
		// A confirmation window can begin after the member check. It
		// needs no apply proof and must preserve any earlier apply fault.
		applyFault := !errors.Is(err, firewall.ErrBlockBatchState) && !errors.Is(err, firewall.ErrConfirmPending) && !errors.Is(err, firewall.ErrBlockRules)
		o.hold(fmt.Errorf("applying a block batch: %w", err), applyFault)
		return errors.Join(stopped, o.finishAll(batch, admission.DispositionFailed, admission.VictimSpared, lead))
	}
	var stateErr, applyErr error
	var applied bool
	for k, r := range results {
		applied = applied || r.Effect == firewall.BlockApplied
		if errors.Is(r.Err, firewall.ErrBlockBatchState) {
			stateErr = r.Err
		} else if r.Err != nil && !errors.Is(r.Err, firewall.ErrBlockBatchRejected) {
			applyErr = r.Err
		}
		var refusal firewall.BlockRefusal
		var withheld admission.Reason
		var account string
		if r.Effect == firewall.BlockFailed {
			refusal = r.Refusal
			if reason, standing, _ := o.refusalReason(picks[run[k]], refusal); reason.RangeGuard() {
				withheld, account = reason, standing
			}
		}
		o.finishes = append(o.finishes, pendingFinish{
			id: ids[k], disposition: effectDisposition(r.Effect),
			rejected: r.Effect == firewall.BlockFailed && errors.Is(r.Err, firewall.ErrBlockBatchRejected),
			refusal:  refusal, withheld: withheld, account: account,
			member: batch[k], victim: victimOutcome(r), lead: lead,
		})
	}
	switch {
	case stateErr != nil:
		// Repair the state first, retaining any independent apply fault.
		if applyErr != nil {
			o.applyHold = applyErr
		}
		o.hold(stateErr, false)
	case applyErr != nil:
		o.hold(applyErr, true)
	case o.execHold != nil && o.applyHold != nil && !applied:
		o.hold(o.execHold, true)
	case o.execHold != nil && o.applyHold != nil:
		// Applying earlier reservations cannot prove a failed fallback check.
		o.release()
	}
	err = o.finishPending()
	// A failed retirement waits for the next turn.
	_ = o.retireEvicted()
	return errors.Join(stopped, err)
}

// victimOutcome is what r says the batch did to its member's victim, as
// the ledger records it; a member without a victim spared none.
func victimOutcome(r firewall.BlockResult) admission.VictimOutcome {
	switch r.Victim {
	case firewall.VictimRemoved:
		return admission.VictimRemoved
	case firewall.VictimUnproven:
		return admission.VictimUnproven
	}
	return admission.VictimSpared
}

// retireEvicted removes the rows of victims whose eviction is committed.
// Mark an admission victim's row before removing it so a reload between
// the calls cannot restore it; an import's row is never marked, since an
// unverified row without an action would never expire. Failed and held
// rows rotate behind the rest; startup is the durable cleanup path for
// admission victims. An import still enforced (a reload or restart
// restored its row) is a legacy block again and is forgotten. State faults
// use the existing execution hold and probe wait. A pass that clears no row
// backs the next one off; a row that leaves or arrives ends the wait.
func (o *Owner) retireEvicted() (err error) {
	if len(o.evicted) == 0 || !o.mayRetire() {
		return nil
	}
	if errors.Is(o.execHold, firewall.ErrBlockBatchState) && monoNow().Before(o.probeAt) {
		o.noteRetirementRetry(o.probeAt)
		return nil
	}
	if !o.evictedWait.due(monoNow()) {
		o.noteRetirementRetry(o.evictedWait.at)
		return nil
	}
	engine := o.opts.Blocks()
	if engine == nil {
		o.noteRetirementRetry(monoNow().Add(defaultScheduleEvery))
		return nil
	}
	batch := o.evicted[:min(len(o.evicted), firewall.MaxBlockBatchMembers)]
	var gone []bool
	defer func() {
		// An error (including a short answer) proves no row clear.
		rest := o.evicted[len(batch):]
		for i, a := range batch {
			if err != nil || (!gone[i] && !admission.ImportedVictim(admission.ActionID(a.Action))) {
				rest = append(rest, a)
			}
		}
		if len(rest) < len(o.evicted) {
			o.evictedWait = retryBackoff{}
		} else {
			o.evictedWait.fail(monoNow(), defaultScheduleEvery, maxProbeWait)
		}
		o.evicted = rest
		if errors.Is(err, firewall.ErrBlockBatchState) {
			o.hold(err, false)
		}
		// Unknown-attempt retirement owns retireErr. Keep these faults
		// separate so a healthy pass cannot clear the other pass's fault.
		if o.evictedErr != err {
			o.evictedErr = err
			o.refreshStatus()
		}
		if len(o.evicted) > 0 {
			at := monoNow().Add(defaultScheduleEvery)
			if at.Before(o.evictedWait.at) {
				at = o.evictedWait.at
			}
			o.noteRetirementRetry(at)
		}
	}()
	var ids []string
	for _, a := range batch {
		if !admission.ImportedVictim(admission.ActionID(a.Action)) {
			ids = append(ids, a.Action)
		}
	}
	// An import-only batch still needs the safe-state repair; otherwise
	// each retirement failure postpones the execution probe that repairs it.
	if len(ids) > 0 || errors.Is(o.execHold, firewall.ErrBlockBatchState) {
		if _, markErr := engine.MarkBlockActionsUnverified(ids); markErr != nil {
			return fmt.Errorf("marking evicted blocks: %w", markErr)
		}
	}
	gone, err = engine.RetireBlockActions(batch)
	if err == nil && len(gone) != len(batch) {
		err = fmt.Errorf("%d retirement answers for %d evicted blocks", len(gone), len(batch))
	}
	if err != nil {
		return fmt.Errorf("retiring evicted blocks: %w", err)
	}
	return nil
}

// queueEvicted adds a victim's row for retirement ahead of the rows
// already waiting, so the next pass tries it at once, whatever wait or
// backlog the rows before it built.
func (o *Owner) queueEvicted(a firewall.BlockAction) {
	o.evicted = slices.Insert(o.evicted, 0, a)
	o.evictedWait = retryBackoff{}
}

// memberOf builds p's next attempt and reports whether its episode
// already has a verified end.
func (o *Owner) memberOf(p execPick, lease time.Time) (firewall.BlockMember, bool, error) {
	next, err := admission.NewAttempt(p.pick.ID, p.c.Attempts+1)
	if err != nil {
		return firewall.BlockMember{}, false, fmt.Errorf("naming the attempt of pick %s: %w", p.pick.ID, err)
	}
	end := o.expiryOf(p.c, lease)
	expires, verified, err := o.capExpiry(p.c, lease, end)
	if err != nil {
		return firewall.BlockMember{}, false, fmt.Errorf("reading the episode of pick %s: %w", p.pick.ID, err)
	}
	a := blockAction(next.ID, p.c.Key.Target)
	m := firewall.BlockMember{Action: a.Action, IP: a.IP, Net: a.Net, Reason: "CSM auto-block: " + p.c.Check}
	if err = o.setLifetime(&m, p, lease, end); err != nil {
		return firewall.BlockMember{}, false, err
	}
	return capMember(m, expires), verified, nil
}

// A first attempt gets a fresh lease but only needs its lifetime from when
// it was requested. A retry already has an absolute end, even when customer
// standing shortens it. Never take queue time off that deadline.
func (o *Owner) setLifetime(m *firewall.BlockMember, p execPick, lease, end time.Time) error {
	m.ExpiresAt, m.Needed = end, end
	if p.c.Attempts > 0 {
		return nil
	}
	at, err := o.ledger.RequestedAt(p.c)
	if err != nil {
		return fmt.Errorf("dating the request of pick %s: %w", p.pick.ID, err)
	}
	queued := o.queuedLease[p.pick.ID]
	if !queued.admission.Equal(at) {
		queued = requestTime{admission: at, lease: lease.Add(-max(0, o.now.Sub(at)))}
		if o.queuedLease == nil {
			o.queuedLease = make(map[admission.CandidateID]requestTime)
		}
		o.queuedLease[p.pick.ID] = queued
	}
	m.Needed = end.Add(-max(0, lease.Sub(queued.lease)))
	return nil
}

// The lease clock's lead over admission can change during the wait.
type requestTime struct {
	admission, lease time.Time
}

// An episode boundary is already fixed. It can cut either deadline,
// without moving an earlier request forward or deducting its wait again.
func capMember(m firewall.BlockMember, until time.Time) firewall.BlockMember {
	m.ExpiresAt = until
	if m.Needed.After(until) {
		m.Needed = until
	}
	return m
}

// blockAction names the firewall row of action on target: an address's
// element or a range's row.
func blockAction(action admission.ActionID, target admission.Target) firewall.BlockAction {
	if addr, ok := target.Addr(); ok {
		return firewall.BlockAction{Action: string(action), IP: addr.String()}
	}
	return firewall.BlockAction{Action: string(action), Net: target.Prefix()}
}

// executesKind reports whether admission applies blocks of kind itself.
func executesKind(kind admission.Kind) bool {
	return kind == admission.KindBlockIP || kind == admission.KindBlockSubnet
}

// reserveBlock returns a shorter deadline for a new firewall check only
// when nothing was charged. A long grant can fall back to an incident's
// lifetime, which can itself exceed the ordinary lifetime for a customer.
func (o *Owner) reserveBlock(p execPick, lease, end, normal time.Time) (admission.AttemptRecord, bool, time.Time, error) {
	id, lane := p.pick.ID, p.pick.Lane
	var retryAt time.Time
	if end.After(normal) {
		_, a, granted, err := reserveLongLedger(o.ledger, id, lane, end)
		if longDeferred(err) {
			retryAt = normal
		}
		return a, granted, retryAt, err
	}
	if ttl := o.lease(); ttl > 0 && p.c.Key.Kind == admission.KindBlockIP {
		ordinary := lease.Add(ttl)
		if normal.After(ordinary) || p.c.Long {
			_, a, granted, err := o.ledger.ReserveExtended(id, lane, end, lease, ttl)
			if errors.Is(err, store.ErrCustomerExpiry) && end.After(ordinary) {
				retryAt = ordinary
			}
			return a, granted, retryAt, err
		}
	}
	_, a, granted, err := reserveLedger(o.ledger, id, lane, end)
	return a, granted, retryAt, err
}

// longDeferred reports whether a long reservation was refused without an
// ending: not ready, or a deferral such as the history budget the long mark
// needs. A deferral plain Reserve shares comes back from it unchanged.
func longDeferred(err error) bool {
	if errors.Is(err, admission.ErrNotReady) {
		return true
	}
	reason, refused := admission.ReasonOf(err)
	return refused && reason.Disposition() == admission.DispositionDeferred
}

// liveMembers plans the expiries the firewall must check. Only members
// that can use the full extension compete for a long grant. The fallback
// expiries belong to those grants alone.
func (o *Owner) liveMembers(picks []execPick, lease time.Time) ([]firewall.BlockMember, map[admission.CandidateID]time.Time, error) {
	members := make([]firewall.BlockMember, len(picks))
	longAt := lease.Add(admission.LongLifetime)
	var indices, waiting []int
	for i, p := range picks {
		m, _, err := o.memberOf(p, lease)
		if err != nil {
			return nil, nil, err
		}
		members[i] = m
		// Only an address earns the long lifetime.
		if !o.policy.Long.Enabled || p.c.Key.Kind != admission.KindBlockIP || p.c.Attempts != 0 || m.ExpiresAt.Sub(lease) < time.Millisecond || !m.ExpiresAt.Before(longAt) {
			continue
		}
		end, _, err := o.capExpiry(p.c, lease, longAt)
		if err != nil {
			return nil, nil, fmt.Errorf("reading the episode of pick %s: %w", p.pick.ID, err)
		}
		if !end.Equal(longAt) {
			continue
		}
		// A pick waiting for the panel cannot take a grant from one the
		// panel already cleared to run this turn.
		if o.policy.VerdictEnabled {
			answer, ok := o.readyVerdict(p.pick.ID, p.c, m.IP, m.Reason)
			if !ok || answer.Answer == answerAllow {
				waiting = append(waiting, i)
				continue
			}
		}
		indices = append(indices, i)
	}
	indices = append(indices, waiting...)
	if len(indices) == 0 {
		return members, nil, nil
	}
	eligible := make([]admission.Candidate, len(indices))
	for k, i := range indices {
		eligible[k] = picks[i].c
	}
	grants, err := longGrantsLedger(o.ledger, eligible)
	if err != nil {
		csmlog.Warn("admission long blocks unreadable; using normal lifetimes", "err", err)
		return members, nil, nil
	}
	fallback := make(map[admission.CandidateID]time.Time)
	for k, grant := range grants {
		if grant {
			i := indices[k]
			fallback[picks[i].pick.ID] = members[i].ExpiresAt
			if err = o.setLifetime(&members[i], picks[i], lease, longAt); err != nil {
				return nil, nil, err
			}
		}
	}
	return members, fallback, nil
}

// endRefused ends or defers a pick the engine refused before anything was
// reserved, without a charge, and reports whether it was refused. An
// existing effect ends linked to its block. A link the ledger refuses (no
// history budget for it, or no name) leaves the pick queued, deferred when
// the reason is a deferral; the next check tries again. A refusal the
// owner does not know (a repeated address) leaves the pick queued. Only a
// failed write is an error.
func (o *Owner) endRefused(p *execPick, check firewall.BlockCheck) (bool, error) {
	check = o.checkLifted(check)
	switch check.Refusal {
	case "":
		return false, o.clearEngineWait(p)
	case firewall.BlockRefusedPending:
		if err := o.endPick(*p, admission.ReasonPendingRecovery); err != nil {
			return true, err
		}
		if o.engineHeld == nil {
			o.engineHeld = map[admission.CandidateID]bool{}
		}
		o.engineHeld[p.pick.ID] = true
		return true, nil
	case firewall.BlockRefusedExisting:
		if err := o.endExisting(*p, linkOf(check.Existing)); err != nil {
			reason, refused := admission.ReasonOf(err)
			if !refused {
				return true, err
			}
			if reason.Disposition() == admission.DispositionDeferred {
				return true, o.endPick(*p, reason)
			}
			return true, o.clearEngineWait(p)
		} else if !o.forecasting() {
			o.observeBlockRefusal(p.c.Entry, check.Refusal)
		}
		return true, nil
	}
	reason, account, known := o.refusalReason(*p, check.Refusal)
	if !known {
		return true, o.clearEngineWait(p)
	}
	forecast := o.forecasting()
	if forecast && !p.countWithhold(reason) {
		return true, o.endPick(*p, reason)
	}
	err := o.endCounted(*p, reason, 0)
	if err == nil && !forecast {
		o.observeBlockRefusal(p.c.Entry, check.Refusal)
		if reason == admission.ReasonCustomerStanding {
			o.noteWithhold(p.c, account)
		}
	}
	return true, err
}

// A released pick can still wait for a verdict or another member's
// isolated retry. A later check of the same pick, including a shorter
// fallback this turn, must see the cleared reason too.
func (o *Owner) clearEngineWait(p *execPick) error {
	if p.c.Reason != admission.ReasonPendingRecovery {
		return nil
	}
	c, err := o.ledger.ClearEngineWait(p.pick.ID)
	if err != nil {
		return fmt.Errorf("clearing the recovery wait of pick %s: %w", p.pick.ID, err)
	}
	p.c = c
	delete(o.engineHeld, p.pick.ID)
	return nil
}

// gateVerdicts asks the panel about the turn's picks before anything is
// reserved and returns those ready to run: the picks with
// a default answer for this attempt. One read-only snapshot answers every
// pick's local checks without giving any pick a slot, so a pick waiting
// for its answer takes no room from a ready one. A refused or already
// enforced pick ends or waits as a batch check would have it, with no
// call; an allowed pick ends uncharged as verdict_allow, whatever the
// capacity; any other pick is asked about and stays queued until its
// answer arrives. Room is the ledger's: it scheduled the pick on a free
// slot or a victim it can claim, which a full set does not rule out. A
// failed write stops the turn.
func (o *Owner) gateVerdicts(engine BlockEngine, picks []execPick, members []firewall.BlockMember) ([]execPick, []firewall.BlockMember, error) {
	adm, err := engine.BlockAdmissionSnapshot(members, nil)
	if err == nil && !answersMatch(adm.Answers, members) {
		err = fmt.Errorf("%d answers for %d members", len(adm.Answers), len(members))
		o.probeCheck = true
	}
	if err != nil {
		o.hold(fmt.Errorf("checking a block batch: %w", err), false)
		return nil, nil, o.deferBlocks(picks, admission.ReasonEngineUnavailable)
	}
	o.probeCheck = false
	if o.execHold != nil && o.applyHold == nil {
		o.release()
	}
	var ready []execPick
	var readyMembers []firewall.BlockMember
	for i, p := range picks {
		refused, err := o.endRefused(&p, adm.Answers[i].BlockCheck)
		if err != nil {
			return nil, nil, err
		}
		if refused {
			continue
		}
		r, ok := o.readyVerdict(p.pick.ID, p.c, members[i].IP, members[i].Reason)
		switch {
		case ok && r.Answer == answerAllow:
			err = o.endAllowed(p, r)
		case ok:
			ready = append(ready, p)
			readyMembers = append(readyMembers, members[i])
		default:
			o.askVerdict(p.pick.ID, p.c, members[i].IP, members[i].Reason)
		}
		if err != nil {
			return nil, nil, err
		}
	}
	if len(ready) == 0 && o.execHold != nil && o.applyHold != nil {
		o.hold(o.execHold, true)
	}
	return ready, readyMembers, nil
}

// answersMatch reports whether a snapshot answered exactly members, in
// order.
func answersMatch(answers []firewall.BlockAnswer, members []firewall.BlockMember) bool {
	if len(answers) != len(members) {
		return false
	}
	for i, a := range answers {
		if a.Action != members[i].Action || a.IP != members[i].IP || a.Net != members[i].Net {
			return false
		}
	}
	return true
}

// endAllowed ends a pick the panel allowed: one verdict_allow refusal
// with no reservation, attempt or charge. It is counted and logged once,
// after the ending commits.
func (o *Owner) endAllowed(p execPick, r verdictResult) error {
	if _, err := terminateLedger(o.ledger, p.pick.ID, admission.ReasonVerdictAllow); err != nil {
		return fmt.Errorf("ending pick %s: %w", p.pick.ID, err)
	}
	delete(o.verdicts.ready, p.pick.ID)
	o.verdicts.tally.add(&o.verdicts.tally.endings)
	logVerdictAllow(p.pick.ID, p.c.Check, r)
	if !o.forecasting() {
		o.observeBlock(p.c.Entry, firewall.BlockOutcomeAllowed, nil)
	}
	return nil
}

// logVerdictAllow logs one committed allow; tests capture it. The panel's
// tenant and note arrive escaped and bounded, and never reach the ledger.
var logVerdictAllow = func(id admission.CandidateID, check string, r verdictResult) {
	csmlog.Info("verdict callback allowed an automatic block; not blocking",
		"candidate", string(id), "check", check, "ip", r.IP, "tenant", r.Tenant, "note", r.Note)
}

// ready reports whether automatic execution may run this turn.
// Without an engine it is held. While held, one probe runs per wait:
// state repair is followed by a read-only snapshot proof, including on an
// idle turn. Apply faults keep their wait through a successful snapshot
// and member check until an apply succeeds. A newly available engine can
// serve at once. When checking members next, keep the hold until that
// check succeeds too: a probe alone cannot reset a failing turn's wait.
func (o *Owner) ready(engine BlockEngine, checking bool) bool {
	if !o.mayExecute() {
		return false
	}
	if engine == nil {
		// Holding again once the wait has passed spaces the next selecting
		// turn of a missing engine, as a failed probe would.
		if !errors.Is(o.execHold, errNoEngine) || !monoNow().Before(o.probeAt) {
			o.hold(errNoEngine, false)
		}
		return false
	}
	switch {
	case o.execHold == nil:
		return true
	case errors.Is(o.execHold, errNoEngine):
		if o.applyHold == nil {
			o.release()
			return true
		}
		// A returning engine does not prove that an earlier apply fault
		// recovered. Let it probe now, retaining the one-member hold.
		o.execHold = o.applyHold
	case monoNow().Before(o.probeAt):
		return false
	case errors.Is(o.execHold, firewall.ErrBlockBatchState):
		if _, err := engine.MarkBlockActionsUnverified(nil); err != nil {
			o.hold(err, false)
			return false
		}
	}
	if err := engine.ProbeBlockState(); err != nil {
		o.hold(err, false)
		return false
	}
	if o.applyHold == nil && !o.probeCheck && !checking {
		o.release()
	} else {
		if o.applyHold != nil {
			o.execHold = o.applyHold
			o.publishExecutionHold()
		}
		o.probeAt = monoNow().Add(o.probeWait)
	}
	return true
}

// hold stops automatic execution for cause until a probe succeeds; each
// hold while already held doubles the wait for the next probe, up to a
// minute.
func (o *Owner) hold(cause error, apply bool) {
	switch {
	case o.execHold == nil:
		o.probeWait = firstProbeWait
	case o.probeWait < maxProbeWait:
		o.probeWait = min(2*o.probeWait, maxProbeWait)
	}
	if apply {
		o.applyHold = cause
	}
	o.execHold, o.probeAt = cause, monoNow().Add(o.probeWait)
	o.publishExecutionHold()
}

func (o *Owner) release() {
	o.execHold, o.probeAt, o.probeWait = nil, time.Time{}, 0
	o.applyHold, o.probeCheck = nil, false
	o.publishExecutionHold()
}

// publishExecutionHold preserves the age of the cached ledger sample.
func (o *Owner) publishExecutionHold() {
	previous := o.current.Load()
	snapshot, owner := *previous, *previous.Owner
	owner.ExecutionHeld, owner.ExecutionHeldBy = "", ""
	if cause := o.heldCause(); cause != nil {
		owner.ExecutionHeld, owner.ExecutionHeldBy = cause.Error(), o.heldBy()
	}
	owner.RetirementHeldBy = ""
	if snapshot.Ledger != nil && snapshot.Ledger.Unresolved.Unknown > 0 {
		owner.RetirementHeldBy = o.retirementHeldBy()
	}
	snapshot.Owner = &owner
	o.current.Store(&snapshot)
}

// isolatedIndex keeps a member the kernel rejected from failing healthy ones
// again: while a pick's last batch was rejected, the turn
// runs that pick alone and leaves the others queued for later turns.
// Only queued retries remain isolated; terminal, displaced and aged-out
// candidates leave the index at the next successful queue publication.
func (o *Owner) isolatedIndex(picks []execPick) int {
	for i, p := range picks {
		if _, ok := o.isolated[p.pick.ID]; ok {
			return i
		}
	}
	return -1
}

// Displacement and age-out can end a candidate without an execution
// result. Bound all per-pick state by the last published queue.
func (o *Owner) pruneQueueState(snap *admission.QueueSnapshot) {
	if len(o.isolated) == 0 && len(o.policyHeld) == 0 && len(o.engineHeld) == 0 && len(o.queuedLease) == 0 {
		return
	}
	live := make(map[admission.CandidateID]bool, len(snap.Items))
	for _, item := range snap.Items {
		live[admission.CandidateID(item.Key)] = true
	}
	for id, expires := range o.isolated {
		if !live[id] || !o.now.Before(expires) {
			delete(o.isolated, id)
		}
	}
	for id := range o.policyHeld {
		if !live[id] {
			delete(o.policyHeld, id)
		}
	}
	for id := range o.engineHeld {
		if !live[id] {
			delete(o.engineHeld, id)
		}
	}
	for id := range o.queuedLease {
		if !live[id] {
			delete(o.queuedLease, id)
		}
	}
}

// effectDisposition is the outcome the ledger records for an effect; one
// the owner does not know proves nothing.
func effectDisposition(e firewall.BlockEffect) admission.Disposition {
	switch e {
	case firewall.BlockApplied:
		return admission.DispositionApplied
	case firewall.BlockFailed:
		return admission.DispositionFailed
	}
	return admission.DispositionUnknown
}

// endExisting ends a pick before it is reserved because a proven block
// already enforces its effect, linked to that block.
func (o *Owner) endExisting(p execPick, link admission.EffectLink) error {
	if _, err := terminateExistingLedger(o.ledger, p.pick.ID, link); err != nil {
		return fmt.Errorf("ending pick %s: %w", p.pick.ID, err)
	}
	return nil
}

// linkOf is the ledger's link to the block the engine named.
func linkOf(b firewall.ExistingBlock) admission.EffectLink {
	return admission.EffectLink{Effect: b.ID, ExpiresAt: b.ExpiresAt}
}

// endPick defers or ends a pick before it is reserved.
func (o *Owner) endPick(p execPick, reason admission.Reason) error {
	var err error
	switch reason.Disposition() {
	case admission.DispositionDeferred:
		// Deferring again for the same reason changes nothing but still
		// commits; a long hold would pay that per pick every turn.
		if p.c.Reason == reason {
			return nil
		}
		_, err = o.ledger.Defer(p.pick.ID, reason)
		if err == nil && reason != admission.ReasonPendingRecovery {
			delete(o.engineHeld, p.pick.ID)
		}
	case admission.DispositionRefused, admission.DispositionWithheld, admission.DispositionDropped:
		_, err = terminateLedger(o.ledger, p.pick.ID, reason)
	default:
		err = fmt.Errorf("reason %s ends nothing", reason)
	}
	if err != nil {
		return fmt.Errorf("ending pick %s: %w", p.pick.ID, err)
	}
	return nil
}

// endCounted ends or defers p as endPick does and counts a terminal ending
// as refused in the hourly comparison, in the hour it ended. The count
// follows the write, so a failed ending counts nothing, and a deferral is
// not a refusal.
func (o *Owner) endCounted(p execPick, reason admission.Reason, cause admission.Cause) error {
	switch reason.Disposition() {
	case admission.DispositionRefused, admission.DispositionWithheld, admission.DispositionDropped:
	default:
		return o.endPick(p, reason)
	}
	ended, err := terminateLedger(o.ledger, p.pick.ID, reason)
	if err != nil {
		return fmt.Errorf("ending pick %s: %w", p.pick.ID, err)
	}
	c := p.c
	k := compareKey{entry: c.Entry, check: c.Check, kind: c.Key.Kind, decision: decisionRefused, reason: reason, cause: cause}
	if c.Preview && p.countWithhold(reason) {
		k.preview = o.withheldStep(p, ended, o.now, reason)
	} else {
		k.preview = o.candidateFlip(c)
	}
	o.compare.addLedgerDecisionAt(k, o.now)
	return nil
}

// withheldStep records the refused step of stamped preview p, ended as
// ended at at and withheld for reason, and returns the flip its refusal is
// counted under. An address step must name its flip. Without one, the
// unlabeled count explains the legacy block with its entry. A range is
// compared with its entry, and only a step explains it, so its step
// carries no flip.
func (o *Owner) withheldStep(p execPick, ended admission.Candidate, at time.Time, reason admission.Reason) string {
	step := o.previewStep(p, ended, at)
	step.Result, step.Error = decisionRefused, reason.String()
	if step.Preview != "" || p.c.Key.Kind == admission.KindBlockSubnet {
		o.compare.addStep(step)
	}
	return step.Preview
}

func (o *Owner) deferBlocks(picks []execPick, reason admission.Reason) error {
	for _, p := range picks {
		if err := o.endPick(p, reason); err != nil {
			return err
		}
	}
	return nil
}

func (o *Owner) finishAll(members []firewall.BlockMember, d admission.Disposition, v admission.VictimOutcome, lead time.Duration) error {
	for _, member := range members {
		o.finishes = append(o.finishes, pendingFinish{
			id: admission.ActionID(member.Action), disposition: d,
			member: member, victim: v, lead: lead,
		})
	}
	return o.finishPending()
}

// finish writes the same result on each retry, including the reason the
// firewall refused a protected member after reservation.
func (p pendingFinish) finish(l *store.AdmissionLedger) (admission.Candidate, admission.AttemptRecord, error) {
	switch {
	case p.withheld != 0:
		return l.FinishWithheld(p.id, p.withheld)
	case refusalReasons[p.refusal] == admission.ReasonProtected:
		return l.FinishProtected(p.id)
	}
	if p.member.Victim != (firewall.BlockVictim{}) {
		return finishEvictionLedger(l, p.id, p.disposition, p.victim, p.lead)
	}
	return finishLedger(l, p.id, p.disposition, p.lead)
}

// finishPending attempts every outstanding write even if another fails.
// Only writes retry; the engine is never called again for these attempts.
func (o *Owner) finishPending() error {
	var err error
	pending := o.finishes[:0]
	for _, outcome := range o.finishes {
		var c admission.Candidate
		var a admission.AttemptRecord
		var finishErr error
		linked := false
		evicting := outcome.member.Victim != (firewall.BlockVictim{})
		if evicting {
			// A link must not substitute for the intent's victim outcome.
			c, a, finishErr = outcome.finish(o.ledger)
		}
		if finishErr == nil && outcome.refusal == firewall.BlockRefusedExisting {
			// Finishing can retry long after the apply-time proof expires.
			// Only a fresh proof may end the pick as already covered. A
			// failed link leaves the eviction outcome intact; a member
			// without a victim records its plain failure below instead.
			link, proofErr := o.proveExisting(outcome.member)
			switch {
			case proofErr != nil:
				err = errors.Join(err, fmt.Errorf("checking existing effect for %s: %w", outcome.id, proofErr))
			case link != (admission.EffectLink{}):
				linkedC, linkedA, linkErr := finishExistingLedger(o.ledger, outcome.id, link)
				if linkErr != nil {
					// A refused link is expected when history has no room.
					if _, refused := admission.ReasonOf(linkErr); !refused {
						err = errors.Join(err, fmt.Errorf("ending %s as an existing effect: %w", outcome.id, linkErr))
					}
				} else {
					c, a = linkedC, linkedA
					linked = true
				}
			}
		}
		if !evicting && !linked {
			c, a, finishErr = outcome.finish(o.ledger)
		}
		if finishErr != nil {
			err = errors.Join(err, fmt.Errorf("finishing %s: %w", outcome.id, finishErr))
			// A damaged record, an attempt already ended another way or a
			// refused outcome cannot be written by retrying: the attempt
			// stays unresolved and holds its target until recovery.
			if _, refused := admission.ReasonOf(finishErr); !refused && !errors.Is(finishErr, admission.ErrCorruptRecord) && !errors.Is(finishErr, admission.ErrTransitionConflict) {
				pending = append(pending, outcome)
			}
			continue
		}
		// Only a verified eviction retires the victim's row; after an
		// unknown outcome the row stays until the victim's expiry.
		if evicting && !linked && outcome.victim == admission.VictimRemoved && a.State == admission.StateVerified {
			o.queueEvicted(firewall.BlockAction{Action: outcome.member.Victim.Action, IP: outcome.member.Victim.IP})
		}
		// Finish is idempotent. Retry a failed read before new work can
		// link to a released row whose removal we have not queued yet.
		// Retrying cannot read a damaged record: its members keep their
		// rows until they expire and status names the read.
		if c.Key.Kind == admission.KindBlockSubnet && a.State == admission.StateVerified {
			if readErr := o.queueReplaced(a.Attempt.ID); errors.Is(readErr, admission.ErrCorruptRecord) {
				o.replacedReadErr = readErr
				o.refreshStatus()
			} else if readErr != nil {
				err = errors.Join(err, readErr)
				pending = append(pending, outcome)
				continue
			}
		}
		if outcome.withheld != 0 {
			k := compareKey{entry: c.Entry, check: c.Check, kind: c.Key.Kind, decision: decisionRefused, reason: c.Reason}
			o.compare.addLedgerDecisionAt(k, a.Finished)
			if outcome.withheld == admission.ReasonCustomerStanding {
				o.noteWithhold(c, outcome.account)
			}
		}
		id := a.Attempt.Candidate
		if c.State == admission.StateUnknown {
			o.noteRetirement(o.retirementTime(a))
		}
		if c.State == admission.StateQueued && outcome.rejected {
			if o.isolated == nil {
				o.isolated = map[admission.CandidateID]time.Time{}
			}
			// Isolation lasts the block's lifetime in admission time.
			expires := c.ExpiresAt.Add(-max(outcome.lead, 0))
			if c.AgeOut.Before(expires) {
				expires = c.AgeOut
			}
			o.isolated[id] = expires
		} else {
			delete(o.isolated, id)
		}
	}
	o.finishes = pending
	return err
}

// proveExisting checks member again and links the block that now proves
// it is already enforced; zero when nothing does (the engine names a block
// only for an existing effect).
func (o *Owner) proveExisting(member firewall.BlockMember) (admission.EffectLink, error) {
	engine := o.opts.Blocks()
	if engine == nil {
		return admission.EffectLink{}, errNoEngine
	}
	answers, err := engine.CheckBlockBatchEffects([]firewall.BlockMember{member})
	if err != nil {
		return admission.EffectLink{}, err
	}
	if len(answers) != 1 {
		return admission.EffectLink{}, fmt.Errorf("%d answers for one existing effect", len(answers))
	}
	return linkOf(o.checkLifted(answers[0]).Existing), nil
}
