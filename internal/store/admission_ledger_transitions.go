package store

import (
	"errors"
	"net/netip"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

var _ admission.Ledger = (*AdmissionLedger)(nil)

func loadAttempt(tx *bolt.Tx, id admission.ActionID) (admission.AttemptRecord, error) {
	if _, err := admission.ParseActionID(string(id)); err != nil {
		return admission.AttemptRecord{}, err
	}
	raw, err := admissionRow(tx.Bucket([]byte(admissionAttemptsBucket)), []byte(id))
	if err != nil {
		return admission.AttemptRecord{}, err
	}
	if raw == nil {
		return admission.AttemptRecord{}, refusal(admission.ReasonInvalid, "attempt is not recorded")
	}
	a, err := admission.UnmarshalAttempt(raw)
	if err != nil {
		return admission.AttemptRecord{}, err
	}
	if a.Attempt.ID != id {
		return admission.AttemptRecord{}, admission.ErrCorruptRecord
	}
	return a, nil
}

func putAttempt(tx *bolt.Tx, a admission.AttemptRecord) error {
	data, err := a.MarshalBinary()
	if err != nil {
		return err
	}
	return tx.Bucket([]byte(admissionAttemptsBucket)).Put([]byte(a.Attempt.ID), data)
}

// Attempt loads an attempt record.
func (l *AdmissionLedger) Attempt(id admission.ActionID) (admission.AttemptRecord, error) {
	var a admission.AttemptRecord
	err := l.db.bolt.View(func(tx *bolt.Tx) error {
		var err error
		a, err = loadAttempt(tx, id)
		return err
	})
	return a, err
}

// modify applies fn to one candidate in a write transaction. fn reports
// whether it changed the record; only a change bumps Transitions. Queue
// bookkeeping fn changes commits with the candidate.
func (l *AdmissionLedger) modify(op string, id admission.CandidateID, fn func(q *queueTx, c *admission.Candidate) (bool, error)) (admission.Candidate, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out admission.Candidate
	err := l.update(op, func(tx *bolt.Tx) error {
		c, err := loadCandidate(tx, id)
		if err != nil {
			return err
		}
		if c.Attempts > 0 {
			if _, err = currentAttempt(tx, c); err != nil {
				return err
			}
		}
		q, err := l.openQueue(tx, l.now)
		if err != nil {
			return err
		}
		from := c.State
		changed, err := fn(q, &c)
		if err != nil {
			return err
		}
		out = c
		if !changed {
			return nil
		}
		if !admission.CanTransition(from, c.State) {
			return admission.ErrTransitionConflict
		}
		out.Transitions++
		if err = putCandidate(tx, out); err != nil {
			return err
		}
		return q.flush()
	})
	if err != nil {
		return admission.Candidate{}, err
	}
	return out, nil
}

// Defer records a changed deferral reason on a queued candidate. The same
// reason again is not a new transition, so polling never inflates counts.
func (l *AdmissionLedger) Defer(id admission.CandidateID, reason admission.Reason) (admission.Candidate, error) {
	if reason.Disposition() != admission.DispositionDeferred {
		return admission.Candidate{}, refusal(admission.ReasonInvalid, "reason is not a deferral")
	}
	return l.modify("defer", id, func(q *queueTx, c *admission.Candidate) (bool, error) {
		switch {
		case c.State.Terminal():
			return false, admission.ErrCandidateTerminal
		case c.State != admission.StateQueued:
			return false, admission.ErrTransitionConflict
		case c.Reason == reason:
			return false, nil
		}
		e, err := loadQueueEntry(q.tx, id)
		if err != nil {
			return false, err
		}
		return true, q.deferred(id, c, e, reason)
	})
}

// deferred records reason on queued candidate c, counts the deferral and
// raises its notice. The caller counts the transition and stores c.
func (q *queueTx) deferred(id admission.CandidateID, c *admission.Candidate, e admission.QueueEntry, reason admission.Reason) error {
	c.Reason = reason
	if err := q.count(admission.EventDeferred, reason, e.Tier); err != nil {
		return err
	}
	return q.gap(admission.GapDeferred, reason, 0, e, id, *c, c.Transitions+1)
}

var terminalFor = map[admission.Disposition]admission.State{
	admission.DispositionRefused:  admission.StateRefused,
	admission.DispositionWithheld: admission.StateWithheld,
	admission.DispositionDropped:  admission.StateDropped,
}

// Terminate ends a queued candidate as refused, withheld or dropped and
// releases its queue position. The same ending again is a no-op; a
// candidate that already ended otherwise refuses like every other call on
// an ended candidate, and an in-flight one is a conflict.
func (l *AdmissionLedger) Terminate(id admission.CandidateID, reason admission.Reason) (admission.Candidate, error) {
	d := reason.Disposition()
	state, ok := terminalFor[d]
	if !ok {
		return admission.Candidate{}, refusal(admission.ReasonInvalid, "reason does not end a candidate")
	}
	return l.modify("terminate", id, func(q *queueTx, c *admission.Candidate) (bool, error) {
		switch {
		case c.State == state && c.Reason == reason:
			return false, nil
		case c.State.Terminal():
			return false, admission.ErrCandidateTerminal
		case c.State != admission.StateQueued:
			return false, admission.ErrTransitionConflict
		}
		return true, q.terminate(id, c, state, reason, admission.EffectLink{})
	})
}

// TerminateExisting ends a queued candidate refused as an existing effect,
// linked to the block that enforces it. The same ending again
// is a no-op; any other ending refuses like every call on an ended
// candidate. An admitted candidate's history pays for the link.
func (l *AdmissionLedger) TerminateExisting(id admission.CandidateID, link admission.EffectLink) (admission.Candidate, error) {
	if link == (admission.EffectLink{}) {
		return admission.Candidate{}, refusal(admission.ReasonInvalid, "an existing effect needs the block that enforces it")
	}
	return l.modify("terminate", id, func(q *queueTx, c *admission.Candidate) (bool, error) {
		switch {
		case c.State == admission.StateRefused && c.Reason == admission.ReasonExistingEffect && c.Link.Effect == link.Effect && c.Link.ExpiresAt.Equal(link.ExpiresAt):
			return false, nil
		case c.State.Terminal():
			return false, admission.ErrCandidateTerminal
		case c.State != admission.StateQueued:
			return false, admission.ErrTransitionConflict
		}
		return true, q.terminate(id, c, admission.StateRefused, admission.ReasonExistingEffect, link)
	})
}

// terminate ends queued candidate c as reason, linked when link is set,
// and releases its queue position. The caller counts the transition.
func (q *queueTx) terminate(id admission.CandidateID, c *admission.Candidate, state admission.State, reason admission.Reason, link admission.EffectLink) error {
	e, err := loadQueueEntry(q.tx, id)
	if err != nil {
		return err
	}
	if err = q.trimQueueData(c); err != nil {
		return err
	}
	c.State, c.Disposition, c.Reason, c.NotBefore, c.Link = state, reason.Disposition(), reason, time.Time{}, link
	if link != (admission.EffectLink{}) {
		if c.Attempts > 0 {
			if err = q.chargeLink(id, *c); err != nil {
				return err
			}
		}
		// Older builds cannot read the linked record: refuse them the ledger.
		if err = raiseSchema(q.tx, admissionSchemaLinked); err != nil {
			return err
		}
	}
	if err = q.release(id, e, admission.EventEnded, reason); err != nil {
		return err
	}
	if err = q.gap(admission.GapEnded, reason, 0, e, id, *c, c.Transitions+1); err != nil {
		return err
	}
	return q.ended(id, *c)
}

// EndDryRun ends a queued candidate as a dry run: dry-run mode
// forecast it instead of running it. Nothing is reserved, charged or
// allocated; a retry keeps its failed attempts, their charges and the
// history they paid for, which ends. The ending counts one dry-run
// outcome and no queue event, raises no notice and writes no audit row,
// and the episode stays open to a later observation's next generation.
// The work must be ready as for a reservation: a retry waits out its
// backoff, a held target waits for recovery and stale work is refused.
// changed is false for the same ending again; any other ended candidate
// is terminal, and one in flight is a conflict.
func (l *AdmissionLedger) EndDryRun(id admission.CandidateID) (admission.Candidate, bool, error) {
	var changed bool
	c, err := l.modify("dry_run", id, func(q *queueTx, c *admission.Candidate) (bool, error) {
		switch {
		case c.State == admission.StateDryRun:
			return false, nil
		case c.State.Terminal():
			return false, admission.ErrCandidateTerminal
		case c.State != admission.StateQueued:
			return false, admission.ErrTransitionConflict
		}
		if _, err := l.clock(); err != nil {
			return false, err
		}
		if err := q.ready(*c); err != nil {
			return false, err
		}
		changed = true
		return true, q.endDryRun(id, c)
	})
	if err != nil {
		return admission.Candidate{}, false, err
	}
	return c, changed, nil
}

// SetStanding installs the customer standing lookup that reservations,
// observe previews and dry-run endings consult for block work, and the
// long-block rule for every address. nil turns both off.
func (l *AdmissionLedger) SetStanding(lookup admission.StandingLookup) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.standing = lookup
}

// SetCollateral installs the lookup that withholds a range covering what
// must never be blocked. It is asked wherever the standing lookup is,
// after it. nil turns the rule off.
func (l *AdmissionLedger) SetCollateral(lookup admission.CollateralLookup) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.collateral = lookup
}

// ready refuses queued candidate c as a reservation of it would before
// charging anything: during its retry backoff, once stale, as a netblock
// range its count no longer supports, when withheld for customer standing
// or as collateral, or while an unresolved attempt holds its target.
func (q *queueTx) ready(c admission.Candidate) error {
	switch {
	case !q.netblockSupported(c):
		return refusal(admission.ReasonDisabled, "the netblock rule no longer supports the range")
	case q.now.Before(c.NotBefore):
		return admission.ErrNotReady
	case !q.now.Before(c.AgeOut):
		return refusal(admission.ReasonStale, "candidate aged out of the queue")
	case c.Attempts > 0 && !q.now.Before(c.ExpiresAt):
		return refusal(admission.ReasonStale, "absolute expiry has passed")
	}
	if err := q.withholds(c, q.standing); err != nil {
		return err
	}
	held, err := q.heldTarget(c.Key.Target)
	if err != nil {
		return err
	}
	if held {
		return refusal(admission.ReasonPendingRecovery, "an unresolved attempt holds the target")
	}
	return nil
}

// customerWithheld refuses block work c when admission.CustomerWithhold
// withholds it. The refusal carries the account to the caller only; an
// ending records the reason alone.
func (q *queueTx) customerWithheld(c admission.Candidate, lookup admission.StandingLookup) error {
	if lookup == nil {
		return nil
	}
	account, withhold, err := admission.CustomerWithhold(c, lookup, func() ([]admission.Evidence, error) {
		roots, err := loadRoots(q.tx, q.reg, c.Roots)
		// A queued candidate's roots stay published: a missing one is damage.
		if errors.Is(err, admission.ErrEvidenceUnpublished) {
			return nil, admission.ErrCorruptRecord
		}
		return roots, err
	})
	if err != nil || !withhold {
		return err
	}
	return &admission.WithheldForCustomer{Account: account}
}

// collateralWithheld refuses range work c when admission.CollateralWithhold
// withholds it.
func (q *queueTx) collateralWithheld(c admission.Candidate) error {
	if q.collateral == nil {
		return nil
	}
	if what, withhold := admission.CollateralWithhold(c, q.collateral); withhold {
		return &admission.WithheldForCollateral{What: what}
	}
	return nil
}

// withholds refuses block work c that customer standing or collateral
// withholds. Standing is checked first, so a range with both is withheld
// for the customer. A reservation or a dry-run ending only decides here:
// the owner ends the refused candidate on the same goroutine that merges
// new roots in, so no root can merge between this decision and the
// ending. A schedule ends deferred work in its own transaction (withheld).
func (q *queueTx) withholds(c admission.Candidate, lookup admission.StandingLookup) error {
	if err := q.customerWithheld(c, lookup); err != nil {
		return err
	}
	return q.collateralWithheld(c)
}

// withheld ends queued work lc that customer standing or collateral
// withholds and reports true, so work a schedule would defer does not wait
// until it ages out. The handle reports the ended candidate with the
// withheld refusal, which names the account or what the range covers, as
// a reservation's does, so the owner can describe the ending without
// reading the ledger back. A root read error is returned.
func (q *queueTx) withheld(lc liveCandidate) (bool, error) {
	err := q.withholds(lc.c, q.standing)
	var w *admission.WithheldForCustomer
	var cw *admission.WithheldForCollateral
	if !errors.As(err, &w) && !errors.As(err, &cw) {
		return false, err
	}
	reason, _ := admission.ReasonOf(err)
	ended, endErr := q.end(lc, reason)
	if endErr != nil {
		return true, endErr
	}
	if q.refused != nil {
		*q.refused = append(*q.refused, refusedEnding{c: ended, err: err, at: q.now})
	}
	return true, nil
}

// endDryRun ends queued candidate c as a dry run and releases its queue
// position without a queue event: its one count is the dry-run outcome.
// The caller counts the transition.
func (q *queueTx) endDryRun(id admission.CandidateID, c *admission.Candidate) error {
	e, err := loadQueueEntry(q.tx, id)
	if err != nil {
		return err
	}
	if err = q.trimQueueData(c); err != nil {
		return err
	}
	c.State, c.Disposition, c.Reason, c.NotBefore = admission.StateDryRun, admission.DispositionDryRun, 0, time.Time{}
	if err = q.release(id, e, 0, 0); err != nil {
		return err
	}
	if err = q.outcomes.Add(admission.AttemptOutcome(admission.DispositionDryRun, e.Tier)); err != nil {
		return err
	}
	return q.ended(id, *c)
}

// Reserve admits the next attempt of a queued candidate on lane and reports
// true. The first reservation fixes the absolute expiry, which must be in
// the future; retries keep it and refuse once it has passed. Every attempt
// is charged to its lane, retries included, and the charge commits with the
// attempt, as does the history the candidate's details may keep. A
// candidate that is already reserved or executing returns its current
// attempt and false, so recovery reuses the attempt ID without being
// granted or charged anything.
func (l *AdmissionLedger) Reserve(id admission.CandidateID, lane admission.Lane, expiresAt time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
	return l.reserve(id, lane, blockLifetime{end: expiresAt})
}

type blockLifetime struct {
	end, ordinary time.Time
	ttl           time.Duration
	long          bool
}

// ErrCustomerExpiry asks the owner to check the ordinary expiry with the
// firewall before reserving. No attempt has been charged.
var ErrCustomerExpiry = errors.New("customer block exceeds the ordinary lifetime")

// ReserveExtended is Reserve for an address whose entry or previous attempt
// can outlast the ordinary block. Both deadlines use the engine's lease clock.
func (l *AdmissionLedger) ReserveExtended(id admission.CandidateID, lane admission.Lane, expiresAt, lease time.Time, ttl time.Duration) (admission.Candidate, admission.AttemptRecord, bool, error) {
	if ttl <= 0 {
		return admission.Candidate{}, admission.AttemptRecord{}, false, refusal(admission.ReasonInvalid, "ordinary lifetime must be positive")
	}
	return l.reserve(id, lane, blockLifetime{end: expiresAt, ordinary: lease.Add(ttl), ttl: ttl})
}

// ReserveLong is Reserve for a block granted the long lifetime. It is not
// ready unless the live policy makes this first block_ip attempt due
// and the known set has room under its long-block cap.
// A readback is as with Reserve.
func (l *AdmissionLedger) ReserveLong(id admission.CandidateID, lane admission.Lane, expiresAt time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
	return l.reserve(id, lane, blockLifetime{end: expiresAt, long: true})
}

func (l *AdmissionLedger) reserve(id admission.CandidateID, lane admission.Lane, lifetime blockLifetime) (admission.Candidate, admission.AttemptRecord, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, err := l.clock()
	if err != nil {
		return admission.Candidate{}, admission.AttemptRecord{}, false, err
	}
	var c admission.Candidate
	var a admission.AttemptRecord
	var granted bool
	var victim admission.EvictionVictim
	if err := l.update("reserve", func(tx *bolt.Tx) error {
		q, txErr := l.openQueue(tx, now)
		if txErr != nil {
			return txErr
		}
		if c, a, granted, txErr = l.reserveTx(q, id, lane, lifetime, true, &victim); txErr != nil {
			return txErr
		}
		return q.flush()
	}); err != nil {
		return admission.Candidate{}, admission.AttemptRecord{}, false, err
	}
	l.reserved = l.reserved || granted
	return c, a, granted, nil
}

// reserveTx reserves the next attempt of candidate id. With hold, a block
// a live ledger reserves holds its temporary set slot from now on; only a
// live owner executes, so no record predates the live start. victim
// receives the block whose slot the reservation takes, zero for a free
// slot; a readback finds none.
func (l *AdmissionLedger) reserveTx(q *queueTx, id admission.CandidateID, lane admission.Lane, lifetime blockLifetime, hold bool, victim *admission.EvictionVictim) (admission.Candidate, admission.AttemptRecord, bool, error) {
	tx, now := q.tx, q.now
	expiresAt, ordinary, long := lifetime.end, lifetime.ordinary, lifetime.long
	c, err := loadCandidate(tx, id)
	if err != nil {
		return c, admission.AttemptRecord{}, false, err
	}
	var current admission.AttemptRecord
	if c.Attempts > 0 {
		current, err = currentAttempt(tx, c)
		if err != nil {
			return c, admission.AttemptRecord{}, false, err
		}
	}
	switch {
	case c.State == admission.StateReserved || c.State == admission.StateExecuting:
		if (!expiresAt.IsZero() && !expiresAt.Equal(c.ExpiresAt)) || (lane != 0 && lane != current.Lane) {
			return c, admission.AttemptRecord{}, false, admission.ErrTransitionConflict
		}
		return c, current, false, nil
	case c.State.Terminal():
		return c, admission.AttemptRecord{}, false, admission.ErrCandidateTerminal
	case c.Preview && (hold || q.started):
		// Only a comparison before live start reserves a preview. That
		// attempt ends in this transaction and cannot reach execution.
		return c, admission.AttemptRecord{}, false, admission.ErrTransitionConflict
	case !q.netblockSupported(c) || (hold && c.Entry == admission.EntryNetblock && !q.netblock.Execute):
		return c, admission.AttemptRecord{}, false, refusal(admission.ReasonDisabled, "the netblock rule no longer allows the range")
	case now.Before(c.NotBefore):
		return c, admission.AttemptRecord{}, false, admission.ErrNotReady
	case !now.Before(c.AgeOut):
		return c, admission.AttemptRecord{}, false, refusal(admission.ReasonStale, "candidate aged out of the queue")
	case c.Attempts >= admission.MaxAttempts:
		return c, admission.AttemptRecord{}, false, admission.ErrCorruptRecord
	case c.Attempts > 0 && !now.Before(c.ExpiresAt):
		return c, admission.AttemptRecord{}, false, refusal(admission.ReasonStale, "absolute expiry has passed")
	}
	// Local evidence can warrant a block even for a customer. Use one
	// standing decision for both the evidence and the lifetime.
	lookup := q.standing
	var customer bool
	if hold && c.Key.Kind == admission.KindBlockIP && lookup != nil && (long || c.Long || !ordinary.IsZero()) {
		account, ok := lookup(c.Key.Target)
		customer = ok
		lookup = func(admission.Target) (string, bool) { return account, ok }
	}
	if err = q.withholds(c, lookup); err != nil {
		return c, admission.AttemptRecord{}, false, err
	}
	if long && (!hold || !q.started || !longDue(tx, c, now, q.long, lookup)) {
		return c, admission.AttemptRecord{}, false, admission.ErrNotReady
	}
	// A grant is not the only way to get a longer lease: queued incidents
	// and failed attempts retain their original deadlines across reloads.
	if customer {
		if ordinary.IsZero() {
			return c, admission.AttemptRecord{}, false, admission.ErrNotReady
		}
		if expiresAt.After(ordinary) || (expiresAt.IsZero() && c.ExpiresAt.After(ordinary)) {
			return c, admission.AttemptRecord{}, false, ErrCustomerExpiry
		}
		c.Long = false
	}
	held, holdErr := q.heldTarget(c.Key.Target)
	if holdErr != nil {
		return c, admission.AttemptRecord{}, false, holdErr
	}
	if held {
		return c, admission.AttemptRecord{}, false, refusal(admission.ReasonPendingRecovery, "an unresolved attempt holds the target")
	}
	// If standing disappeared during the firewall recheck, plan again
	// instead of treating the shorter retry as a conflicting transition.
	capped := !ordinary.IsZero() && expiresAt.Equal(ordinary) && (c.Attempts == 0 || expiresAt.Before(c.ExpiresAt))
	if capped && !customer {
		return c, admission.AttemptRecord{}, false, admission.ErrNotReady
	}
	if c.Attempts == 0 || capped {
		if !expiresAt.After(now) {
			return c, admission.AttemptRecord{}, false, refusal(admission.ReasonInvalid, "absolute expiry must be in the future")
		}
		c.ExpiresAt = expiresAt
	} else if !expiresAt.IsZero() && !expiresAt.Equal(c.ExpiresAt) {
		return c, admission.AttemptRecord{}, false, admission.ErrTransitionConflict
	}
	// Only the first long reservation competes for the cap. A proven
	// engine failure must not make the retry wait for a long slot.
	if hold && long {
		room, roomErr := longSlots(tx, q.set)
		if roomErr != nil {
			return c, admission.AttemptRecord{}, false, roomErr
		}
		if room <= 0 {
			return c, admission.AttemptRecord{}, false, admission.ErrNotReady
		}
	}
	// A queued candidate holds a queue position; one without an entry is
	// invisible to capacity and fairness.
	entry, err := loadQueueEntry(tx, id)
	if err != nil {
		return c, admission.AttemptRecord{}, false, err
	}
	if err = laneFits(q, liveCandidate{id: id, c: c, entry: entry}, lane); err != nil {
		return c, admission.AttemptRecord{}, false, err
	}
	// The slots are rechecked under the lock, before anything is charged:
	// a free slot of the lane's partition, or under pressure a victim the
	// block strictly outranks or, for fresh work, the equal-tier block
	// rotation gives it.
	if cost := c.Key.Kind.CeilingCost(); cost > 0 {
		slots, slotErr := q.slots()
		if slotErr != nil {
			return c, admission.AttemptRecord{}, false, slotErr
		}
		fresh, freshErr := q.fresh(c)
		if freshErr != nil {
			return c, admission.AttemptRecord{}, false, freshErr
		}
		setCost := uint32(admission.SetCost(c.Key.Kind)) // #nosec G115 -- a block holds one or two set elements.
		d := admission.SlotDemand{Tier: entry.Tier, Cost: setCost, Evicts: c.Key.Kind == admission.KindBlockIP && cost == 1, Reserved: entry.Direct || entry.Corroborated, Target: c.Key.Target,
			Scope: c.Scope.Key(), Fresh: fresh}
		var ok bool
		if *victim, ok = slots.Room(lane, d); !ok {
			return c, admission.AttemptRecord{}, false, refusal(admission.ReasonSetFull, "the temporary set has no free slot for the lane")
		}
	}
	next, err := admission.NewAttempt(id, c.Attempts+1)
	if err != nil {
		return c, admission.AttemptRecord{}, false, err
	}
	if tx.Bucket([]byte(admissionAttemptsBucket)).Get([]byte(next.ID)) != nil {
		return c, admission.AttemptRecord{}, false, admission.ErrCorruptRecord
	}
	if !admission.CanTransition(c.State, admission.StateReserved) {
		return c, admission.AttemptRecord{}, false, admission.ErrTransitionConflict
	}
	if cost := c.Key.Kind.CeilingCost(); cost > 0 {
		// Only a live executing reservation spends its source range's
		// share, as only it holds a slot.
		var rng netip.Prefix
		if hold && q.started {
			rng, _ = admission.ShareRange(c.Key.Kind, c.Key.Target)
		}
		if err = chargeTx(tx, now, next.ID, lane, cost, rng, q.netblock.Threshold); err != nil {
			return c, admission.AttemptRecord{}, false, err
		}
	}
	a := admission.AttemptRecord{Attempt: next, State: admission.StateReserved, ExpiresAt: c.ExpiresAt, Reserved: now, Lane: lane}
	if capped {
		c.CustomerLimits[c.Attempts] = lifetime.ttl
	}
	c.State, c.Attempts, c.Reason, c.NotBefore = admission.StateReserved, next.Seq, 0, time.Time{}
	c.RequestLease, c.RequestDelay = time.Time{}, 0
	c.Transitions++
	// The mark widens the stored candidate, so it is set before the
	// history charge pays for it.
	if long {
		c.Long = true
		if err = addFeature(tx, featureLongBlocks); err != nil {
			return c, admission.AttemptRecord{}, false, err
		}
	}
	if err = q.chargeHistory(id, c, lane); err != nil {
		return c, admission.AttemptRecord{}, false, err
	}
	// The reservation holds a slot for each row its attempt can write and
	// writes the first, its own.
	if err = q.adjustAuditSlots(admission.AuditStepsPerAttempt, 0); err != nil {
		return c, admission.AttemptRecord{}, false, err
	}
	written := c
	written.Transitions--
	if err = q.writeAuditRow(written, a, entry.Tier); err != nil {
		return c, admission.AttemptRecord{}, false, err
	}
	if err := putAttempt(tx, a); err != nil {
		return c, a, false, err
	}
	// Notice allocation must see this attempt's recovery hold.
	if err := putCandidate(tx, c); err != nil {
		return c, a, false, err
	}
	if hold && q.started && (c.Key.Kind == admission.KindBlockIP || c.Key.Kind == admission.KindBlockSubnet) {
		if err := q.holdSlot(c, a, entry, *victim); err != nil {
			return c, a, false, err
		}
		// A rotation means the set is too small for the attack.
		if *victim != (admission.EvictionVictim{}) && victim.Tier == entry.Tier {
			check, checkErr := noticeCheck(tx, c)
			if checkErr != nil {
				return c, a, false, checkErr
			}
			key := admission.NoticeKey{Kind: admission.NoticeCapacity, Reason: admission.ReasonSetFull, Check: check, Effect: c.Key.Kind.Effect()}
			if err := q.raise(key, id, c.Transitions); err != nil {
				return c, a, false, err
			}
		}
	}
	return c, a, true, nil
}

// currentAttempt proves the whole bounded predecessor chain and its link
// to the candidate. A readable row alone is not proof of admissible history.
func currentAttempt(tx *bolt.Tx, c admission.Candidate) (admission.AttemptRecord, error) {
	id, err := c.ID()
	if err != nil {
		return admission.AttemptRecord{}, admission.ErrCorruptRecord
	}
	var prev admission.AttemptRecord
	for seq := uint32(1); seq <= c.Attempts; seq++ {
		identity, err := admission.NewAttempt(id, seq)
		if err != nil {
			return admission.AttemptRecord{}, admission.ErrCorruptRecord
		}
		a, err := loadAttempt(tx, identity.ID)
		if err != nil || a.Attempt != identity || a.Reserved.Before(c.FirstQueued) || !a.Reserved.Before(c.AgeOut) {
			return admission.AttemptRecord{}, admission.ErrCorruptRecord
		}
		if seq > 1 && (prev.State != admission.StateFailed || a.Reserved.Before(prev.Finished.Add(admission.RetryBackoff(seq-1)))) {
			return admission.AttemptRecord{}, admission.ErrCorruptRecord
		}
		if seq > 1 && c.CustomerLimits[seq-1] != 0 {
			if !a.ExpiresAt.Before(prev.ExpiresAt) {
				return admission.AttemptRecord{}, admission.ErrCorruptRecord
			}
		} else if seq > 1 && !a.ExpiresAt.Equal(prev.ExpiresAt) {
			return admission.AttemptRecord{}, admission.ErrCorruptRecord
		}
		prev = a
	}
	valid := false
	switch c.State {
	case admission.StateQueued:
		valid = prev.State == admission.StateFailed && c.NotBefore.Equal(prev.Finished.Add(admission.RetryBackoff(c.Attempts)))
	case admission.StateRefused, admission.StateWithheld, admission.StateDropped, admission.StateDryRun:
		valid = prev.State == admission.StateFailed
	default:
		valid = prev.State == c.State && prev.Disposition == c.Disposition
	}
	if c.Attempts == 0 || !valid || !prev.ExpiresAt.Equal(c.ExpiresAt) {
		return admission.AttemptRecord{}, admission.ErrCorruptRecord
	}
	return prev, nil
}

// Historical outcomes can be acknowledged again, but only the current
// attempt may make a new transition.
func attemptAndCandidate(tx *bolt.Tx, id admission.ActionID) (admission.AttemptRecord, admission.Candidate, error) {
	a, err := loadAttempt(tx, id)
	if err != nil {
		return a, admission.Candidate{}, err
	}
	c, err := loadCandidate(tx, a.Attempt.Candidate)
	if err != nil {
		return a, c, err
	}
	if _, err := currentAttempt(tx, c); err != nil {
		return a, c, err
	}
	if a.Attempt.Seq > c.Attempts {
		return a, c, admission.ErrCorruptRecord
	}
	return a, c, nil
}

func (l *AdmissionLedger) finish(id admission.ActionID, d admission.Disposition, refusalReason admission.Reason, v admission.VictimOutcome, lead time.Duration) (admission.Candidate, admission.AttemptRecord, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	at, err := l.recordedClock()
	if err != nil {
		return admission.Candidate{}, admission.AttemptRecord{}, err
	}
	var outC admission.Candidate
	var outA admission.AttemptRecord
	err = l.updateWithNetblock("finish", func(tx *bolt.Tx, derive netblockDeriver) error {
		a, c, loadErr := attemptAndCandidate(tx, id)
		if loadErr != nil {
			return loadErr
		}
		q, loadErr := l.openQueue(tx, at)
		if loadErr != nil {
			return loadErr
		}
		from := c.State
		stepChanged, stepErr := q.finishAttempt(&a, &c, d, refusalReason, v, lead, l.elapsed)
		if stepErr != nil {
			return stepErr
		}
		outC, outA = c, a
		if !stepChanged {
			return nil
		}
		if !admission.CanTransition(from, c.State) {
			return admission.ErrTransitionConflict
		}
		c.Transitions++
		outC = c
		if putErr := putAttempt(tx, a); putErr != nil {
			return putErr
		}
		if putErr := putCandidate(tx, c); putErr != nil {
			return putErr
		}
		if deriveErr := derive(q, c.Roots); deriveErr != nil {
			return deriveErr
		}
		return q.flush()
	})
	if err != nil {
		return admission.Candidate{}, admission.AttemptRecord{}, err
	}
	if outA.State != admission.StateExecuting {
		delete(l.executed, id)
	}
	return outC, outA, nil
}

// Finish records the outcome of the candidate's current attempt. Applied and
// narrowed need a running attempt, and so does unknown: an attempt that never
// ran is known not to have applied, so it can only fail. A proven failure
// with attempts left returns the candidate to the queue after a backoff; an
// unknown outcome ends it without a retry. An ended candidate releases its
// queue position in the same transaction. A preview is recorded by Observe.
func (l *AdmissionLedger) Finish(id admission.ActionID, d admission.Disposition) (admission.Candidate, admission.AttemptRecord, error) {
	return l.FinishOnLease(id, d, 0)
}

// FinishOnLease is Finish for an attempt whose expiry was set on the
// engine's lease clock, lead ahead of admission time when it ran. A
// verified block's episode ends when its kernel element expires in
// admission time, its expiry less the lead; the block keeps
// its expiry. A lead at or below zero ends the episode at the expiry
// itself, never later.
func (l *AdmissionLedger) FinishOnLease(id admission.ActionID, d admission.Disposition, lead time.Duration) (admission.Candidate, admission.AttemptRecord, error) {
	return l.FinishEviction(id, d, admission.VictimRemoved, lead)
}

// FinishEviction is FinishOnLease with what the attempt did to the victim
// it claimed. Only a verified block's claim depends on it: a removal the
// applier proved evicts the victim and a victim it never removed returns
// to the pool. An unproven removal is an unknown outcome, never a verified
// one. A failure always returns the victim; an unknown outcome keeps it.
func (l *AdmissionLedger) FinishEviction(id admission.ActionID, d admission.Disposition, v admission.VictimOutcome, lead time.Duration) (admission.Candidate, admission.AttemptRecord, error) {
	switch d {
	case admission.DispositionApplied, admission.DispositionNarrowed, admission.DispositionFailed, admission.DispositionUnknown:
	default:
		return admission.Candidate{}, admission.AttemptRecord{}, refusal(admission.ReasonInvalid, "disposition is not an attempt outcome")
	}
	switch v {
	case admission.VictimRemoved, admission.VictimSpared:
	case admission.VictimUnproven:
		if d == admission.DispositionApplied || d == admission.DispositionNarrowed {
			return admission.Candidate{}, admission.AttemptRecord{}, refusal(admission.ReasonInvalid, "an unproven removal is an unknown outcome")
		}
	default:
		return admission.Candidate{}, admission.AttemptRecord{}, refusal(admission.ReasonInvalid, "no victim outcome")
	}
	return l.finish(id, d, 0, v, lead)
}

// FinishProtected records a failed attempt whose firewall recheck refused
// a protected address. It follows normal retry and charge accounting. If
// attempts are exhausted, its notice names the refusal that ended the work.
func (l *AdmissionLedger) FinishProtected(id admission.ActionID) (admission.Candidate, admission.AttemptRecord, error) {
	return l.finish(id, admission.DispositionFailed, admission.ReasonProtected, admission.VictimSpared, 0)
}

// FinishExisting records that the current attempt found its effect already
// enforced: the attempt fails, keeping its charge, and with
// attempts left the pick ends refused as an existing effect, linked to the
// block, in the same transaction, so it is never retried against that
// block. On the last attempt the pick fails as with Finish. The same
// ending again is a no-op; a historical attempt or a different terminal
// link is a conflict. Expiry equality compares instants, not locations.
func (l *AdmissionLedger) FinishExisting(id admission.ActionID, link admission.EffectLink) (admission.Candidate, admission.AttemptRecord, error) {
	if link == (admission.EffectLink{}) {
		return admission.Candidate{}, admission.AttemptRecord{}, refusal(admission.ReasonInvalid, "an existing effect needs the block that enforces it")
	}
	return l.finishEnding(id, admission.StateRefused, admission.ReasonExistingEffect, link)
}

// FinishWithheld records that the firewall's recheck refused the current
// attempt, a range, for what it would cut off with the attack: the attempt
// fails, keeping its reservation's charge. The candidate ends withheld in
// the same transaction, including on the last attempt. Replays are a no-op.
func (l *AdmissionLedger) FinishWithheld(id admission.ActionID, reason admission.Reason) (admission.Candidate, admission.AttemptRecord, error) {
	if !reason.RangeGuard() {
		return admission.Candidate{}, admission.AttemptRecord{}, refusal(admission.ReasonInvalid, "reason does not withhold a protected range")
	}
	return l.finishEnding(id, admission.StateWithheld, reason, admission.EffectLink{})
}

// finishEnding records the failed attempt and its candidate's terminal
// decision atomically. An exhausted existing-effect attempt keeps its
// ordinary failure. A protected range always ends withheld.
func (l *AdmissionLedger) finishEnding(id admission.ActionID, state admission.State, reason admission.Reason, link admission.EffectLink) (admission.Candidate, admission.AttemptRecord, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, err := l.recordedClock()
	if err != nil {
		return admission.Candidate{}, admission.AttemptRecord{}, err
	}
	var outC admission.Candidate
	var outA admission.AttemptRecord
	err = l.update("finish", func(tx *bolt.Tx) error {
		a, c, loadErr := attemptAndCandidate(tx, id)
		if loadErr != nil {
			return loadErr
		}
		if state == admission.StateWithheld && c.Key.Kind != admission.KindBlockSubnet {
			return refusal(admission.ReasonInvalid, "a range guard requires a subnet block")
		}
		// A delayed result must not end a later retry of this candidate.
		if a.Attempt.Seq != c.Attempts {
			return admission.ErrTransitionConflict
		}
		if c.State.Terminal() && (c.State != admission.StateFailed || state == admission.StateWithheld) &&
			(c.State != state || c.Reason != reason ||
				c.Link.Effect != link.Effect || !c.Link.ExpiresAt.Equal(link.ExpiresAt)) {
			return admission.ErrCandidateTerminal
		}
		q, loadErr := l.openQueue(tx, now)
		if loadErr != nil {
			return loadErr
		}
		from := c.State
		var guard admission.Reason
		if state == admission.StateWithheld {
			guard = reason
		}
		changed, stepErr := q.finishAttempt(&a, &c, admission.DispositionFailed, guard, admission.VictimSpared, 0, l.elapsed)
		if stepErr != nil {
			return stepErr
		}
		if changed {
			if !admission.CanTransition(from, c.State) {
				return admission.ErrTransitionConflict
			}
			c.Transitions++
			// The ending below reads the finished attempt.
			if putErr := putAttempt(tx, a); putErr != nil {
				return putErr
			}
		}
		if c.State == admission.StateQueued {
			if stepErr = q.terminate(a.Attempt.Candidate, &c, state, reason, link); stepErr != nil {
				return stepErr
			}
			c.Transitions++
			changed = true
		}
		outC, outA = c, a
		if !changed {
			return nil
		}
		if putErr := putCandidate(tx, c); putErr != nil {
			return putErr
		}
		return q.flush()
	})
	if err != nil {
		return admission.Candidate{}, admission.AttemptRecord{}, err
	}
	delete(l.executed, id)
	return outC, outA, nil
}

// Settle ends every attempt a previous process left outstanding, in one
// transaction. A reserved attempt has no intent, so it dispatched nothing:
// it fails, keeping its charge, and its candidate retries after the
// backoff while attempts remain. A running attempt may have applied its
// effect: it ends unknown and keeps its intent. Nothing is dispatched
// again. Called after this handle reserved anything, it would end that
// work too, so it refuses: the owner settles once, before its first
// reservation.
func (l *AdmissionLedger) Settle() (failed, unknown int, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.reserved {
		return 0, 0, admission.ErrTransitionConflict
	}
	err = l.update("settle", func(tx *bolt.Tx) error {
		failed, unknown = 0, 0
		var outstanding []admission.ActionID
		if walkErr := tx.Bucket([]byte(admissionAttemptsBucket)).ForEach(func(_, v []byte) error {
			a, decodeErr := admission.UnmarshalAttempt(v)
			if decodeErr == nil && (a.State == admission.StateReserved || a.State == admission.StateExecuting) {
				outstanding = append(outstanding, a.Attempt.ID)
			}
			return decodeErr
		}); walkErr != nil {
			return walkErr
		}
		// A new ledger has neither attempts nor a stored clock yet.
		if len(outstanding) == 0 {
			return nil
		}
		now, txErr := l.recordedClock()
		if txErr != nil {
			return txErr
		}
		q, txErr := l.openQueue(tx, now)
		if txErr != nil {
			return txErr
		}
		for _, id := range outstanding {
			a, c, loadErr := attemptAndCandidate(tx, id)
			if loadErr != nil {
				return loadErr
			}
			d := admission.DispositionFailed
			if a.State == admission.StateExecuting {
				d = admission.DispositionUnknown
				unknown++
			} else {
				failed++
			}
			if _, txErr = q.finishAttempt(&a, &c, d, 0, admission.VictimSpared, 0, l.elapsed); txErr != nil {
				return txErr
			}
			c.Transitions++
			if txErr = putAttempt(tx, a); txErr != nil {
				return txErr
			}
			if txErr = putCandidate(tx, c); txErr != nil {
				return txErr
			}
		}
		return q.flush()
	})
	if err != nil {
		return 0, 0, err
	}
	clear(l.executed)
	return failed, unknown, nil
}

// Observe reserves the next attempt of a queued candidate on lane as
// Reserve does, charge and history included, and ends it in the same
// transaction as an observe preview: the attempt never runs, applies
// nothing and ends no episode. One transaction leaves no reserved preview
// behind a crash. A candidate already reserved or running is a readback,
// as with Reserve: nothing is granted or changed.
func (l *AdmissionLedger) Observe(id admission.CandidateID, lane admission.Lane, expiresAt time.Time) (admission.Candidate, admission.AttemptRecord, bool, error) {
	c, a, granted, _, err := l.ObserveVictim(id, lane, expiresAt)
	return c, a, granted, err
}

// ObserveVictim is Observe that also reports the block whose slot the
// preview took: a strictly lower-tier block, or on a live ledger an
// equal-tier block rotation gives it; zero for a free slot or a readback.
// The preview claims nothing, so later previews may name the same block.
func (l *AdmissionLedger) ObserveVictim(id admission.CandidateID, lane admission.Lane, expiresAt time.Time) (admission.Candidate, admission.AttemptRecord, bool, admission.EvictionVictim, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, err := l.clock()
	if err != nil {
		return admission.Candidate{}, admission.AttemptRecord{}, false, admission.EvictionVictim{}, err
	}
	var c admission.Candidate
	var a admission.AttemptRecord
	var granted bool
	var victim admission.EvictionVictim
	if err := l.update("observe", func(tx *bolt.Tx) error {
		q, txErr := l.openQueue(tx, now)
		if txErr != nil {
			return txErr
		}
		if c, a, granted, txErr = l.reserveTx(q, id, lane, blockLifetime{end: expiresAt}, false, &victim); txErr != nil || !granted {
			return txErr
		}
		from := c.State
		if _, txErr = q.finishAttempt(&a, &c, admission.DispositionObserve, 0, admission.VictimSpared, 0, l.elapsed); txErr != nil {
			return txErr
		}
		if !admission.CanTransition(from, c.State) {
			return admission.ErrTransitionConflict
		}
		c.Transitions++
		if txErr = putAttempt(tx, a); txErr != nil {
			return txErr
		}
		if txErr = putCandidate(tx, c); txErr != nil {
			return txErr
		}
		return q.flush()
	}); err != nil {
		return admission.Candidate{}, admission.AttemptRecord{}, false, admission.EvictionVictim{}, err
	}
	return c, a, granted, victim, nil
}

// finishAttempt records outcome d of the candidate's current attempt a and
// reports whether it changed anything. The caller counts the transition
// and stores both records.
func (q *queueTx) finishAttempt(a *admission.AttemptRecord, c *admission.Candidate, d admission.Disposition, refusalReason admission.Reason, v admission.VictimOutcome, lead, elapsed time.Duration) (bool, error) {
	var state admission.State
	switch d {
	case admission.DispositionApplied, admission.DispositionNarrowed:
		state = admission.StateVerified
	case admission.DispositionFailed:
		state = admission.StateFailed
	case admission.DispositionUnknown:
		state = admission.StateUnknown
	case admission.DispositionObserve:
		state = admission.StateObserved
	}
	// An unknown readback still needs its recovery intent until retirement.
	if d == admission.DispositionUnknown && unsettled(*a) {
		if _, found, err := loadIntent(q.tx, a.Attempt.ID); err != nil || !found {
			return false, admission.ErrCorruptRecord
		}
	}
	if a.State.Terminal() {
		if a.Disposition == d {
			return false, nil
		}
		return false, admission.ErrTransitionConflict
	}
	e, err := loadQueueEntry(q.tx, a.Attempt.Candidate)
	if err != nil {
		return false, err
	}
	// The candidate moves in step with its current attempt, so the
	// lifecycle table decides which outcomes a reserved attempt allows.
	from := c.State
	if state != admission.StateUnknown {
		if err = q.endSweptClaim(*a, state == admission.StateVerified, v); err != nil {
			return false, err
		}
	}
	// An attempt that never ran returns the slot of its execution row. One
	// that ran keeps its intent only while its outcome is unknown.
	var unused uint64
	if a.State == admission.StateReserved {
		unused = 1
	} else if d != admission.DispositionUnknown {
		if err = q.deleteIntent(a.Attempt.ID); err != nil {
			return false, err
		}
	}
	a.State, a.Disposition, a.Finished = state, d, q.now
	// A verified block keeps its slot until its expiry, and so does an
	// unknown one, which may hold it; any other outcome gives it back.
	verifiedEnd := a.ExpiresAt.Add(-max(lead, 0))
	switch state {
	case admission.StateVerified:
		err = q.markApplied(*a, *c, v, elapsed, verifiedEnd)
	case admission.StateUnknown:
	default:
		err = q.releaseSlot(*a)
	}
	if err != nil {
		return false, err
	}
	if err = q.outcomes.Add(admission.AttemptOutcome(d, e.Tier)); err != nil {
		return false, err
	}
	switch {
	// A range guard ends the candidate through terminate in this transaction.
	// Even on the last attempt, this intermediate queue state is never stored.
	case refusalReason.RangeGuard():
		c.State = admission.StateQueued
	case d == admission.DispositionFailed && c.Attempts < admission.MaxAttempts:
		c.State, c.NotBefore = admission.StateQueued, q.now.Add(admission.RetryBackoff(c.Attempts))
	default:
		c.State, c.Disposition = state, d
	}
	// A row cannot record an outcome its attempt never reached, so the
	// table is asked before the row is written.
	if !admission.CanTransition(from, c.State) {
		return false, admission.ErrTransitionConflict
	}
	// The row goes first: the ending below writes retirement keys
	// only when no row of the candidate is pending.
	if err = q.writeAuditRow(*c, *a, e.Tier); err != nil {
		return false, err
	}
	// An unknown outcome holds the slot of the row that will retire it.
	var retirement uint64
	if d == admission.DispositionUnknown {
		retirement = 1
	}
	if err = q.adjustAuditSlots(retirement, unused); err != nil {
		return false, err
	}
	if c.State == admission.StateQueued {
		if !refusalReason.RangeGuard() {
			q.noteDeadlines(*c, e)
		}
		return true, nil
	}
	if err = q.release(a.Attempt.Candidate, e, 0, 0); err != nil {
		return false, err
	}
	// Pin the ending before allocating its notice: release removed
	// the outstanding hold, and the notice cannot spend those bytes.
	if err = q.ended(a.Attempt.Candidate, *c); err != nil {
		return false, err
	}
	switch {
	case c.State == admission.StateVerified:
		// The block ran at its Execute reading. Without one, finishing
		// uses the last committed reading, even if the ceiling is now
		// unreadable and new work has stopped.
		clock := admission.EpisodeClock{Now: q.now, Elapsed: elapsed}
		if ran, ok := q.executed[a.Attempt.ID]; ok {
			clock = ran
		}
		if err = q.closeEpisode(*c, verifiedEnd, clock); err != nil {
			return false, err
		}
		err = q.raise(admission.NoticeKey{Kind: admission.NoticeAppliedSummary}, a.Attempt.Candidate, c.Transitions+1)
		if err == nil {
			err = q.partial(d, *c, a.Attempt.Candidate, c.Transitions+1)
		}
	case refusalReason != 0:
		err = q.gap(admission.GapEnded, refusalReason, 0, e, a.Attempt.Candidate, *c, c.Transitions+1)
	default:
		// A preview is intentional non-enforcement: it raises no gap.
		err = q.gap(admission.GapOutcome, 0, d, e, a.Attempt.Candidate, *c, c.Transitions+1)
	}
	return true, err
}
