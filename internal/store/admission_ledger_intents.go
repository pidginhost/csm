package store

import (
	"bytes"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// upgradeLedgerToSchemaSeven adds the intent bucket to a schema 6 ledger
// inside the opening transaction. An attempt that ran without an outcome,
// or ended unknown, gets the intent its execution would have recorded, as a
// batch of its own: no effect it may have applied goes unrecorded. Each
// unknown outcome then holds what it holds under schema 7: its intent in
// the recovery reserve and the slot of the row that will retire it; opening
// proves the result. This upgrade completes the chain and records the
// schema.
func upgradeLedgerToSchemaSeven(tx *bolt.Tx) error {
	if _, err := tx.CreateBucket([]byte(admissionIntentsBucket)); err != nil {
		return err
	}
	s, loadErr := loadStorageState(tx)
	if loadErr != nil {
		return loadErr
	}
	if loadErr = tx.Bucket([]byte(admissionAttemptsBucket)).ForEach(func(_, v []byte) error {
		a, err := admission.UnmarshalAttempt(v)
		if err != nil {
			return err
		}
		if a.State != admission.StateExecuting && a.State != admission.StateUnknown {
			return nil
		}
		if a.State == admission.StateUnknown {
			if s, err = s.HoldIntent(); err != nil {
				return err
			}
			if s, err = s.HoldAudit(1); err != nil {
				return err
			}
		}
		c, err := loadCandidate(tx, a.Attempt.Candidate)
		if err != nil {
			return corruptRecord(err)
		}
		batch, err := admission.NewBatchID([]admission.ActionID{a.Attempt.ID})
		if err != nil {
			return err
		}
		return putIntent(tx, admission.Intent{Action: a.Attempt.ID, Batch: batch, Kind: c.Key.Kind, Target: c.Key.Target, ExpiresAt: a.ExpiresAt})
	}); loadErr != nil {
		return loadErr
	}
	if loadErr = putStorageState(tx, s); loadErr != nil {
		return loadErr
	}
	return tx.Bucket([]byte(admissionMetaBucket)).Put(admissionSchemaKey, []byte{admissionSchemaVersion})
}

func loadIntent(tx *bolt.Tx, id admission.ActionID) (admission.Intent, bool, error) {
	b := tx.Bucket([]byte(admissionIntentsBucket))
	if b == nil {
		return admission.Intent{}, false, admission.ErrCorruptRecord
	}
	raw := b.Get([]byte(id))
	if raw == nil {
		return admission.Intent{}, false, nil
	}
	in, err := admission.UnmarshalIntent(raw)
	if err != nil {
		return in, true, err
	}
	if in.Action != id {
		return in, true, admission.ErrCorruptRecord
	}
	return in, true, nil
}

func putIntent(tx *bolt.Tx, in admission.Intent) error {
	data, err := in.MarshalBinary()
	if err != nil {
		return err
	}
	if in.Kind == admission.KindBlockSubnet {
		if err = addFeature(tx, featureRanges); err != nil {
			return err
		}
	}
	return tx.Bucket([]byte(admissionIntentsBucket)).Put([]byte(in.Action), data)
}

// deleteIntent removes the intent of an attempt whose outcome is settled.
// An attempt that ran always has one.
func deleteIntent(tx *bolt.Tx, id admission.ActionID) error {
	_, err := removeIntent(tx, id)
	return err
}

func removeIntent(tx *bolt.Tx, id admission.ActionID) (admission.Intent, error) {
	in, found, err := loadIntent(tx, id)
	if err != nil {
		return in, corruptRecord(err)
	}
	if !found {
		return in, admission.ErrCorruptRecord
	}
	return in, tx.Bucket([]byte(admissionIntentsBucket)).Delete([]byte(id))
}

// putIntent and deleteIntent on a transaction of the ledger's handle also
// record the change to the recovery hold, published when it commits.
func (q *queueTx) putIntent(in admission.Intent) error {
	if err := putIntent(q.tx, in); err != nil {
		return err
	}
	q.heldDelta[in.Target.Key()]++
	return nil
}

func (q *queueTx) deleteIntent(id admission.ActionID) error {
	in, err := removeIntent(q.tx, id)
	if err != nil {
		return err
	}
	q.heldDelta[in.Target.Key()]--
	return nil
}

// unsettled reports whether attempt a's outcome is unresolved: it runs, or
// it ended unknown and recovery has not retired it.
func unsettled(a admission.AttemptRecord) bool {
	return a.State == admission.StateExecuting || (a.State == admission.StateUnknown && !a.Retired)
}

// proveIntents checks every intent at open: it decodes under its own
// action, belongs to the current attempt of a stored candidate whose
// outcome is unresolved, and names that candidate's kind and target and the
// attempt's expiry. Every unresolved attempt has its intent. It returns the
// recovery hold those intents make.
func proveIntents(tx *bolt.Tx) (map[string]int, error) {
	rows := map[admission.ActionID]bool{}
	held := map[string]int{}
	if err := tx.Bucket([]byte(admissionIntentsBucket)).ForEach(func(k, _ []byte) error {
		id, err := admission.ParseActionID(string(k))
		if err != nil {
			return admission.ErrCorruptRecord
		}
		in, _, err := loadIntent(tx, id)
		if err != nil {
			return err
		}
		a, c, err := attemptAndCandidate(tx, id)
		if err != nil {
			return corruptRecord(err)
		}
		if !unsettled(a) || in.Kind != c.Key.Kind || in.Target != c.Key.Target || !in.ExpiresAt.Equal(a.ExpiresAt) {
			return admission.ErrCorruptRecord
		}
		if err := proveIntentVictim(tx, a, in); err != nil {
			return err
		}
		rows[id] = true
		held[in.Target.Key()]++
		return nil
	}); err != nil {
		return nil, err
	}
	return held, tx.Bucket([]byte(admissionAttemptsBucket)).ForEach(func(_, v []byte) error {
		a, err := admission.UnmarshalAttempt(v)
		if err != nil {
			return err
		}
		if unsettled(a) && !rows[a.Attempt.ID] {
			return admission.ErrCorruptRecord
		}
		return nil
	})
}

// ExecuteBatch marks the reserved attempts of one batch as running and
// records each member's intent in the same transaction. See the Ledger
// interface.
func (l *AdmissionLedger) ExecuteBatch(ids []admission.ActionID) ([]admission.Intent, bool, error) {
	intents, _, _, granted, err := l.execute(ids)
	return intents, granted, err
}

// Execute runs one reserved attempt as a batch of its own and returns its
// records after the step.
func (l *AdmissionLedger) Execute(id admission.ActionID) (admission.Candidate, admission.AttemptRecord, bool, error) {
	_, attempts, candidates, granted, err := l.execute([]admission.ActionID{id})
	if err != nil {
		return admission.Candidate{}, admission.AttemptRecord{}, false, err
	}
	return candidates[0], attempts[0], granted, nil
}

func (l *AdmissionLedger) execute(ids []admission.ActionID) ([]admission.Intent, []admission.AttemptRecord, []admission.Candidate, bool, error) {
	batch, err := admission.NewBatchID(ids)
	if err != nil {
		return nil, nil, nil, false, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now, err := l.clock()
	if err != nil {
		return nil, nil, nil, false, err
	}
	var intents []admission.Intent
	var attempts []admission.AttemptRecord
	var candidates []admission.Candidate
	running := 0
	err = l.update("execute", func(tx *bolt.Tx) error {
		intents, attempts, candidates, running = nil, nil, nil, 0
		q, txErr := l.openQueue(tx, now)
		if txErr != nil {
			return txErr
		}
		for _, id := range ids {
			a, c, loadErr := attemptAndCandidate(tx, id)
			if loadErr != nil {
				return loadErr
			}
			in := admission.Intent{Action: id, Batch: batch, Kind: c.Key.Kind, Target: c.Key.Target, ExpiresAt: a.ExpiresAt}
			switch {
			case a.State == admission.StateReserved:
				victim, victimErr := claimedVictim(tx, a, q.imports)
				if victimErr != nil {
					return victimErr
				}
				in.Victim = victim
			case a.State == admission.StateExecuting:
				var found bool
				var intentErr error
				in, found, intentErr = loadIntent(tx, id)
				if intentErr != nil {
					return corruptRecord(intentErr)
				}
				if !found {
					return admission.ErrCorruptRecord
				}
				if in.Batch != batch {
					return admission.ErrTransitionConflict
				}
				running++
			case a.State != admission.StateReserved:
				return admission.ErrTransitionConflict
			}
			intents, attempts, candidates = append(intents, in), append(attempts, a), append(candidates, c)
		}
		// Retired members can be minted again under the same action IDs,
		// so a batch ID alone cannot prove every member ran. Check the
		// whole batch before a running member's target hold can mask a
		// conflict as a recovery deferral.
		if running > 0 {
			if running != len(ids) {
				return admission.ErrTransitionConflict
			}
			return nil
		}
		for i, a := range attempts {
			c := candidates[i]
			if !now.Before(a.ExpiresAt) {
				return refusal(admission.ReasonStale, "absolute expiry has passed")
			}
			held, holdErr := q.heldTarget(c.Key.Target)
			if holdErr != nil {
				return holdErr
			}
			if held {
				return refusal(admission.ReasonPendingRecovery, "an unresolved attempt holds the target")
			}
			e, loadErr := loadQueueEntry(tx, a.Attempt.Candidate)
			if loadErr != nil {
				return loadErr
			}
			a.State, c.State = admission.StateExecuting, admission.StateExecuting
			if txErr = q.writeAuditRow(c, a, e.Tier); txErr != nil {
				return txErr
			}
			c.Transitions++
			if txErr = putAttempt(tx, a); txErr != nil {
				return txErr
			}
			if txErr = putCandidate(tx, c); txErr != nil {
				return txErr
			}
			if txErr = q.putIntent(intents[i]); txErr != nil {
				return txErr
			}
			attempts[i], candidates[i] = a, c
		}
		return q.flush()
	})
	if err != nil {
		return nil, nil, nil, false, err
	}
	if running == 0 {
		if l.executed == nil {
			l.executed = map[admission.ActionID]admission.EpisodeClock{}
		}
		for _, a := range attempts {
			l.executed[a.Attempt.ID] = admission.EpisodeClock{Now: now, Elapsed: l.elapsed}
		}
	}
	return intents, attempts, candidates, running == 0, nil
}

// UnresolvedIntents reads, through the handle, the intent of every attempt
// whose outcome is unresolved, in action order: the owner retires the
// unknown ones once nothing of them can remain.
func (l *AdmissionLedger) UnresolvedIntents() ([]admission.Intent, error) {
	return ReadUnresolvedIntents(l.db)
}

// ReadUnresolvedIntents reads the intent of every attempt whose outcome is
// unresolved, in action order, without a ledger handle: startup reads them
// before the firewall restores its state, whether or not the ledger owner
// started. A database without a ledger, or whose ledger predates intents,
// has none. An error means the ledger cannot be read; the caller then
// cannot tell a proven automatic entry from an unproven one.
func ReadUnresolvedIntents(db *DB) ([]admission.Intent, error) {
	var out []admission.Intent
	err := db.bolt.View(func(tx *bolt.Tx) error {
		if current, err := currentLedger(tx); !current {
			return err
		}
		return tx.Bucket([]byte(admissionIntentsBucket)).ForEach(func(k, _ []byte) error {
			in, found, err := loadIntent(tx, admission.ActionID(k))
			if err != nil {
				return err
			}
			if !found {
				return admission.ErrCorruptRecord
			}
			out = append(out, in)
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// currentLedger reports whether tx holds a ledger of the current schema for
// a read without a handle. A database without a ledger, or whose ledger
// predates intents, has nothing to read; one it cannot read is an error.
func currentLedger(tx *bolt.Tx) (bool, error) {
	intents := tx.Bucket([]byte(admissionIntentsBucket))
	meta := tx.Bucket([]byte(admissionMetaBucket))
	if meta == nil {
		return false, tx.ForEach(func(name []byte, _ *bolt.Bucket) error {
			if strings.HasPrefix(string(name), "adm:") {
				return admission.ErrCorruptRecord
			}
			return nil
		})
	}
	switch schema := meta.Get(admissionSchemaKey); {
	case len(schema) == 1 && schema[0] >= 1 && schema[0] < admissionSchemaVersion:
		if intents != nil {
			return false, admission.ErrCorruptRecord
		}
		return false, nil
	case len(schema) != 1 || schema[0] < admissionSchemaVersion || schema[0] > admissionSchemaNewest:
		return false, ErrAdmissionSchema
	case intents == nil:
		return false, admission.ErrCorruptRecord
	}
	return true, nil
}

// ReadUnprovenBlockActions returns, in order, the actions among ids whose
// attempt the ledger records with anything but a verified outcome (it
// runs, ended unknown, retired or not, or failed) or whose verified block
// a proven removal evicted or the ledger marked gone. Startup marks their firewall rows unverified
// before the firewall restores its state, whether or not the ledger owner
// started. A name the ledger never recorded is not returned: no attempt
// claims its row. An error means the ledger cannot be read.
func ReadUnprovenBlockActions(db *DB, ids []string) ([]string, error) {
	return readBlockActions(db, ids, func(tx *bolt.Tx, a admission.AttemptRecord) (bool, error) {
		if a.State == admission.StateVerified {
			return evictedBlock(tx, a)
		}
		return true, nil
	})
}

// ReadSettledBlockActions returns, in order, the actions among ids that
// failed, retired after an unknown outcome, or were verified and later
// evicted, lifted, replaced or observed gone. Startup removes their
// firewall rows; the other unproven ones stay held. A name the ledger
// never recorded is not returned. An error means the ledger cannot be read.
func ReadSettledBlockActions(db *DB, ids []string) ([]string, error) {
	settled, _, err := ReadBlockSettlements(db, ids)
	return settled, err
}

// ReadBlockSettlements also identifies the subset startup must audit as
// range replacements when it removes the saved rows before restore.
func ReadBlockSettlements(db *DB, ids []string) ([]string, []string, error) {
	var replaced []string
	settled, err := readBlockActions(db, ids, func(tx *bolt.Tx, a admission.AttemptRecord) (bool, error) {
		if a.State == admission.StateVerified {
			rec, err := startupEffect(tx, a)
			if rec.ReplacedBy != "" {
				replaced = append(replaced, string(a.Attempt.ID))
			}
			return !rec.Holds(), err
		}
		return a.State == admission.StateFailed || (a.State == admission.StateUnknown && a.Retired), nil
	})
	if err != nil {
		return nil, nil, err
	}
	return settled, replaced, nil
}

// evictedBlock reports whether a restored row would hold an element
// whose slot the ledger released before expiry.
func evictedBlock(tx *bolt.Tx, a admission.AttemptRecord) (bool, error) {
	rec, err := startupEffect(tx, a)
	return !rec.Holds(), err
}

func startupEffect(tx *bolt.Tx, a admission.AttemptRecord) (admission.EffectRecord, error) {
	// Startup reads before the owner proves the ledger. A damaged layout
	// must not masquerade as a ledger without effect records.
	b := tx.Bucket([]byte(admissionEffectsBucket))
	schema := tx.Bucket([]byte(admissionMetaBucket)).Get(admissionSchemaKey)
	if len(schema) != 1 || schema[0] < admissionSchemaVersion || schema[0] > admissionSchemaNewest {
		return admission.EffectRecord{}, ErrAdmissionSchema
	}
	if _, err := effectLayout(tx, schema[0]); err != nil {
		return admission.EffectRecord{}, err
	}
	rec, key, found, err := loadEffect(tx, a)
	if err == nil && !found && b != nil && b.Bucket(key) != nil {
		return admission.EffectRecord{}, admission.ErrCorruptRecord
	}
	if err == nil && found && !rec.Gone.IsZero() && schema[0] < admissionSchemaEffectGone {
		return admission.EffectRecord{}, admission.ErrCorruptRecord
	}
	if err != nil || rec.ReplacedBy == "" {
		return rec, err
	}
	// The range outlives its member. Its record proves the link before
	// startup discards a saved block.
	r, found, err := replacingEffect(tx, rec)
	if err != nil {
		return admission.EffectRecord{}, err
	}
	if !found || !validReplacement(rec, r) {
		return admission.EffectRecord{}, admission.ErrCorruptRecord
	}
	return rec, nil
}

// replacingEffect is the record of the range that replaced member. Its
// attempt supplies the record's expiry. A retired attempt leaves only the
// record, keyed at or after the member's expiry, as the open-time proof
// reads it.
func replacingEffect(tx *bolt.Tx, member admission.EffectRecord) (admission.EffectRecord, bool, error) {
	raw, err := admissionRow(tx.Bucket([]byte(admissionAttemptsBucket)), []byte(member.ReplacedBy))
	if err != nil {
		return admission.EffectRecord{}, false, err
	}
	if raw != nil {
		by, loadErr := loadAttempt(tx, member.ReplacedBy)
		if loadErr != nil {
			return admission.EffectRecord{}, false, loadErr
		}
		r, _, found, loadErr := loadEffect(tx, by)
		return r, found && by.State == admission.StateVerified, loadErr
	}
	start, err := admission.EffectRecordKey(member.ReplacedBy, member.ExpiresAt)
	if err != nil {
		return admission.EffectRecord{}, false, err
	}
	b := tx.Bucket([]byte(admissionEffectsBucket))
	if b == nil {
		return admission.EffectRecord{}, false, nil
	}
	c := b.Cursor()
	for k, v := c.Seek(start); k != nil; k, v = c.Next() {
		if bytes.HasSuffix(k, []byte(member.ReplacedBy)) {
			r, decodeErr := admission.UnmarshalEffectRecord(k, v)
			return r, decodeErr == nil, decodeErr
		}
	}
	return admission.EffectRecord{}, false, nil
}

// readBlockActions returns, in order, the recorded actions among ids whose
// attempt keep accepts.
func readBlockActions(db *DB, ids []string, keep func(*bolt.Tx, admission.AttemptRecord) (bool, error)) ([]string, error) {
	var out []string
	err := db.bolt.View(func(tx *bolt.Tx) error {
		if current, err := currentLedger(tx); !current {
			return err
		}
		attempts := tx.Bucket([]byte(admissionAttemptsBucket))
		if attempts == nil {
			return admission.ErrCorruptRecord
		}
		for _, id := range ids {
			if _, err := admission.ParseActionID(id); err != nil {
				continue
			}
			raw := attempts.Get([]byte(id))
			if raw == nil {
				if attempts.Bucket([]byte(id)) != nil {
					return admission.ErrCorruptRecord
				}
				continue
			}
			a, err := admission.UnmarshalAttempt(raw)
			if err != nil {
				return err
			}
			if string(a.Attempt.ID) != id {
				return admission.ErrCorruptRecord
			}
			kept, err := keep(tx, a)
			if err != nil {
				return err
			}
			if kept {
				out = append(out, id)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ReadAdmissionClock returns the admission clock the ledger saved, without
// opening a handle: the daemon reads it before the owner starts, to bound
// the blocks the firewall restores. A database without a current ledger
// returns the zero clock.
func ReadAdmissionClock(db *DB) (admission.Clock, error) {
	var c admission.Clock
	err := db.bolt.View(func(tx *bolt.Tx) error {
		if current, err := currentLedger(tx); !current {
			return err
		}
		var err error
		c, err = loadLedgerClock(tx.Bucket([]byte(admissionMetaBucket)))
		return err
	})
	if err != nil {
		return admission.Clock{}, err
	}
	return c, nil
}

// RetireUnproven retires the uncertainty of an unknown attempt once nothing
// it may have applied can remain. The owner calls it when the
// attempt's absolute expiry has passed and it found no element of the
// attempt in a consistent snapshot; the ledger checks the expiry on a
// current, trusted clock, and waits until the outcome's rows are delivered
// so the event follows the outcome. The outcome stays unknown and counts
// as nothing new; nothing is dispatched again. The intent goes, the history
// and intent leave the recovery reserve for the allowance and the history
// may be retired after the review window, and an expired_unproven row
// records the event in the slot the outcome held. On an attempt already
// retired it is a no-op that reports false.
func (l *AdmissionLedger) RetireUnproven(id admission.ActionID) (admission.Candidate, admission.AttemptRecord, bool, error) {
	return l.retireUnknown(id, 0)
}

// RetireDrained is RetireUnproven for an unknown attempt that outlasts the
// block lease: it is due once the lease has passed since its reservation,
// and an early retirement also gives back the slot the outcome held. The
// owner calls it when it found no element of the attempt. A lease of zero
// or less bounds nothing and refuses with ErrNotReady.
func (l *AdmissionLedger) RetireDrained(id admission.ActionID, lease time.Duration) (admission.Candidate, admission.AttemptRecord, bool, error) {
	if lease <= 0 {
		return admission.Candidate{}, admission.AttemptRecord{}, false, admission.ErrNotReady
	}
	return l.retireUnknown(id, lease)
}

// retireUnknown retires the uncertainty of an unknown attempt once its deadline
// has passed. Before the attempt's expiry its slot goes with it.
func (l *AdmissionLedger) retireUnknown(id admission.ActionID, lease time.Duration) (admission.Candidate, admission.AttemptRecord, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, err := l.clock()
	if err != nil {
		return admission.Candidate{}, admission.AttemptRecord{}, false, err
	}
	if l.degraded {
		return admission.Candidate{}, admission.AttemptRecord{}, false, refusal(admission.ReasonEngineUnavailable, "a degraded clock reading cannot prove an expiry")
	}
	var c admission.Candidate
	var a admission.AttemptRecord
	var granted bool
	err = l.update("retire", func(tx *bolt.Tx) error {
		var txErr error
		if a, c, txErr = attemptAndCandidate(tx, id); txErr != nil {
			return txErr
		}
		switch {
		case a.State != admission.StateUnknown:
			return admission.ErrTransitionConflict
		case a.Retired:
			return nil
		case now.Before(a.RetirementDue(lease)):
			return admission.ErrNotReady
		}
		pending, txErr := auditPending(tx, a.Attempt.Candidate)
		if txErr != nil {
			return txErr
		}
		if pending {
			return admission.ErrNotReady
		}
		q, txErr := l.openQueue(tx, now)
		if txErr != nil {
			return txErr
		}
		if txErr = q.deleteIntent(id); txErr != nil {
			return txErr
		}
		// The sweep frees the slot at the expiry; an early drain frees it now.
		if now.Before(a.ExpiresAt) {
			if txErr = q.releaseSlot(a); txErr != nil {
				return txErr
			}
		}
		h, found, txErr := loadHistoryEntry(tx, a.Attempt.Candidate)
		if txErr != nil {
			return txErr
		}
		if !found || !h.Pinned {
			return admission.ErrCorruptRecord
		}
		s, txErr := q.storageState()
		if txErr != nil {
			return txErr
		}
		if *s, txErr = s.UnpinHistory(h.General, h.Reserved); txErr != nil {
			return txErr
		}
		q.storageDirty = true
		h.Pinned = false
		h.Eligible, _ = admission.HistoryTimes(h.Ended, c.ExpiresAt, admission.HistoryUntilExpiry(c))
		a.Retired = true
		if now.Before(a.ExpiresAt) {
			a.Drained = now
			if txErr = addFeature(tx, featureDrain); txErr != nil {
				return txErr
			}
		}
		// The event row names the retirement; the attempt keeps its
		// unknown outcome. Its slot was held since that outcome.
		event := a
		event.Disposition = admission.DispositionExpiredUnproven
		if txErr = q.writeAuditRow(c, event, admission.Tier{}); txErr != nil {
			return txErr
		}
		c.Transitions++
		if txErr = putHistoryEntry(tx, a.Attempt.Candidate, h); txErr != nil {
			return txErr
		}
		if txErr = putAttempt(tx, a); txErr != nil {
			return txErr
		}
		if txErr = putCandidate(tx, c); txErr != nil {
			return txErr
		}
		granted = true
		return q.flush()
	})
	if err != nil {
		return admission.Candidate{}, admission.AttemptRecord{}, false, err
	}
	return c, a, granted, nil
}

// heldTarget derives the exact-key recovery hold independently of the
// current episode row, which may no longer name earlier live work (I1).
// Every unresolved attempt holds its target: an unknown outcome until
// recovery retires it, and a running attempt, which a crash before Settle or
// a Finish that failed to commit can leave behind, until its outcome is
// recorded. A transaction of the ledger's handle reads the handle's index
// as it stood when the transaction began; one without it derives the hold
// from the intents and their attempts once. Neither sees the transaction's
// own intent changes; none of their callers' lookups changes one.
func (q *queueTx) heldTarget(target admission.Target) (bool, error) {
	intents := q.tx.Bucket([]byte(admissionIntentsBucket))
	if intents == nil {
		return false, admission.ErrCorruptRecord
	}
	if q.held != nil {
		return q.held[target.Key()] > 0, nil
	}
	if q.heldTargets == nil {
		targets := map[string]bool{}
		if err := intents.ForEach(func(k, v []byte) error {
			in, err := admission.UnmarshalIntent(v)
			if err != nil {
				return err
			}
			if in.Action != admission.ActionID(k) {
				return admission.ErrCorruptRecord
			}
			a, err := loadAttempt(q.tx, in.Action)
			if err != nil {
				return corruptRecord(err)
			}
			if unsettled(a) {
				targets[in.Target.Key()] = true
			}
			return nil
		}); err != nil {
			return false, err
		}
		q.heldTargets = targets
	}
	return q.heldTargets[target.Key()], nil
}
