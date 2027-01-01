package store

import (
	"errors"
	"path/filepath"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// OpenForClockReset opens only an existing, stopped database under the
// daemon state lock. A preview must not create buckets or run migrations.
func OpenForClockReset(statePath string, confirm bool) (*DB, error) {
	path := filepath.Join(statePath, "csm.db")
	if err := verifyStoppedDatabase(path, true); err != nil {
		return nil, err
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: !confirm, Timeout: 5 * time.Second})
	if err != nil {
		return nil, err
	}
	return &DB{bolt: db, path: path}, nil
}

// SetAdmissionClockBack moves the admission clock back to r on an operator's
// word that r is right. Every time the ledger recorded moves back by the same
// amount in the same transaction, so each record keeps its age: a charge
// still counts for the rest of its hour, a block, an episode and a history
// entry end after the time they had left, and repeating the command changes
// nothing more. Elapsed times stay as they are. No ledger handle may be open.
func SetAdmissionClockBack(db *DB, r admission.ClockReading) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		if current, err := currentLedger(tx); !current {
			return errors.Join(errors.New("the state database holds no current admission ledger"), err)
		}
		if err := checkLedgerBuckets(tx); err != nil {
			return err
		}
		for _, name := range admissionBuckets {
			if tx.Bucket([]byte(name)) == nil {
				return admission.ErrCorruptRecord
			}
		}
		meta := tx.Bucket([]byte(admissionMetaBucket))
		clock, err := loadLedgerClock(meta)
		if err != nil {
			return err
		}
		back := clock.Behind(r)
		next, err := clock.SetBack(r)
		if err != nil {
			return err
		}
		oldest := clock.Now()
		if err = redateLedger(tx, func(at time.Time) time.Time {
			if !at.IsZero() && at.Before(oldest) {
				oldest = at
			}
			return at
		}, oldest, oldest); err != nil {
			return err
		}
		// After a jump longer than the age of the epoch, records from before
		// it cannot move back by all of it. They are long past on either
		// clock and move together as far as they can, so each keeps the order
		// and spacing of its times. Half the jump is far from both groups.
		room := max(oldest.Sub(time.Unix(0, 1)), 0)
		split := r.Wall.Add(back / 2)
		move := func(at time.Time) time.Time {
			switch {
			case at.IsZero():
				return at
			case room < back && at.Before(split):
				return at.Add(-room)
			}
			return at.Add(-back)
		}
		if err = redateLedger(tx, move, clock.Now(), next.Now()); err != nil {
			return err
		}
		data, err := next.MarshalBinary()
		if err != nil {
			return err
		}
		if err = meta.Put(admissionClockKey, data); err != nil {
			return err
		}
		// A record the move missed must fail here, not at the next start.
		_, err = new(AdmissionLedger).prove(tx)
		return err
	})
}

// redateLedger applies move to every admission time the ledger holds, keys
// included. from and to are the clock before and after.
func redateLedger(tx *bolt.Tx, move func(time.Time) time.Time, from, to time.Time) error {
	each := func(times ...*time.Time) {
		for _, at := range times {
			*at = move(*at)
		}
	}
	type redate func(k, v []byte) ([]byte, []byte, error)
	for _, b := range []struct {
		name string
		row  redate
	}{
		{admissionEvidenceBucket, func(k, v []byte) ([]byte, []byte, error) {
			e, err := admission.UnmarshalEvidence(v)
			if err != nil {
				return nil, nil, err
			}
			if e, err = e.Redated(move); err != nil {
				return nil, nil, err
			}
			v, err = e.MarshalBinary()
			return k, v, err
		}},
		{admissionCandidatesBucket, func(k, v []byte) ([]byte, []byte, error) {
			c, err := admission.UnmarshalCandidate(v)
			if err != nil {
				return nil, nil, err
			}
			each(&c.FirstQueued, &c.AgeOut, &c.RequestLease, &c.ExpiresAt, &c.NotBefore, &c.Link.ExpiresAt)
			v, err = c.MarshalBinary()
			return k, v, err
		}},
		{admissionAttemptsBucket, func(k, v []byte) ([]byte, []byte, error) {
			a, err := admission.UnmarshalAttempt(v)
			if err != nil {
				return nil, nil, err
			}
			each(&a.Reserved, &a.Finished, &a.ExpiresAt, &a.Drained)
			v, err = a.MarshalBinary()
			return k, v, err
		}},
		{admissionQueueBucket, func(k, v []byte) ([]byte, []byte, error) {
			e, err := admission.UnmarshalQueueEntry(v)
			if err != nil {
				return nil, nil, err
			}
			each(&e.NextChange)
			v, err = e.MarshalBinary()
			return k, v, err
		}},
		{admissionChargesBucket, func(k, v []byte) ([]byte, []byte, error) {
			c, err := admission.UnmarshalCharge(k, v)
			if err != nil {
				return nil, nil, err
			}
			each(&c.At)
			if k, err = c.Key(); err != nil {
				return nil, nil, err
			}
			v, err = c.MarshalBinary()
			return k, v, err
		}},
		{admissionHistoryBucket, func(k, v []byte) ([]byte, []byte, error) {
			h, err := admission.UnmarshalHistoryEntry(v)
			if err != nil {
				return nil, nil, err
			}
			each(&h.Ended, &h.Eligible)
			v, err = h.MarshalBinary()
			return k, v, err
		}},
		// The entries just moved give their index its new keys.
		{admissionRetireBucket, func([]byte, []byte) ([]byte, []byte, error) { return nil, nil, nil }},
		{admissionOutboxBucket, func(k, v []byte) ([]byte, []byte, error) {
			switch k[0] {
			case 'q':
				at, key, err := admission.ParseQuietKey(k)
				if err != nil {
					return nil, nil, err
				}
				k, err = admission.QuietKey(move(at), key)
				return k, v, err
			case 'n':
				n, err := admission.UnmarshalNoticeRecord(v)
				if err != nil {
					return nil, nil, err
				}
				each(&n.First, &n.Last, &n.Sent)
				v, err = n.MarshalBinary()
				return k, v, err
			}
			row, err := admission.UnmarshalAuditRow(v)
			if err != nil {
				return nil, nil, err
			}
			each(&row.At, &row.ExpiresAt)
			v, err = row.MarshalBinary()
			return row.Key(), v, err
		}},
		{admissionWindowsBucket, func(k, v []byte) ([]byte, []byte, error) {
			span, start, err := admission.ParseSpanKey(k)
			if err != nil {
				return nil, nil, err
			}
			// Buckets are aligned: each keeps its place in the window.
			return span.Key(span.Start(to).Add(-span.Start(from).Sub(start))), v, nil
		}},
		{admissionEpisodesBucket, func(k, v []byte) ([]byte, []byte, error) {
			e, err := admission.UnmarshalEpisode(v)
			if err != nil {
				return nil, nil, err
			}
			each(&e.Last, &e.Verified, &e.Previous, &e.PriorLast)
			for i := range e.Lines {
				each(&e.Lines[i].Observed)
			}
			v, err = e.MarshalBinary()
			return k, v, err
		}},
		{admissionIntentsBucket, func(k, v []byte) ([]byte, []byte, error) {
			in, err := admission.UnmarshalIntent(v)
			if err != nil {
				return nil, nil, err
			}
			each(&in.ExpiresAt, &in.Victim.ExpiresAt)
			v, err = in.MarshalBinary()
			return k, v, err
		}},
		{admissionEffectsBucket, func(k, v []byte) ([]byte, []byte, error) {
			e, err := admission.UnmarshalEffectRecord(k, v)
			if err != nil {
				return nil, nil, err
			}
			each(&e.ExpiresAt, &e.Applied, &e.Gone, &e.Victim.ExpiresAt)
			if k, err = admission.EffectRecordKey(e.Action, e.ExpiresAt); err != nil {
				return nil, nil, err
			}
			v, err = e.MarshalBinary()
			return k, v, err
		}},
		// These two tables are bookkeeping: their readers take a damaged
		// record as none, so it stays as it is.
		{admissionLongBucket, func(k, v []byte) ([]byte, []byte, error) {
			r, err := admission.UnmarshalLongRecord(v)
			if err != nil {
				return k, v, nil //nolint:nilerr // damaged bookkeeping reads as none and stays as it is
			}
			each(&r.WindowStart, &r.LongEnd)
			v, err = r.MarshalBinary()
			return k, v, err
		}},
		{admissionNetblockBucket, func(k, v []byte) ([]byte, []byte, error) {
			r, err := admission.UnmarshalNetblockRecord(v)
			if err != nil {
				return k, v, nil //nolint:nilerr // damaged bookkeeping reads as none and stays as it is
			}
			each(&r.Answered)
			for i := range r.Members {
				each(&r.Members[i].Verified)
			}
			v, err = r.MarshalBinary()
			return k, v, err
		}},
	} {
		if err := redateBucket(tx.Bucket([]byte(b.name)), b.row); err != nil {
			return err
		}
	}
	var entries []struct {
		id admission.CandidateID
		h  admission.HistoryEntry
	}
	if err := tx.Bucket([]byte(admissionHistoryBucket)).ForEach(func(k, v []byte) error {
		h, err := admission.UnmarshalHistoryEntry(v)
		entries = append(entries, struct {
			id admission.CandidateID
			h  admission.HistoryEntry
		}{admission.CandidateID(k), h})
		return err
	}); err != nil {
		return err
	}
	for _, e := range entries {
		keys, err := retireKeysOf(tx, e.id, e.h)
		if err != nil {
			return err
		}
		for _, k := range keys {
			if err = tx.Bucket([]byte(admissionRetireBucket)).Put(k, nil); err != nil {
				return err
			}
		}
	}
	state := tx.Bucket([]byte(admissionQueueStateBucket))
	q, err := loadQueueState(tx)
	if err != nil {
		return err
	}
	each(&q.NextSweep)
	data, err := q.MarshalBinary()
	if err != nil {
		return err
	}
	if err = state.Put(queueStateKey, data); err != nil {
		return err
	}
	start, found, err := loadLiveStart(tx)
	if err != nil || !found {
		return err
	}
	each(&start.At)
	if data, err = start.MarshalBinary(); err != nil {
		return err
	}
	return state.Put(liveStartKey, data)
}

// redateBucket rewrites every row of b as row returns it; a row returned
// without a key goes. The rows are read first: a rewrite under a cursor can
// skip or repeat one.
func redateBucket(b *bolt.Bucket, row func(k, v []byte) ([]byte, []byte, error)) error {
	if b == nil {
		return nil
	}
	type entry struct{ old, key, value []byte }
	var rows []entry
	if err := b.ForEach(func(k, v []byte) error {
		if len(k) == 0 || b.Bucket(k) != nil {
			return admission.ErrCorruptRecord
		}
		key, value, err := row(k, v)
		if err != nil {
			return corruptRecord(err)
		}
		rows = append(rows, entry{slices.Clone(k), slices.Clone(key), slices.Clone(value)})
		return nil
	}); err != nil {
		return err
	}
	for _, r := range rows {
		if err := b.Delete(r.old); err != nil {
			return err
		}
	}
	for _, r := range rows {
		if len(r.key) == 0 {
			continue
		}
		// Two rows under one key would lose one of them.
		if b.Get(r.key) != nil {
			return admission.ErrCorruptRecord
		}
		if err := b.Put(r.key, r.value); err != nil {
			return err
		}
	}
	return nil
}
