package store

import (
	"bytes"
	"errors"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	bolt "go.etcd.io/bbolt"
)

// admissionLongBucket holds one long-block record per address, keyed by
// its target key. Its first record sets featureLongBlocks.
const admissionLongBucket = "adm:long"

// longRecordLimit bounds the long-block records; tests lower it.
var longRecordLimit = admission.LongRecordLimit

// SetLongPolicy sets the rule verified blocks count strikes toward. The
// zero policy records nothing.
func (l *AdmissionLedger) SetLongPolicy(p admission.LongPolicy) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.long = p
}

// LongGrants reports, for each candidate in order, whether its next block
// takes the long lifetime: a first block_ip attempt whose address the rule
// makes due, while the long blocks leave room under the cap of the known
// set. A ledger that is not live, a rule that is off or an unknown set
// grants none.
func (l *AdmissionLedger) LongGrants(cs []admission.Candidate) ([]bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, err := l.clock()
	if err != nil {
		return nil, err
	}
	grants := make([]bool, len(cs))
	if !l.live || !l.long.Enabled || l.set == nil {
		return grants, nil
	}
	err = l.db.bolt.View(func(tx *bolt.Tx) error {
		room, roomErr := longSlots(tx, l.set)
		if roomErr != nil {
			return roomErr
		}
		for i, c := range cs {
			if room <= 0 {
				break
			}
			// The caller's copy may predate a local claim.
			id, idErr := c.ID()
			if idErr != nil {
				return idErr
			}
			stored, loadErr := loadCandidate(tx, id)
			if errors.Is(loadErr, errCandidateMissing) {
				continue
			}
			if loadErr != nil {
				return corruptRecord(loadErr)
			}
			if longDue(tx, stored, now, l.long) {
				grants[i], room = true, room-1
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return grants, nil
}

// longSlots is the room for long holds under the current set limit.
func longSlots(tx *bolt.Tx, set *admission.SetOccupancy) (int, error) {
	if set == nil {
		return 0, nil
	}
	tally, err := loadEffectTally(tx)
	if err != nil {
		return 0, err
	}
	return admission.LongBlockCap(set.Limit) - tally.Long, nil
}

func longDue(tx *bolt.Tx, c admission.Candidate, now time.Time, policy admission.LongPolicy) bool {
	if !policy.Enabled || c.State != admission.StateQueued || c.Attempts != 0 || c.Key.Kind != admission.KindBlockIP || c.Preview || c.Central != 0 {
		return false
	}
	r, found := loadLong(tx, c.Key.Target)
	return found && r.Due(now, policy)
}

// loadLong is target's long-block record; false when it has none. A
// record that fails to decode reads as none: the table is bookkeeping and
// must never block an outcome or a reservation.
func loadLong(tx *bolt.Tx, target admission.Target) (admission.LongRecord, bool) {
	b := tx.Bucket([]byte(admissionLongBucket))
	if b == nil {
		return admission.LongRecord{}, false
	}
	raw := b.Get([]byte(target.Key()))
	if raw == nil {
		return admission.LongRecord{}, false
	}
	r, err := admission.UnmarshalLongRecord(raw)
	return r, err == nil
}

// putLong stores target's record. A full table first deletes every
// expired record.
func (q *queueTx) putLong(target admission.Target, r admission.LongRecord) error {
	data, err := r.MarshalBinary()
	if err != nil {
		return err
	}
	return q.putBounded(admissionLongBucket, featureLongBlocks, []byte(target.Key()), data, q.longRoom)
}

func (q *queueTx) longRoom(b *bolt.Bucket) (bool, error) {
	return tableRoom(b, longRecordLimit, func(_, v []byte) bool {
		r, err := admission.UnmarshalLongRecord(v)
		return err != nil || r.Expired(q.now, q.long)
	})
}

// putBounded stores data at key in the bookkeeping table name. Its first
// record creates the table and sets bit. Only a new key needs room.
func (q *queueTx) putBounded(name string, bit uint64, key, data []byte, room func(*bolt.Bucket) (bool, error)) error {
	b := q.tx.Bucket([]byte(name))
	if b == nil {
		if err := addFeature(q.tx, bit); err != nil {
			return err
		}
		var err error
		if b, err = q.tx.CreateBucket([]byte(name)); err != nil {
			return err
		}
	}
	// A nested bucket at the key is a malformed row. Replacing it uses
	// its existing slot, just like overwriting undecodable bytes.
	if b.Bucket(key) != nil {
		if err := b.DeleteBucket(key); err != nil {
			return err
		}
	} else if b.Get(key) == nil {
		ok, roomErr := room(b)
		if roomErr != nil || !ok {
			// shortcut: a long table full of live records drops a new address's strike, so it escalates later; move to oldest-first eviction if fleet data shows the table filling.
			return roomErr
		}
	}
	return b.Put(key, data)
}

// tableRoom reports whether b can take a new record under limit. It
// counts with a cursor: Bucket.Stats reads committed pages and misses this
// transaction's own writes and deletes.
func tableRoom(b *bolt.Bucket, limit int, stale func(k, v []byte) bool) (bool, error) {
	n := countRows(b)
	if n < limit {
		return true, nil
	}
	// A nested bucket reads as nil, so a stale test that fails to decode
	// it deletes it with the undecodable records.
	var expired [][]byte
	if err := b.ForEach(func(k, v []byte) error {
		if stale(k, v) {
			expired = append(expired, bytes.Clone(k))
		}
		return nil
	}); err != nil {
		return false, err
	}
	if err := deleteRows(b, expired); err != nil {
		return false, err
	}
	return n-len(expired) < limit, nil
}

// countRows counts b's rows with a cursor.
func countRows(b *bolt.Bucket) int {
	n := 0
	c := b.Cursor()
	for k, _ := c.First(); k != nil; k, _ = c.Next() {
		n++
	}
	return n
}

// deleteRows deletes keys from b, a nested bucket at a key included.
func deleteRows(b *bolt.Bucket, keys [][]byte) error {
	for _, k := range keys {
		var err error
		if b.Bucket(k) != nil {
			err = b.DeleteBucket(k)
		} else {
			err = b.Delete(k)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// strike counts a verified block toward its address's long block while
// the rule is on. An expired or undecodable record starts over. A block
// central intelligence alone placed earns none; a local claim strikes later.
// A range keeps its own lifetime and never strikes.
func (q *queueTx) strike(c admission.Candidate, expires time.Time) error {
	if !q.long.Enabled || c.Central != 0 || c.Key.Kind != admission.KindBlockIP {
		return nil
	}
	r, found := loadLong(q.tx, c.Key.Target)
	if found && r.Expired(q.now, q.long) {
		r = admission.LongRecord{}
	}
	var longEnd time.Time
	if c.Long {
		longEnd = expires
	}
	return q.putLong(c.Key.Target, r.Strike(q.now, q.long, longEnd))
}
