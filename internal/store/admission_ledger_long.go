package store

import (
	"bytes"
	"cmp"
	"errors"
	"slices"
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
			if longDue(tx, stored, now, l.long, l.standing) {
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

// longDue reports whether c's block takes the long lifetime now. A
// customer's address never does, whatever its record says.
func longDue(tx *bolt.Tx, c admission.Candidate, now time.Time, policy admission.LongPolicy, standing admission.StandingLookup) bool {
	if !policy.Enabled || c.State != admission.StateQueued || c.Attempts != 0 || c.Key.Kind != admission.KindBlockIP || c.Preview || c.Central != 0 || c.PreviewClaimed {
		return false
	}
	r, found := loadLong(tx, c.Key.Target)
	if !found || !r.Due(now, policy) {
		return false
	}
	if standing != nil {
		if _, customer := standing(c.Key.Target); customer {
			return false
		}
	}
	return true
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

// putLong stores target's record. A new address always gets one: a full
// table makes room first (longRoom).
func (q *queueTx) putLong(target admission.Target, r admission.LongRecord) error {
	data, err := r.MarshalBinary()
	if err != nil {
		return err
	}
	return q.putBounded(admissionLongBucket, featureLongBlocks, []byte(target.Key()), data, q.longRoom)
}

// longTenant is a live long record's standing when a full table evicts.
type longTenant struct {
	renewing bool
	strikes  int
	expires  time.Time
}

// longWeaker orders tenants weakest first: a record without a pending
// renewal before any record with one, then the fewest strikes inside the
// current window, then the earliest expiry. A renewal takes a full long
// block, so it costs far more to make than single strikes.
func longWeaker(a, b longTenant) int {
	if a.renewing != b.renewing {
		if a.renewing {
			return 1
		}
		return -1
	}
	if c := cmp.Compare(a.strikes, b.strikes); c != 0 {
		return c
	}
	return a.expires.Compare(b.expires)
}

// longRoom makes room for a new address (evictRoom). Only canonical
// address keys can ever be found by loadLong. Strikes in a window that
// passed count as none.
func (q *queueTx) longRoom(b *bolt.Bucket) error {
	return evictRoom(b, longRecordLimit, func(k, v []byte) (longTenant, bool) {
		target, err := admission.ParseTargetKey(string(k), admission.Caps{IPv6: true})
		if err != nil || admission.ValidateKindTarget(admission.KindBlockIP, target) != nil {
			return longTenant{}, false
		}
		r, err := admission.UnmarshalLongRecord(v)
		if err != nil || r.Expired(q.now, q.long) {
			return longTenant{}, false
		}
		t := longTenant{renewing: !r.LongEnd.IsZero() && q.now.Before(r.LongEnd.Add(admission.LongRenewal)), expires: r.ExpiresAt(q.long)}
		if q.now.Before(r.WindowStart.Add(q.long.Interval)) {
			t.strikes = r.Strikes
		}
		return t, true
	}, longWeaker)
}

// putBounded stores data at key in the bookkeeping table name. Its first
// record creates the table and sets bit. Only a new key needs room.
func (q *queueTx) putBounded(name string, bit uint64, key, data []byte, room func(*bolt.Bucket) error) error {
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
		if err := room(b); err != nil {
			return err
		}
	}
	return b.Put(key, data)
}

// tenant is a live record's key and standing when a full table evicts.
type tenant[S any] struct {
	key      []byte
	standing S
}

// evictRoom makes room in b for a new record under limit. A full table
// keeps the limit minus a tenth: it deletes the records standing rejects,
// expired or unreadable, then the weakest live ones by weaker, ties broken
// by key, until that much room is free. So a full table decodes once per
// tenth of the limit in new records, even when records expire one at a
// time. Only existing records compete for the remaining slots. It counts
// with a cursor: Bucket.Stats reads committed pages and misses this
// transaction's own writes and deletes.
func evictRoom[S any](b *bolt.Bucket, limit int, standing func(k, v []byte) (S, bool), weaker func(a, b S) int) error {
	if countRows(b) < limit {
		return nil
	}
	// A nested bucket reads as nil, so a standing that fails to decode it
	// deletes it with the unreadable records.
	var gone [][]byte
	var live []tenant[S]
	if err := b.ForEach(func(k, v []byte) error {
		if s, ok := standing(k, v); ok {
			live = append(live, tenant[S]{key: bytes.Clone(k), standing: s})
		} else {
			gone = append(gone, bytes.Clone(k))
		}
		return nil
	}); err != nil {
		return err
	}
	if extra := len(live) - (limit - max(limit/10, 1)); extra > 0 {
		slices.SortFunc(live, func(a, b tenant[S]) int {
			return cmp.Or(weaker(a.standing, b.standing), bytes.Compare(a.key, b.key))
		})
		for _, t := range live[:extra] {
			gone = append(gone, t.key)
		}
	}
	return deleteRows(b, gone)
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
