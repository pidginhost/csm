package reporting

import (
	"encoding/json"
	"time"

	bolt "go.etcd.io/bbolt"
)

// A hold belongs to an address at one collector. Keep it independent of the
// FIFO because the row that drew the refusal can be evicted during a send.
type heldAddress struct {
	Target string
	IP     string
}

type addressHolds struct {
	bucket   []byte
	byTarget map[string]map[string]time.Time
	changed  map[heldAddress]time.Time // zero deletes an expired hold
}

func newAddressHolds(bucket string) addressHolds {
	return addressHolds{
		bucket:   []byte(bucket + ":address-holds"),
		byTarget: make(map[string]map[string]time.Time),
		changed:  make(map[heldAddress]time.Time),
	}
}

func (h *addressHolds) remember(addr heldAddress, until time.Time) {
	if h.byTarget[addr.Target] == nil {
		h.byTarget[addr.Target] = make(map[string]time.Time)
	}
	h.byTarget[addr.Target][addr.IP] = until
}

// add returns true for the first active hold at this target.
func (h *addressHolds) add(target, ip string, until time.Time) bool {
	first := h.byTarget[target] == nil
	addr := heldAddress{Target: target, IP: ip}
	h.remember(addr, until)
	h.changed[addr] = until
	return first
}

func (h *addressHolds) expire(now time.Time) {
	for target, holds := range h.byTarget {
		for ip, until := range holds {
			if !now.Before(until) {
				delete(holds, ip)
				h.changed[heldAddress{Target: target, IP: ip}] = time.Time{}
			}
		}
		if len(holds) == 0 {
			delete(h.byTarget, target)
		}
	}
}

// Keep failed writes in memory for the next pass. A disk error must not
// allow an early retry or discard the report.
func (s *Spool) saveHolds() error {
	if len(s.holds.changed) == 0 {
		return nil
	}
	err := s.db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(s.holds.bucket)
		if err != nil {
			return err
		}
		for addr, until := range s.holds.changed {
			key, err := json.Marshal(addr)
			if err != nil {
				return err
			}
			if until.IsZero() {
				if deleteErr := b.Delete(key); deleteErr != nil {
					return deleteErr
				}
				continue
			}
			value, err := until.UTC().MarshalBinary()
			if err != nil {
				return err
			}
			if putErr := b.Put(key, value); putErr != nil {
				return putErr
			}
		}
		return nil
	})
	s.health.holdFailed.Store(err != nil)
	if err == nil {
		clear(s.holds.changed)
	}
	return err
}
