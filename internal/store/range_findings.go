package store

import (
	"bytes"
	"time"

	bolt "go.etcd.io/bbolt"
)

const rangeFindingsBucket = "fw:range_findings"

// RangeFinding identifies one verified firewall row. InHistory also recognizes
// deliveries made before the daemon kept receipts separately from subnet history.
type RangeFinding struct {
	CIDR, Action         string
	BlockedAt, ExpiresAt time.Time
	InHistory            bool
}

// ClaimRangeFindings records the rows before publication and reports which need
// a finding. The queue is FIFO. A row expired before its oldest firewall read
// can no longer be delivered, even if the worker has fallen behind.
func (db *DB) ClaimRangeFindings(rows []RangeFinding, oldestRead time.Time) ([]bool, error) {
	fresh := make([]bool, len(rows))
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(rangeFindingsBucket))
		if err != nil {
			return err
		}
		c := b.Cursor()
		cutoff := []byte(TimeKey(oldestRead, 0))
		for k, _ := c.First(); k != nil && bytes.Compare(k, cutoff) < 0; k, _ = c.First() {
			if err := c.Delete(); err != nil {
				return err
			}
		}
		for i, r := range rows {
			prefix := TimeKey(r.ExpiresAt, 0) + TimeKey(r.BlockedAt, 0) + r.CIDR + "|"
			key := []byte(prefix + r.Action)
			if b.Get(key) != nil {
				continue
			}
			// A timestamp-only history marker covers the first matching
			// generation. A different action at the same instant is new.
			first, _ := c.Seek([]byte(prefix))
			fresh[i] = !r.InHistory || bytes.HasPrefix(first, []byte(prefix))
			if err := b.Put(key, []byte{1}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return fresh, nil
}
