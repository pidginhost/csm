package store

import (
	"bytes"

	bolt "go.etcd.io/bbolt"
)

// centralStateBucket holds the central protocol client's state by key: the
// held discovery document, the held list and the revoked root ids.
const centralStateBucket = "central"

// CentralState returns a copy of the value stored under key, or nil when
// there is none.
func (db *DB) CentralState(key string) ([]byte, error) {
	var out []byte
	err := db.bolt.View(func(tx *bolt.Tx) error {
		if b := tx.Bucket([]byte(centralStateBucket)); b != nil {
			if v := b.Get([]byte(key)); v != nil {
				out = bytes.Clone(v)
			}
		}
		return nil
	})
	return out, err
}

// centralEntriesBucket, nested in centralStateBucket, holds the held list's
// entries by key, so a diff rewrites only the entries it changes.
const centralEntriesBucket = "entries"

// CentralUpdate is one client transition.
type CentralUpdate struct {
	// Keys holds values by key; a nil value deletes its key.
	Keys map[string][]byte
	// ReplaceEntries drops every entry before the puts and deletes apply.
	ReplaceEntries bool
	PutEntries     map[string][]byte
	DelEntries     []string
}

// CentralEntries returns a copy of every stored list entry by key.
func (db *DB) CentralEntries() (map[string][]byte, error) {
	out := map[string][]byte{}
	err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(centralStateBucket))
		if b == nil {
			return nil
		}
		if eb := b.Bucket([]byte(centralEntriesBucket)); eb != nil {
			return eb.ForEach(func(k, v []byte) error {
				out[string(k)] = bytes.Clone(v)
				return nil
			})
		}
		return nil
	})
	return out, err
}

// UpdateCentralState writes one client transition in a single transaction.
func (db *DB) UpdateCentralState(u CentralUpdate) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(centralStateBucket))
		if err != nil {
			return err
		}
		for key, val := range u.Keys {
			if val == nil {
				err = b.Delete([]byte(key))
			} else {
				err = b.Put([]byte(key), val)
			}
			if err != nil {
				return err
			}
		}
		if u.ReplaceEntries && b.Bucket([]byte(centralEntriesBucket)) != nil {
			if err = b.DeleteBucket([]byte(centralEntriesBucket)); err != nil {
				return err
			}
		}
		if len(u.PutEntries) == 0 && len(u.DelEntries) == 0 {
			return nil
		}
		eb, err := b.CreateBucketIfNotExists([]byte(centralEntriesBucket))
		if err != nil {
			return err
		}
		for _, k := range u.DelEntries {
			if err = eb.Delete([]byte(k)); err != nil {
				return err
			}
		}
		for k, v := range u.PutEntries {
			if err = eb.Put([]byte(k), v); err != nil {
				return err
			}
		}
		return nil
	})
}
