package store

import (
	"bytes"
	"errors"
	"maps"
	"slices"

	bolt "go.etcd.io/bbolt"
)

// centralStateBucket holds the central protocol client's state by key: the
// held discovery document, the held list and the revoked root ids.
const centralStateBucket = "central"

// centralEntriesBucket, nested in centralStateBucket, holds the held list's
// entries by key, so a diff rewrites only the entries it changes.
const centralEntriesBucket = "entries"

// CentralUpdate is one client transition.
type CentralUpdate struct {
	// Keys holds values by key; a nil value deletes its key.
	// The bucket name "entries" is reserved.
	Keys map[string][]byte
	// ReplaceEntries drops every entry before the puts and deletes apply.
	ReplaceEntries bool
	PutEntries     map[string][]byte
	DelEntries     []string
}

// CentralSnapshot holds copies of all client state from one committed version.
type CentralSnapshot struct {
	Keys    map[string][]byte
	Entries map[string][]byte
}

// LoadCentralState reads the trust state, list metadata and entries together.
func (db *DB) LoadCentralState() (CentralSnapshot, error) {
	var out CentralSnapshot
	err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(centralStateBucket))
		if b == nil {
			return nil
		}
		out.Keys = make(map[string][]byte)
		if err := b.ForEach(func(k, v []byte) error {
			if v != nil {
				out.Keys[string(k)] = bytes.Clone(v)
			}
			return nil
		}); err != nil {
			return err
		}
		if eb := b.Bucket([]byte(centralEntriesBucket)); eb != nil {
			out.Entries = make(map[string][]byte)
			return eb.ForEach(func(k, v []byte) error {
				out.Entries[string(k)] = bytes.Clone(v)
				return nil
			})
		}
		return nil
	})
	return out, err
}

// UpdateCentralState writes one client transition in a single transaction.
func (db *DB) UpdateCentralState(u CentralUpdate) error {
	if _, reserved := u.Keys[centralEntriesBucket]; reserved {
		return errors.New("central: entries is a reserved bucket name")
	}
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
		// bbolt splits nodes at commit. Insert in order so building a new
		// bucket does not shift a growing slice on every put.
		for _, k := range slices.Sorted(maps.Keys(u.PutEntries)) {
			if err = eb.Put([]byte(k), u.PutEntries[k]); err != nil {
				return err
			}
		}
		return nil
	})
}
