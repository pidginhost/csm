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

// PutCentralState stores val under key; a nil val deletes the key.
func (db *DB) PutCentralState(key string, val []byte) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(centralStateBucket))
		if err != nil {
			return err
		}
		if val == nil {
			return b.Delete([]byte(key))
		}
		return b.Put([]byte(key), val)
	})
}
