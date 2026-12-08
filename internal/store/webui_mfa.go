package store

import (
	"encoding/json"

	"github.com/pidginhost/csm/internal/webmfa"
	bolt "go.etcd.io/bbolt"
)

// webUIMFABucket holds TOTP enrollments keyed by credential name. Every
// export and import drops it, so a secret never leaves the host.
const webUIMFABucket = "webui_mfa"

// LoadWebUIMFA returns every enrollment by credential name. A value that does
// not decode is kept as a zero Enrollment, so its name stays enrolled and
// fails closed instead of losing its second factor.
func (db *DB) LoadWebUIMFA() (map[string]webmfa.Enrollment, error) {
	out := map[string]webmfa.Enrollment{}
	err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(webUIMFABucket))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var e webmfa.Enrollment
			if json.Unmarshal(v, &e) != nil {
				e = webmfa.Enrollment{}
			}
			out[string(k)] = e
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (db *DB) PutWebUIMFA(name string, e webmfa.Enrollment) error {
	raw, err := json.Marshal(e) // #nosec G117 -- the secret is stored only in the local 0600 state db; every export strips this bucket
	if err != nil {
		return err
	}
	return boltUpdate(db.bolt, func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(webUIMFABucket))
		if err != nil {
			return err
		}
		return b.Put([]byte(name), raw)
	})
}

// DeleteWebUIMFA removes name's enrollment and reports whether one existed.
func (db *DB) DeleteWebUIMFA(name string) (bool, error) {
	deleted := false
	err := boltUpdate(db.bolt, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(webUIMFABucket))
		if b == nil || b.Get([]byte(name)) == nil {
			return nil
		}
		deleted = true
		return b.Delete([]byte(name))
	})
	if err != nil {
		return false, err
	}
	return deleted, nil
}

// clearWebUIMFA drops every enrollment from a private snapshot.
func (db *DB) clearWebUIMFA() error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte(webUIMFABucket)) == nil {
			return nil
		}
		return tx.DeleteBucket([]byte(webUIMFABucket))
	})
}
