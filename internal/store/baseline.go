package store

import (
	"bytes"
	"maps"
	"slices"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

// BaselineBatch stages check references without holding a bbolt transaction
// while scanning the host. A nil batch writes immediately on ordinary scans.
type BaselineBatch struct {
	db     *DB
	mu     sync.Mutex
	prior  map[baselineKey]string
	writes map[baselineKey]baselineValue
	err    error
}

type baselineKey struct{ bucket, key string }
type baselineValue struct{ before, after string }

func NewBaselineBatch(db *DB) *BaselineBatch {
	return &BaselineBatch{db: db, writes: make(map[baselineKey]baselineValue)}
}

// Merge is called after the worker finishes and before the parent commits.
func (b *BaselineBatch) Merge(worker *BaselineBatch) {
	maps.Copy(b.writes, worker.writes)
	if b.err == nil {
		b.err = worker.err
	}
}

func (b *BaselineBatch) stage(bucket, key, value string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return b.err
	}
	k := baselineKey{bucket, key}
	// Snapshot absence too. A concurrent insertion must win.
	b.writes[k] = baselineValue{before: b.prior[k], after: value}
	return b.err
}

// Inventory takes a snapshot before enumeration. Only a complete listing
// can retire absent members, and only if a live scan has not changed them.
func (b *BaselineBatch) inventory(bucket string, markers []string, prefixes ...string) func() {
	if b == nil || b.err != nil {
		return func() {}
	}
	prior := make(map[baselineKey]string)
	b.err = b.db.bolt.View(func(tx *bolt.Tx) error {
		for _, marker := range markers {
			prior[baselineKey{"meta", marker}] = string(tx.Bucket([]byte("meta")).Get([]byte(marker)))
		}
		src := tx.Bucket([]byte(bucket))
		if src == nil {
			return nil
		}
		c := src.Cursor()
		for _, p := range prefixes {
			prefix := []byte(p)
			for k, v := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, v = c.Next() {
				prior[baselineKey{bucket, string(k)}] = string(v)
			}
		}
		return nil
	})
	b.prior = prior
	return func() {
		for k, old := range prior {
			if k.bucket != bucket || k.bucket == "meta" && slices.Contains(markers, k.key) {
				continue
			}
			if _, ok := b.writes[k]; !ok {
				b.writes[k] = baselineValue{before: old}
			}
		}
	}
}

func (b *BaselineBatch) ForwarderInventory() func() {
	return b.inventory("email:fwd", []string{"email:fwd_last_refresh"}, "valiases:", "vfilters:")
}

func (b *BaselineBatch) FilterInventory() func() {
	return b.inventory("email:fwd", []string{"email:mailfilter_last_refresh", "email:mailsieve_last_refresh"}, "mailfilter:", "mailsieve:", "mailsieve-active:")
}

func (b *BaselineBatch) PasswordInventory() func() {
	return b.inventory("meta", []string{"email:pw_last_refresh"}, "email:pwaudit:")
}

// ExternalScriptInventorySite selects the last completed inventory. An
// incomplete baseline must not leave the next scan without a comparison.
func (db *DB) ExternalScriptInventorySite(site, previous string) string {
	_ = db.bolt.View(func(tx *bolt.Tx) error {
		src := tx.Bucket([]byte(externalScriptsBucket))
		if src != nil && src.Get(externalScriptBaselineKey(site)) == nil && src.Get(externalScriptBaselineKey(previous)) != nil {
			site = previous
		}
		return nil
	})
	return site
}

func (b *BaselineBatch) ScriptInventory(site string) func() {
	return b.inventory(externalScriptsBucket, nil, string(externalScriptBaselineKey(site)))
}

func (b *BaselineBatch) SetForwarderHash(db *DB, key, hash string) error {
	if b == nil {
		return db.SetForwarderHash(key, hash)
	}
	return b.stage("email:fwd", key, hash)
}

func (b *BaselineBatch) SetMetaString(db *DB, key, value string) error {
	if b == nil {
		return db.SetMetaString(key, value)
	}
	return b.stage("meta", key, value)
}

// The mail checks use the same refresh time as both first-inventory marker
// and interval. Keep the marker but leave the next regular audit due.
func (b *BaselineBatch) Refresh(db *DB, key string) error {
	if b == nil {
		return db.SetMetaString(key, time.Now().Format(time.RFC3339))
	}
	return b.stage("meta", key, time.Unix(0, 0).UTC().Format(time.RFC3339))
}

func (b *BaselineBatch) RecordExternalScript(site, option, host string) error {
	return b.stage(externalScriptsBucket, string(externalScriptKey(site, option, host)), time.Now().UTC().Format(time.RFC3339))
}

func (b *BaselineBatch) FinishExternalScripts(site string, allRows bool) error {
	now := time.Now().UTC().Format(time.RFC3339)
	if allRows {
		if err := b.stage(externalScriptsBucket, string(scriptPagesKey(site)), now); err != nil {
			return err
		}
	}
	if err := b.stage(externalScriptsBucket, string(storedScriptsKey(site)), now); err != nil {
		return err
	}
	return b.stage(externalScriptsBucket, string(externalScriptBaselineKey(site)), now)
}

// Commit skips a reference another scan has advanced. A failed state file
// write aborts the database transaction as well.
func (b *BaselineBatch) Commit(save func() error) error {
	if b.err != nil {
		return b.err
	}
	if len(b.writes) == 0 {
		return save()
	}
	return b.db.bolt.Update(func(tx *bolt.Tx) error {
		for k, v := range b.writes {
			dst, err := tx.CreateBucketIfNotExists([]byte(k.bucket))
			if err != nil {
				return err
			}
			key := []byte(k.key)
			if string(dst.Get(key)) != v.before {
				continue
			}
			// These references are never empty. An empty replacement
			// retires a member of a completed inventory.
			if v.after == "" {
				if err := dst.Delete(key); err != nil {
					return err
				}
				continue
			}
			if k.bucket == externalScriptsBucket && v.before != "" {
				continue
			}
			if err := dst.Put(key, []byte(v.after)); err != nil {
				return err
			}
		}
		return save()
	})
}
