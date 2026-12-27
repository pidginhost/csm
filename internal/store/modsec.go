package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/pidginhost/csm/internal/modsec"
	bolt "go.etcd.io/bbolt"
)

const modsecNoEscalateKey = "modsec:no_escalate_rules"

// The list is stored under both CSM rule numberings and read as the current
// one (see modsec.RuleIDForms).

// GetModSecNoEscalateRules returns the set of ModSecurity rule IDs that should
// NOT escalate to nftables firewall blocks. Stored in the meta bucket.
// An unreadable list is not an empty list: callers must not authorize firewall
// escalation or report all rules enabled when the operator's choices are unknown.
func (db *DB) GetModSecNoEscalateRules() (map[int]bool, error) {
	rules := make(map[int]bool)
	err := db.bolt.View(func(tx *bolt.Tx) error {
		v := tx.Bucket([]byte("meta")).Get([]byte(modsecNoEscalateKey))
		if v == nil {
			return nil
		}
		var ids []int
		if err := json.Unmarshal(v, &ids); err != nil {
			return err
		}
		for _, id := range ids {
			rules[modsec.CanonicalRuleID(id)] = true
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read ModSecurity escalation exclusions: %w", err)
	}
	return rules, nil
}

// SetModSecNoEscalateRules stores the set of rule IDs that should not escalate.
func (db *DB) SetModSecNoEscalateRules(rules map[int]bool) error {
	var ids []int
	for id := range rules {
		ids = appendRuleForms(ids, id)
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		val, err := json.Marshal(ids)
		if err != nil {
			return err
		}
		return tx.Bucket([]byte("meta")).Put([]byte(modsecNoEscalateKey), val)
	})
}

// AddModSecNoEscalateRule atomically adds a single rule ID to the no-escalate set.
// Read-modify-write happens in a single bbolt Update transaction to prevent races.
func (db *DB) AddModSecNoEscalateRule(ruleID int) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("meta"))
		var ids []int
		if v := b.Get([]byte(modsecNoEscalateKey)); v != nil {
			if err := json.Unmarshal(v, &ids); err != nil {
				return fmt.Errorf("read ModSecurity escalation exclusions: %w", err)
			}
		}
		ids = appendRuleForms(ids, ruleID)
		val, err := json.Marshal(ids)
		if err != nil {
			return err
		}
		return b.Put([]byte(modsecNoEscalateKey), val)
	})
}

// RemoveModSecNoEscalateRule atomically removes a single rule ID from the no-escalate set.
func (db *DB) RemoveModSecNoEscalateRule(ruleID int) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("meta"))
		var ids []int
		if v := b.Get([]byte(modsecNoEscalateKey)); v != nil {
			if err := json.Unmarshal(v, &ids); err != nil {
				return fmt.Errorf("read ModSecurity escalation exclusions: %w", err)
			}
		}
		var filtered []int
		for _, id := range ids {
			if modsec.CanonicalRuleID(id) != modsec.CanonicalRuleID(ruleID) {
				filtered = append(filtered, id)
			}
		}
		val, err := json.Marshal(filtered)
		if err != nil {
			return err
		}
		return b.Put([]byte(modsecNoEscalateKey), val)
	})
}

// appendRuleForms adds every number of a rule that ids does not hold yet.
func appendRuleForms(ids []int, ruleID int) []int {
	for _, form := range modsec.RuleIDForms(ruleID) {
		if !slices.Contains(ids, form) {
			ids = append(ids, form)
		}
	}
	return ids
}

// RuleHitStats holds hit count and last-hit time for a ModSecurity rule.
type RuleHitStats struct {
	Hits    int       `json:"hits"`
	LastHit time.Time `json:"last_hit"`
}

type ruleHitData struct {
	Buckets map[string]int `json:"buckets"` // key: "YYYYMMDDHH" → count
	LastHit time.Time      `json:"last_hit"`
}

type modSecPruneItem struct {
	key      []byte
	original []byte
	data     ruleHitData
	remove   bool
}

func modsecHitKey(ruleID int) string {
	return fmt.Sprintf("modsec:hits:%d", ruleID)
}

func hourBucket(t time.Time) string {
	return fmt.Sprintf("%04d%02d%02d%02d", t.Year(), t.Month(), t.Day(), t.Hour())
}

// maxPendingModSecRules is the size of CSM's own rule range.
const maxPendingModSecRules = 1000

// modSecHitWriteDelay is how long a hit may wait in memory; a crash loses at
// most that much. A variable for tests.
var modSecHitWriteDelay = 30 * time.Second

// IncrModSecRuleHit counts one hit of a rule in its hour bucket. Counts reach
// the disk in batches: a client can trigger a rule many times a second, and a
// transaction for each would hold up every other writer.
func (db *DB) IncrModSecRuleHit(ruleID int, timestamp time.Time) {
	ruleID = modsec.CanonicalRuleID(ruleID)
	hit := ruleHitData{Buckets: map[string]int{hourBucket(timestamp): 1}, LastHit: timestamp}
	for {
		added, flush := db.addModSecHits(ruleID, hit)
		if !flush {
			return
		}
		err := db.FlushModSecRuleHits()
		if added || err != nil {
			return
		}
		// Another caller filled the batch first. Try the new batch.
	}
}

// addModSecHits adds counts to the pending ones and makes sure a write is due.
// Only a new rule can trigger a flush, even when a failed write left a full batch.
func (db *DB) addModSecHits(ruleID int, hits ruleHitData) (added, flush bool) {
	db.modSecHitsMu.Lock()
	defer db.modSecHitsMu.Unlock()
	if db.modSecHitsClosed {
		return false, false
	}
	pending, held := db.modSecHits[ruleID]
	if !held && len(db.modSecHits) >= maxPendingModSecRules {
		return false, true
	}
	if db.modSecHits == nil {
		db.modSecHits = make(map[int]ruleHitData)
	}
	pending.add(hits)
	db.modSecHits[ruleID] = pending
	if db.modSecHitsTimer == nil {
		db.modSecHitsTimer = time.AfterFunc(modSecHitWriteDelay, func() { _ = db.FlushModSecRuleHits() })
	}
	return true, !held && len(db.modSecHits) == maxPendingModSecRules
}

func (d *ruleHitData) add(more ruleHitData) {
	if d.Buckets == nil {
		d.Buckets = make(map[string]int)
	}
	for bucket, count := range more.Buckets {
		d.Buckets[bucket] += count
	}
	if more.LastHit.After(d.LastHit) {
		d.LastHit = more.LastHit
	}
}

// dropBefore removes the hours before cutoffBucket.
func (d *ruleHitData) dropBefore(cutoffBucket string) {
	maps.DeleteFunc(d.Buckets, func(bucket string, _ int) bool { return bucket < cutoffBucket })
}

// FlushModSecRuleHits writes the pending counts in one transaction. Counts it
// cannot write stay pending for the next try.
func (db *DB) FlushModSecRuleHits() error {
	return db.flushModSecRuleHits(false)
}

func (db *DB) flushModSecRuleHits(closing bool) error {
	db.modSecFlushMu.Lock()
	defer db.modSecFlushMu.Unlock()

	db.modSecHitsMu.Lock()
	// Seal the final batch before releasing the counter lock. A prior
	// failed flush has already put its hits back under modSecFlushMu.
	if closing {
		db.modSecHitsClosed = true
	}
	hits := db.modSecHits
	db.modSecHits = nil
	if db.modSecHitsTimer != nil {
		db.modSecHitsTimer.Stop()
		db.modSecHitsTimer = nil
	}
	db.modSecHitsMu.Unlock()
	if len(hits) == 0 {
		return nil
	}

	cutoffBucket := hourBucket(time.Now().Add(-24 * time.Hour))
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("meta"))
		for ruleID, pending := range hits {
			key := []byte(modsecHitKey(ruleID))
			var data ruleHitData
			if json.Unmarshal(b.Get(key), &data) != nil {
				data = ruleHitData{} // no row yet, or an unreadable one
			}
			data.add(pending)
			data.dropBefore(cutoffBucket)
			if len(data.Buckets) == 0 {
				if err := b.Delete(key); err != nil {
					return err
				}
				continue
			}
			val, err := json.Marshal(data)
			if err != nil {
				return err
			}
			if err := b.Put(key, val); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil { // does nothing once closed
		for ruleID, pending := range hits {
			db.addModSecHits(ruleID, pending)
		}
	}
	return err
}

// GetModSecRuleHits returns hit counts and last-hit timestamps for all rules
// within the last 24 hours. Prunes older buckets of rules that stopped getting
// hits; a write prunes the others.
// Note: hourly bucket granularity means the window is 24h +/- 1h at boundaries.
func (db *DB) GetModSecRuleHits() map[int]RuleHitStats {
	// Without a write in between, a hit is either on disk or pending.
	db.modSecFlushMu.Lock()
	defer db.modSecFlushMu.Unlock()

	result := make(map[int]RuleHitStats)
	cutoff := time.Now().Add(-24 * time.Hour)
	cutoffBucket := hourBucket(cutoff)
	prefix := []byte("modsec:hits:")

	var toPrune []modSecPruneItem

	// Read pass stays read-only so the common (nothing-to-prune) call never
	// commits a write transaction. Pruning runs in a separate Update only when
	// stale buckets were found.
	_ = db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("meta"))
		c := b.Cursor()

		for k, v := c.Seek(prefix); k != nil && len(k) >= len(prefix) && string(k[:len(prefix)]) == string(prefix); k, v = c.Next() {
			idStr := string(k[len(prefix):])
			ruleID, err := strconv.Atoi(idStr)
			if err != nil {
				continue
			}

			var data ruleHitData
			if json.Unmarshal(v, &data) != nil {
				continue
			}

			total := 0
			needsPrune := false
			for bk, count := range data.Buckets {
				if bk >= cutoffBucket {
					total += count
				} else {
					needsPrune = true
				}
			}

			if needsPrune {
				// bbolt keys/values are only valid inside the tx; deep copy both.
				toPrune = append(toPrune, modSecPruneItem{
					key:      append([]byte(nil), k...),
					original: append([]byte(nil), v...),
					data:     data,
					remove:   total == 0,
				})
			}

			if total > 0 {
				ruleID = modsec.CanonicalRuleID(ruleID)
				stats := result[ruleID]
				stats.Hits += total
				if data.LastHit.After(stats.LastHit) {
					stats.LastHit = data.LastHit
				}
				result[ruleID] = stats
			}
		}
		return nil
	})

	db.modSecHitsMu.Lock()
	for ruleID, pending := range db.modSecHits {
		stats := result[ruleID]
		for bucket, count := range pending.Buckets {
			if bucket >= cutoffBucket {
				stats.Hits += count
			}
		}
		if stats.Hits == 0 {
			continue
		}
		if pending.LastHit.After(stats.LastHit) {
			stats.LastHit = pending.LastHit
		}
		result[ruleID] = stats
	}
	db.modSecHitsMu.Unlock()

	if len(toPrune) == 0 {
		return result
	}

	_ = db.bolt.Update(func(tx *bolt.Tx) error {
		return pruneModSecRuleHits(tx.Bucket([]byte("meta")), toPrune, cutoffBucket)
	})

	return result
}

func pruneModSecRuleHits(bucket *bolt.Bucket, items []modSecPruneItem, cutoffBucket string) error {
	for _, item := range items {
		// A concurrent hit may have rewritten the row after the read pass.
		// Leave it for the next read rather than clobbering the fresh count.
		if !bytes.Equal(bucket.Get(item.key), item.original) {
			continue
		}
		if item.remove {
			if err := bucket.Delete(item.key); err != nil {
				return err
			}
			continue
		}
		item.data.dropBefore(cutoffBucket)
		val, err := json.Marshal(item.data)
		if err != nil {
			return err
		}
		if err := bucket.Put(item.key, val); err != nil {
			return err
		}
	}
	return nil
}
