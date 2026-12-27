package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"
)

// maxAttackEvents is the maximum number of attack events to retain.
// It is a var (not const) so tests can override it.
var maxAttackEvents = 100_000

// AttackEvent is the store-layer representation of an attack event.
type AttackEvent struct {
	Timestamp  time.Time `json:"timestamp"`
	IP         string    `json:"ip"`
	AttackType string    `json:"attack_type"`
	CheckName  string    `json:"check_name"`
	Severity   int       `json:"severity"`
	Account    string    `json:"account,omitempty"`
	Message    string    `json:"message,omitempty"`
}

// MailEvidence is what CSM learned about an address as a mail sender:
// mail login attacks and the spam verdicts of its scanned messages.
// Masses are decayed to MassAt.
type MailEvidence struct {
	AuthAttacks    int       `json:"auth_attacks,omitempty"`
	LastAuthAttack time.Time `json:"last_auth_attack,omitzero"`
	Spam           int       `json:"spam,omitempty"`
	Ham            int       `json:"ham,omitempty"`
	SpamMass       float64   `json:"spam_mass,omitempty"`
	HamMass        float64   `json:"ham_mass,omitempty"`
	MassAt         time.Time `json:"mass_at,omitzero"`
	LastSpam       time.Time `json:"last_spam,omitzero"`
}

// IPRecord is the store-layer representation of an IP attack record.
type IPRecord struct {
	IP                  string         `json:"ip"`
	FirstSeen           time.Time      `json:"first_seen"`
	LastSeen            time.Time      `json:"last_seen"`
	EventCount          int            `json:"event_count"`
	AttackCounts        map[string]int `json:"attack_counts,omitempty"`
	Accounts            map[string]int `json:"accounts,omitempty"`
	AuthSuccessAccounts map[string]int `json:"auth_success_accounts,omitempty"`
	ThreatScore         int            `json:"threat_score"`
	AutoBlocked         bool           `json:"auto_blocked,omitempty"`
	Mail                *MailEvidence  `json:"mail,omitempty"`
	// NeedsRewrite marks retired persisted state even when rescoring leaves
	// the score unchanged. It is load metadata, never part of the record.
	NeedsRewrite bool `json:"-"`
}

func (r *IPRecord) UnmarshalJSON(data []byte) error {
	type record IPRecord
	var decoded record
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for _, key := range []string{"brute_force_window_start", "brute_force_window_count", "brute_force_sustained_at"} {
		if _, ok := fields[key]; ok {
			decoded.NeedsRewrite = true
			break
		}
	}
	*r = IPRecord(decoded)
	return nil
}

// RecordAttackEvent stores one attack event; see RecordAttackEvents.
func (db *DB) RecordAttackEvent(event AttackEvent, counter int) error {
	refused, err := db.RecordAttackEvents([]AttackEvent{event}, counter)
	return errors.Join(append(refused, err)...)
}

// RecordAttackEvents inserts events into both the primary bucket
// (attacks:events, keyed by TimeKey) and the secondary index bucket
// (attacks:events:ip, keyed by IP/TimeKey) in one transaction, so a batch
// costs one sync. It adds them to the event counter and prunes the oldest
// entries if the count exceeds maxAttackEvents. An event that cannot be stored
// is refused, its error is in the first result, and the rest stays intact. The
// second result means that nothing was stored.
func (db *DB) RecordAttackEvents(events []AttackEvent, counter int) ([]error, error) {
	var refused []error
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		primary := tx.Bucket([]byte("attacks:events"))
		writer := newTimeKeyWriter(primary)
		secondary := tx.Bucket([]byte("attacks:events:ip"))

		for i, event := range events {
			val, err := json.Marshal(event)
			if err != nil {
				refused = append(refused, err)
				continue
			}

			// Callers restart the counter for each batch. Reserve an unused
			// primary key in this write transaction so an index never loses its event.
			key := TimeKey(event.Timestamp, counter+i)
			for next := counter + i + 1; primary.Get([]byte(key)) != nil; next++ {
				key = TimeKey(event.Timestamp, next)
			}

			// The index only needs the key; the event itself lives in the
			// primary bucket. It goes first because only its key can be too long.
			if err := secondary.Put([]byte(event.IP+"/"+key), []byte{}); err != nil {
				refused = append(refused, err)
				continue
			}
			if err := writer.put([]byte(key), val); err != nil {
				return err
			}
		}
		writer.settle()

		if err := incrCounter(tx, "attacks:events:count", len(events)-len(refused)); err != nil {
			return err
		}

		// Prune oldest entries if count exceeds maxAttackEvents.
		meta := tx.Bucket([]byte("meta"))
		var count int
		if v := meta.Get([]byte("attacks:events:count")); v != nil {
			_, _ = fmt.Sscanf(string(v), "%d", &count)
		}
		if count <= maxAttackEvents {
			return nil
		}
		c := primary.Cursor()
		k, v := c.First()
		for excess := count - maxAttackEvents; k != nil && excess > 0; excess-- {
			if err := deleteAttackEvent(c, secondary, k, v); err != nil {
				return err
			}
			// Re-seek after delete (bbolt cursor behavior).
			k, v = c.First()
		}
		return setCounter(tx, "attacks:events:count", maxAttackEvents)
	})
	return refused, err
}

// deleteAttackEvent removes the event under the cursor and its index entry.
// A damaged row names no address, so only the row goes: readers skip an index
// entry without one, and an error would keep the row and block the caller.
func deleteAttackEvent(c *bolt.Cursor, secondary *bolt.Bucket, k, v []byte) error {
	var ev AttackEvent
	if json.Unmarshal(v, &ev) == nil {
		if err := secondary.Delete([]byte(ev.IP + "/" + string(k))); err != nil {
			return err
		}
	}
	return c.Delete()
}

// QueryAttackEvents returns up to limit attack events for the given IP,
// newest-first. It walks the secondary index backwards from the end of the
// IP's key range and resolves each entry in the primary bucket.
func (db *DB) QueryAttackEvents(ip string, limit int) []AttackEvent {
	var results []AttackEvent
	prefix := []byte(ip + "/")

	_ = db.bolt.View(func(tx *bolt.Tx) error {
		primary := tx.Bucket([]byte("attacks:events"))
		c := tx.Bucket([]byte("attacks:events:ip")).Cursor()

		var v []byte
		k, _ := c.Seek(append(append([]byte(nil), prefix...), 0xff))
		if k == nil {
			k, v = c.Last()
		} else {
			k, v = c.Prev()
		}
		for ; k != nil && bytes.HasPrefix(k, prefix) && len(results) < limit; k, v = c.Prev() {
			if ev, ok := resolveIndexedAttackEvent(primary, ip, k[len(prefix):], v); ok {
				results = append(results, ev)
			}
		}
		return nil
	})

	return results
}

// resolveIndexedAttackEvent reads the event an index entry points at. Index
// entries written by earlier builds carry their own copy of the event, which
// is used when the primary row is gone or now holds another address's event.
func resolveIndexedAttackEvent(primary *bolt.Bucket, ip string, timeKey, indexValue []byte) (AttackEvent, bool) {
	if raw := primary.Get(timeKey); raw != nil {
		var ev AttackEvent
		if json.Unmarshal(raw, &ev) == nil && ev.IP == ip {
			return ev, true
		}
	}
	if len(indexValue) > 0 {
		var ev AttackEvent
		if json.Unmarshal(indexValue, &ev) == nil && ev.IP == ip {
			return ev, true
		}
	}
	return AttackEvent{}, false
}

// IPRecordTx writes IP records inside one UpdateIPRecords transaction.
type IPRecordTx struct{ b *bolt.Bucket }

// UpdateIPRecords runs fn in one transaction on the attacks:records bucket,
// so a batch of saves and deletes costs one sync however large it is. A
// record that Save or Delete refuses leaves the rest of the batch intact;
// an error returned by fn discards the whole batch.
func (db *DB) UpdateIPRecords(fn func(*IPRecordTx) error) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		return fn(&IPRecordTx{b: tx.Bucket([]byte("attacks:records"))})
	})
}

// Save stores record keyed by its IP.
func (w *IPRecordTx) Save(record IPRecord) error {
	val, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return w.b.Put([]byte(record.IP), val)
}

// Delete removes the record stored for ip.
func (w *IPRecordTx) Delete(ip string) error {
	return w.b.Delete([]byte(ip))
}

// SaveIPRecord stores an IP record in the attacks:records bucket, keyed by IP.
func (db *DB) SaveIPRecord(record IPRecord) error {
	return db.UpdateIPRecords(func(w *IPRecordTx) error { return w.Save(record) })
}

// LoadIPRecord retrieves an IP record from the attacks:records bucket.
// Returns the record and true if found, or a zero value and false if not.
func (db *DB) LoadIPRecord(ip string) (IPRecord, bool) {
	var record IPRecord
	var found bool

	_ = db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("attacks:records"))
		v := b.Get([]byte(ip))
		if v == nil {
			return nil
		}
		if json.Unmarshal(v, &record) != nil {
			return nil //nolint:nilerr // skip corrupt entry
		}
		found = true
		return nil
	})

	return record, found
}

// LoadAllIPRecords returns all IP records from the attacks:records bucket.
func (db *DB) LoadAllIPRecords() map[string]*IPRecord {
	records := make(map[string]*IPRecord)

	_ = db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("attacks:records"))
		return b.ForEach(func(k, v []byte) error {
			var record IPRecord
			if json.Unmarshal(v, &record) != nil {
				return nil //nolint:nilerr // skip corrupt entry
			}
			records[string(k)] = &record
			return nil
		})
	})

	return records
}

// DeleteIPRecord removes an IP record from the attacks:records bucket.
func (db *DB) DeleteIPRecord(ip string) error {
	return db.UpdateIPRecords(func(w *IPRecordTx) error { return w.Delete(ip) })
}

// ReadAllAttackEvents returns all attack events from the primary bucket.
// Used for stats computation (hourly/daily bucketing).
func (db *DB) ReadAllAttackEvents() []AttackEvent {
	var events []AttackEvent
	_ = db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("attacks:events"))
		return b.ForEach(func(k, v []byte) error {
			var ev AttackEvent
			if json.Unmarshal(v, &ev) != nil {
				return nil //nolint:nilerr // skip corrupt entry
			}
			events = append(events, ev)
			return nil
		})
	})
	return events
}
