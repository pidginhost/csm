package store

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

// Threat entry sources. Rows written before source tagging existed carry
// an empty Source; Expired classifies those by their reason text.
const (
	ThreatSourceOperator  = "operator"
	ThreatSourceAutoBlock = "autoblock"
)

// legacyOperatorReasonPrefixes identifies pre-source-tagging rows added by a
// human. The Web UI manual/bulk block handlers are the only operator-facing
// writers this bucket ever had and they always used these exact reason
// strings; flat-file migration appended a "[YYYY-MM-DD]" suffix, hence the
// prefix match. Every other legacy row came from the temporary auto-block
// path, which historically wrote no-expiry rows that re-flagged the IP on
// every access after the block lapsed (permablock loop).
var legacyOperatorReasonPrefixes = []string{
	"Manually blocked via CSM Web UI",
	"Bulk blocked via CSM Web UI",
	"Permanently blocked via CSM Web UI",
	"Bulk permanently blocked via CSM Web UI",
}

// PermanentBlockEntry represents an IP blocked by the threat system.
// A zero ExpiresAt on an operator row means the row never expires. Auto-block
// rows must carry a real expiry; a zero expiry is treated as lapsed so it
// cannot become permanent reputation evidence.
type PermanentBlockEntry struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	BlockedAt time.Time `json:"blocked_at"`
	Source    string    `json:"source,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// Expired reports whether the entry should no longer count as a live
// threat. Legacy rows (no source, no expiry) that do not match a known
// operator reason are treated as expired: they were written by the old
// temporary auto-block path and keeping them alive re-creates the
// permablock loop on upgraded hosts.
func (e PermanentBlockEntry) Expired(now time.Time) bool {
	if e.Source == ThreatSourceAutoBlock && e.ExpiresAt.IsZero() {
		return true
	}
	if !e.ExpiresAt.IsZero() {
		return !e.ExpiresAt.After(now)
	}
	if e.Source != "" {
		return false
	}
	for _, prefix := range legacyOperatorReasonPrefixes {
		if strings.HasPrefix(e.Reason, prefix) {
			return false
		}
	}
	return true
}

// WhitelistEntry represents an IP that should bypass threat checks.
type WhitelistEntry struct {
	IP        string    `json:"ip"`
	ExpiresAt time.Time `json:"expires_at"`
	Permanent bool      `json:"permanent"`
}

// AddPermanentBlock adds an IP to the block list as a never-expiring
// operator entry. Only increments threats:count if the key is new.
// Overwrites any temp entry for the same IP: an explicit operator block
// upgrades it to permanent.
func (db *DB) AddPermanentBlock(ip, reason string) error {
	return db.putThreatEntry(PermanentBlockEntry{
		IP:        ip,
		Reason:    reason,
		BlockedAt: time.Now(),
		Source:    ThreatSourceOperator,
	})
}

// AddTempBlock records an auto-blocked IP with an expiry matching the
// firewall block, so the entry lapses together with the block instead of
// flagging the IP forever. A zero expiresAt is deliberately ignored: an
// auto-block-sourced threat row must never become permanent evidence.
// Never downgrades an existing permanent row, and never shortens a longer
// temp expiry already on file. Only increments threats:count if the key is
// new.
func (db *DB) AddTempBlock(ip, reason string, expiresAt time.Time) error {
	return db.addExpiringThreat(ip, reason, ThreatSourceAutoBlock, expiresAt)
}

// AddOperatorTempBlock records a timed operator block (for example the Web
// UI 24h block) with the same expiry as the firewall block. The row carries
// the operator source but lapses with the block, so a mistaken timed block
// cannot turn into permanent reputation evidence. Same guards as
// AddTempBlock: zero expiry ignored, permanent rows never downgraded, longer
// live expiries never shortened.
func (db *DB) AddOperatorTempBlock(ip, reason string, expiresAt time.Time) error {
	return db.addExpiringThreat(ip, reason, ThreatSourceOperator, expiresAt)
}

// AddAppliedTempBlock records one admission outcome without rewriting a repeat.
func (db *DB) AddAppliedTempBlock(ip, reason string, expiresAt time.Time) error {
	return db.AddAppliedTempBlocks([]PermanentBlockEntry{{IP: ip, Reason: reason, ExpiresAt: expiresAt}})
}

// AddAppliedTempBlocks commits one delivery batch together. No-op rows do not
// change their timestamp, counters or undo entries created after the block.
func (db *DB) AddAppliedTempBlocks(entries []PermanentBlockEntry) error {
	if len(entries) == 0 {
		return nil
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		for _, entry := range entries {
			if !time.Now().Before(entry.ExpiresAt) {
				continue
			}
			if err := addExpiringThreatTx(tx, entry.IP, entry.Reason, ThreatSourceAutoBlock, entry.ExpiresAt, true); err != nil {
				return err
			}
		}
		return nil
	})
}

func (db *DB) addExpiringThreat(ip, reason, source string, expiresAt time.Time) error {
	if expiresAt.IsZero() {
		return nil
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		return addExpiringThreatTx(tx, ip, reason, source, expiresAt, false)
	})
}

func addExpiringThreatTx(tx *bolt.Tx, ip, reason, source string, expiresAt time.Time, replay bool) error {
	if !replay {
		if err := invalidateUndoTargets(tx, []string{ip}); err != nil {
			return err
		}
	}
	b := tx.Bucket([]byte("threats"))

	entry := PermanentBlockEntry{
		IP:        ip,
		Reason:    reason,
		BlockedAt: time.Now(),
		Source:    source,
		ExpiresAt: expiresAt,
	}

	existing := b.Get([]byte(ip))
	if existing != nil {
		var cur PermanentBlockEntry
		decodeErr := json.Unmarshal(existing, &cur)
		if replay && decodeErr == nil && cur.Source == source && cur.Reason == reason && cur.ExpiresAt.Equal(expiresAt) {
			return nil
		}
		if decodeErr == nil && !cur.Expired(time.Now()) {
			if cur.ExpiresAt.IsZero() {
				return nil
			}
			if cur.ExpiresAt.After(expiresAt) {
				return nil
			}
		}
	}

	if replay {
		if err := invalidateUndoTargets(tx, []string{ip}); err != nil {
			return err
		}
	}
	val, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if err := b.Put([]byte(ip), val); err != nil {
		return err
	}
	if existing == nil {
		return incrCounter(tx, "threats:count", 1)
	}
	return nil
}

// putThreatEntry writes an entry as-is. Only increments threats:count if
// the key is new. Migration uses it directly so flat-file rows keep their
// empty Source and stay subject to legacy classification in Expired;
// routing them through AddPermanentBlock would stamp them as operator rows
// and bless historical auto-block poison as permanent.
func (db *DB) putThreatEntry(entry PermanentBlockEntry) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		if err := invalidateUndoTargets(tx, []string{entry.IP}); err != nil {
			return err
		}
		return putThreatEntryTx(tx, entry)
	})
}

func putThreatEntryTx(tx *bolt.Tx, entry PermanentBlockEntry) error {
	b := tx.Bucket([]byte("threats"))

	isNew := b.Get([]byte(entry.IP)) == nil

	val, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if err := b.Put([]byte(entry.IP), val); err != nil {
		return err
	}

	if isNew {
		return incrCounter(tx, "threats:count", 1)
	}
	return nil
}

// PruneExpiredThreats deletes threat entries whose lifetime has lapsed,
// including legacy no-source auto-block rows (see Expired). Returns the
// count removed. Collect-then-delete because bbolt forbids mutation during
// ForEach iteration.
func (db *DB) PruneExpiredThreats() int {
	var removed int
	now := time.Now()

	updateErr := boltUpdate(db.bolt, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("threats"))

		var toDelete [][]byte
		_ = b.ForEach(func(k, v []byte) error {
			var entry PermanentBlockEntry
			if json.Unmarshal(v, &entry) != nil {
				return nil //nolint:nilerr // skip corrupt entry
			}
			if entry.Expired(now) {
				keyCopy := make([]byte, len(k))
				copy(keyCopy, k)
				toDelete = append(toDelete, keyCopy)
			}
			return nil
		})

		for _, k := range toDelete {
			if err := b.Delete(k); err != nil {
				return err
			}
			removed++
		}

		if removed == 0 {
			return nil
		}
		// Clamp instead of blind decrement: a bulk prune of legacy rows
		// surfaces any historical counter drift at scale, and the counter
		// must never go negative.
		current := 0
		if v := tx.Bucket([]byte("meta")).Get([]byte("threats:count")); v != nil {
			_, _ = fmt.Sscanf(string(v), "%d", &current)
		}
		newCount := current - removed
		if newCount < 0 {
			newCount = 0
		}
		return setCounter(tx, "threats:count", newCount)
	})

	return committedCount("threats", updateErr, removed)
}

// RemovePermanentBlock removes an IP from the permanent block list and decrements the count.
func (db *DB) RemovePermanentBlock(ip string) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		if err := invalidateUndoTargets(tx, []string{ip}); err != nil {
			return err
		}
		b := tx.Bucket([]byte("threats"))
		if b.Get([]byte(ip)) == nil {
			return nil
		}
		if err := b.Delete([]byte(ip)); err != nil {
			return err
		}
		return incrCounter(tx, "threats:count", -1)
	})
}

// TiedToFirewallBlock reports whether the entry only lives as long as a
// firewall block: auto-block rows and any row carrying an expiry (timed
// operator blocks). Never-expiring operator rows and legacy no-source rows
// are standalone evidence.
func (e PermanentBlockEntry) TiedToFirewallBlock() bool {
	return e.Source == ThreatSourceAutoBlock || !e.ExpiresAt.IsZero()
}

// RemoveTemporaryBlock deletes the threat row for ip only when it is tied to
// a firewall block (see TiedToFirewallBlock). Never-expiring operator rows
// and legacy no-source rows are left untouched, so a firewall-only unblock
// never silently clears an operator's deliberate permanent block. Stale
// timed rows would otherwise keep re-flagging the IP via ip_reputation.
// Returns whether a row was removed. The read and delete run in one
// transaction so a concurrent upgrade to a permanent row cannot be clobbered.
func (db *DB) RemoveTemporaryBlock(ip string) (bool, error) {
	removed := false
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		if err := invalidateUndoTargets(tx, []string{ip}); err != nil {
			return err
		}
		b := tx.Bucket([]byte("threats"))
		v := b.Get([]byte(ip))
		if v == nil {
			return nil
		}
		var entry PermanentBlockEntry
		if json.Unmarshal(v, &entry) != nil {
			return nil //nolint:nilerr // skip corrupt entry
		}
		if !entry.TiedToFirewallBlock() {
			return nil
		}
		if err := b.Delete([]byte(ip)); err != nil {
			return err
		}
		removed = true
		return incrCounter(tx, "threats:count", -1)
	})
	return removed, err
}

// RemoveAutoBlockIfUnchanged removes only the automatic evidence observed
// before a central lift. A later write retains its counter and undo history.
func (db *DB) RemoveAutoBlockIfUnchanged(expected PermanentBlockEntry) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("threats"))
		v := b.Get([]byte(expected.IP))
		if v == nil {
			return nil
		}
		var row PermanentBlockEntry
		if err := json.Unmarshal(v, &row); err != nil {
			return err
		}
		if row.Source != ThreatSourceAutoBlock || row.Reason != expected.Reason ||
			!row.BlockedAt.Equal(expected.BlockedAt) || !row.ExpiresAt.Equal(expected.ExpiresAt) {
			return nil
		}
		if err := invalidateUndoTargets(tx, []string{expected.IP}); err != nil {
			return err
		}
		if err := b.Delete([]byte(expected.IP)); err != nil {
			return err
		}
		return incrCounter(tx, "threats:count", -1)
	})
}

// GetPermanentBlock looks up a permanent block entry by IP.
// Returns the entry and true if found, or a zero value and false if not.
func (db *DB) GetPermanentBlock(ip string) (PermanentBlockEntry, bool) {
	entry, found, _ := db.ReadPermanentBlock(ip)
	return entry, found
}

// ReadPermanentBlock distinguishes missing evidence from a failed read.
func (db *DB) ReadPermanentBlock(ip string) (PermanentBlockEntry, bool, error) {
	var entry PermanentBlockEntry
	var found bool
	err := db.bolt.View(func(tx *bolt.Tx) error {
		v := tx.Bucket([]byte("threats")).Get([]byte(ip))
		if v == nil {
			return nil
		}
		if err := json.Unmarshal(v, &entry); err != nil {
			return err
		}
		found = true
		return nil
	})
	return entry, found, err
}

// AllPermanentBlocks returns all entries in the permanent block list
// (including expired ones - callers filter via Expired).
func (db *DB) AllPermanentBlocks() []PermanentBlockEntry {
	var entries []PermanentBlockEntry

	_ = db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("threats"))
		return b.ForEach(func(k, v []byte) error {
			var entry PermanentBlockEntry
			if json.Unmarshal(v, &entry) != nil {
				return nil //nolint:nilerr // skip corrupt entry
			}
			entries = append(entries, entry)
			return nil
		})
	})

	return entries
}

// AddWhitelistEntry adds an IP to the whitelist.
func (db *DB) AddWhitelistEntry(ip string, expiresAt time.Time, permanent bool) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		if err := invalidateUndoTargets(tx, []string{ip}); err != nil {
			return err
		}
		return putWhitelistEntry(tx, WhitelistEntry{IP: ip, ExpiresAt: expiresAt, Permanent: permanent})
	})
}

func putWhitelistEntry(tx *bolt.Tx, entry WhitelistEntry) error {
	val, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	return tx.Bucket([]byte("threats:whitelist")).Put([]byte(entry.IP), val)
}

// ThreatChange replaces the observed evidence after a firewall change.
// A nil timestamp expects no live block. A nil block clears the evidence.
// Leave Whitelist nil for actions that only change blocks.
type ThreatChange struct {
	ExpectedAt *time.Time
	Block      *PermanentBlockEntry
	Whitelist  *WhitelistChange
}

// WhitelistChange uses nil for absence and a zero deadline for permanence.
type WhitelistChange struct {
	Before, After *time.Time
}

func (w WhitelistChange) apply(tx *bolt.Tx, ip string, now time.Time) error {
	b := tx.Bucket([]byte("threats:whitelist"))
	var entry WhitelistEntry
	if raw := b.Get([]byte(ip)); raw != nil {
		if err := json.Unmarshal(raw, &entry); err != nil {
			return err
		}
	}
	live := entry.Permanent || entry.ExpiresAt.After(now)
	expected := w.Before != nil && (w.Before.IsZero() || w.Before.After(now))
	if live != expected || live && (entry.Permanent != w.Before.IsZero() || !entry.ExpiresAt.Equal(*w.Before)) {
		return fmt.Errorf("whitelist entry changed since the action")
	}
	if w.After == nil {
		return b.Delete([]byte(ip))
	}
	return putWhitelistEntry(tx, WhitelistEntry{IP: ip, ExpiresAt: *w.After, Permanent: w.After.IsZero()})
}

// ApplyThreatChange checks and replaces both records in the same transaction.
// Refusing a stale change also leaves the address's undo history intact.
func (db *DB) ApplyThreatChange(ip string, change ThreatChange) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		now := time.Now()
		b := tx.Bucket([]byte("threats"))
		raw := b.Get([]byte(ip))
		var row PermanentBlockEntry
		if raw != nil {
			if err := json.Unmarshal(raw, &row); err != nil {
				return err
			}
		}
		live := raw != nil && !row.Expired(now)
		if live != (change.ExpectedAt != nil) || live && !row.BlockedAt.Equal(*change.ExpectedAt) {
			return fmt.Errorf("threat evidence changed since the action")
		}
		if change.Whitelist != nil {
			if err := change.Whitelist.apply(tx, ip, now); err != nil {
				return err
			}
		}
		if err := invalidateUndoTargets(tx, []string{ip}); err != nil {
			return err
		}
		if change.Block != nil {
			entry := *change.Block
			entry.IP, entry.BlockedAt = ip, now
			return putThreatEntryTx(tx, entry)
		}
		if raw == nil {
			return nil
		}
		if err := b.Delete([]byte(ip)); err != nil {
			return err
		}
		return incrCounter(tx, "threats:count", -1)
	})
}

// RemoveWhitelistEntry removes an IP from the whitelist.
func (db *DB) RemoveWhitelistEntry(ip string) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		if err := invalidateUndoTargets(tx, []string{ip}); err != nil {
			return err
		}
		b := tx.Bucket([]byte("threats:whitelist"))
		return b.Delete([]byte(ip))
	})
}

// IsWhitelisted checks if an IP is whitelisted and not expired.
func (db *DB) IsWhitelisted(ip string) bool {
	var whitelisted bool

	_ = db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("threats:whitelist"))
		v := b.Get([]byte(ip))
		if v == nil {
			return nil
		}
		var entry WhitelistEntry
		if json.Unmarshal(v, &entry) != nil {
			return nil //nolint:nilerr // skip corrupt entry
		}
		if entry.Permanent || entry.ExpiresAt.After(time.Now()) {
			whitelisted = true
		}
		return nil
	})

	return whitelisted
}

// ListWhitelist returns all whitelist entries (including expired - caller filters).
func (db *DB) ListWhitelist() []WhitelistEntry {
	entries, _ := db.ReadWhitelist()
	return entries
}

// ReadWhitelist keeps readable entries for local lookups, but reports an
// incomplete list so callers that require a definite absence can refuse.
func (db *DB) ReadWhitelist() ([]WhitelistEntry, error) {
	var entries []WhitelistEntry
	var decodeErr error
	err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("threats:whitelist"))
		if b == nil {
			return bolterrors.ErrBucketNotFound
		}
		return b.ForEach(func(k, v []byte) error {
			var entry WhitelistEntry
			if err := json.Unmarshal(v, &entry); err != nil {
				decodeErr = err
				return nil //nolint:nilerr // keep reading; the caller gets decodeErr
			}
			if net.ParseIP(entry.IP) == nil {
				decodeErr = fmt.Errorf("invalid whitelist address")
				return nil
			}
			if entry.IP != string(k) {
				decodeErr = fmt.Errorf("whitelist entry does not match its key")
				// Recover a misplaced address only if it has no readable
				// row of its own. Otherwise its expiry depends on key order.
				var own WhitelistEntry
				if raw := b.Get([]byte(entry.IP)); raw != nil && json.Unmarshal(raw, &own) == nil && own.IP == entry.IP {
					return nil
				}
			}
			entries = append(entries, entry)
			return nil
		})
	})
	if err != nil {
		return entries, err
	}
	return entries, decodeErr
}

// PruneExpiredWhitelist deletes expired non-permanent whitelist entries.
// Returns the count of entries removed. Uses a collect-then-delete pattern
// because bbolt does not allow mutation during ForEach iteration.
func (db *DB) PruneExpiredWhitelist() int {
	var removed int
	now := time.Now()

	updateErr := boltUpdate(db.bolt, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("threats:whitelist"))

		// Collect keys to delete.
		var toDelete [][]byte
		_ = b.ForEach(func(k, v []byte) error {
			var entry WhitelistEntry
			if json.Unmarshal(v, &entry) != nil {
				return nil //nolint:nilerr // skip corrupt entry
			}
			if !entry.Permanent && !entry.ExpiresAt.After(now) {
				keyCopy := make([]byte, len(k))
				copy(keyCopy, k)
				toDelete = append(toDelete, keyCopy)
			}
			return nil
		})

		// Delete collected keys.
		for _, k := range toDelete {
			if err := b.Delete(k); err != nil {
				return err
			}
			removed++
		}

		return nil
	})

	return committedCount("whitelist", updateErr, removed)
}
