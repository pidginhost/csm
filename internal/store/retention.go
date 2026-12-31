package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

// timeKeyLowerBound computes the lexicographic lower bound of any TimeKey
// produced for timestamp t. Any TimeKey whose stored time is strictly
// earlier than t sorts before this string; any TimeKey at or after t sorts
// at or above it. Matches the format in TimeKey().
func timeKeyLowerBound(t time.Time) string {
	t = t.UTC()
	return fmt.Sprintf("%04d%02d%02d%02d%02d%02d%09d-0000",
		t.Year(), t.Month(), t.Day(),
		t.Hour(), t.Minute(), t.Second(),
		t.Nanosecond())
}

// SweepHistoryOlderThan deletes history entries whose TimeKey is strictly
// older than cutoff. Returns the number of entries deleted. All work runs
// in a single bbolt transaction so the UI never sees a half-swept state;
// callers pick cutoffs that keep the batch bounded.
func (db *DB) SweepHistoryOlderThan(cutoff time.Time) (int, error) {
	cutoffKey := timeKeyLowerBound(cutoff)
	var deleted int
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("history"))
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, _ := c.First(); k != nil && string(k) < cutoffKey; k, _ = c.First() {
			if err := c.Delete(); err != nil {
				return err
			}
			deleted++
		}
		if deleted == 0 {
			return nil
		}
		if err := bumpHistoryRevision(tx); err != nil {
			return err
		}
		// Decrement the history:count counter without letting it underflow.
		current := 0
		if v := tx.Bucket([]byte("meta")).Get([]byte("history:count")); v != nil {
			_, _ = fmt.Sscanf(string(v), "%d", &current)
		}
		newCount := current - deleted
		if newCount < 0 {
			newCount = 0
		}
		return setCounter(tx, "history:count", newCount)
	})
	return deleted, err
}

// SweepAttackEventsOlderThan deletes attacks:events entries older than
// cutoff and the matching entries from the attacks:events:ip secondary
// index. Returns the number of primary-bucket entries deleted.
func (db *DB) SweepAttackEventsOlderThan(cutoff time.Time) (int, error) {
	cutoffKey := timeKeyLowerBound(cutoff)
	var deleted int
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		primary := tx.Bucket([]byte("attacks:events"))
		secondary := tx.Bucket([]byte("attacks:events:ip"))
		if primary == nil {
			return nil
		}
		var err error
		deleted, err = pruneAttackEvents(primary, secondary, func(k []byte, _ int) bool {
			return string(k) < cutoffKey
		})
		if err != nil || deleted == 0 {
			return err
		}
		current := 0
		if v := tx.Bucket([]byte("meta")).Get([]byte("attacks:events:count")); v != nil {
			_, _ = fmt.Sscanf(string(v), "%d", &current)
		}
		newCount := current - deleted
		if newCount < 0 {
			newCount = 0
		}
		return setCounter(tx, "attacks:events:count", newCount)
	})
	return deleted, err
}

// Size returns the on-disk size of the bbolt file in bytes. bbolt does
// not shrink the file on delete; compare Size() before and after a
// CompactInto call to see how much space would be reclaimed.
func (db *DB) Size() (int64, error) {
	info, err := os.Stat(db.path)
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

// CompactionDue reports whether the state db is worth compacting: large enough
// that the slack matters AND fragmented enough that a compaction would reclaim
// a meaningful fraction. minSizeMB and fillRatio come from Retention config;
// non-positive values disable the check. freeBytes above sizeBytes is clamped
// (used=0) rather than producing a negative fill. Startup compaction and the
// daemon's compaction hint share it so the hint never promises a compaction
// the next start will skip.
func CompactionDue(sizeBytes, freeBytes int64, minSizeMB int, fillRatio float64) bool {
	if minSizeMB <= 0 || fillRatio <= 0 || sizeBytes <= 0 {
		return false
	}
	if sizeBytes < int64(minSizeMB)*1024*1024 {
		return false
	}
	used := sizeBytes - freeBytes
	if used < 0 {
		used = 0
	}
	fill := float64(used) / float64(sizeBytes)
	return fill < fillRatio
}

// FreeBytes returns the number of bytes held by free and pending pages in the
// bbolt freelist -- the space a compaction would reclaim. bbolt never shrinks
// the file on delete, so a large FreeBytes relative to Size means the on-disk
// file is mostly slack and is worth compacting.
func (db *DB) FreeBytes() (int64, error) {
	// FreeAlloc includes free and pending pages using the database's page
	// size. Stats holds bbolt's statistics lock; Info reads the mmap without
	// locking and can race with remapping while the live database grows.
	return int64(db.bolt.Stats().FreeAlloc), nil
}

// CompactInto snapshots the live DB into a fresh bbolt file at dstPath
// using bolt.Compact. Returns the source size and the compacted size
// (both in bytes).
//
// Correctness: bolt.Compact runs a View transaction on src for the
// duration of the walk, so concurrent Update calls on src will either
// land before the walk begins (captured in the snapshot) or after it
// completes (not in the snapshot). It is the caller's job to quiesce
// writers between the CompactInto call and the file rename+reopen that
// promotes the new file; otherwise post-snapshot writes are silently
// dropped during the swap.
//
// txMaxSize caps per-transaction bytes written to the destination (see
// bolt.Compact docs). Zero means "one transaction for the whole copy",
// which is the fastest path for DBs that comfortably fit in memory.
func (db *DB) CompactInto(dstPath string, txMaxSize int64) (srcSize, dstSize int64, err error) {
	if dstPath == "" {
		return 0, 0, errors.New("dst path is empty")
	}
	// Snapshot the src size up front; if bolt.Compact mutates src in ways
	// we didn't anticipate, a concurrent reader still sees consistent
	// numbers.
	srcInfo, statErr := os.Stat(db.path)
	if statErr != nil {
		return 0, 0, fmt.Errorf("stat src: %w", statErr)
	}
	srcSize = srcInfo.Size()

	dst, err := bolt.Open(dstPath, 0600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		// bolt.Open may have created a zero-byte file before failing; clean it up.
		_ = os.Remove(dstPath)
		return srcSize, 0, fmt.Errorf("opening dst: %w", err)
	}

	compactErr := bolt.Compact(dst, db.bolt, txMaxSize)
	if closeErr := dst.Close(); closeErr != nil && compactErr == nil {
		compactErr = fmt.Errorf("closing dst: %w", closeErr)
	}
	if compactErr != nil {
		_ = os.Remove(dstPath)
		return srcSize, 0, compactErr
	}

	dstInfo, err := os.Stat(dstPath)
	if err != nil {
		return srcSize, 0, fmt.Errorf("stat dst: %w", err)
	}
	return srcSize, dstInfo.Size(), nil
}

// firewallCompactName is the compacted firewall database until it replaces the
// live one, and what a preview leaves.
const firewallCompactName = FirewallJournalName + ".compact.tmp"

// CompactFirewall rewrites the firewall database below statePath without its
// free pages, if due says so. path is empty if there was nothing to do, else
// where the result is. The caller holds the state lock and no daemon runs.
func CompactFirewall(statePath string, preview bool, due func(size, free int64) bool) (srcSize, dstSize int64, path string, err error) {
	dir, err := openFirewallDir(statePath)
	if os.IsNotExist(err) {
		return 0, 0, "", nil
	}
	if err != nil {
		return 0, 0, "", err
	}
	defer func() { _ = dir.Close() }()
	if err = dir.Remove(firewallCompactName); err != nil && !os.IsNotExist(err) {
		return 0, 0, "", err
	}
	f, err := dir.OpenFile(FirewallJournalName, os.O_RDWR, 0)
	if os.IsNotExist(err) {
		return 0, 0, "", nil
	}
	if err != nil {
		return 0, 0, "", err
	}
	src, _, err := openFirewallDB(dir, f, journalSnapshot)
	if err != nil {
		return 0, 0, "", fmt.Errorf("opening the firewall database: %w", err)
	}
	defer func() { err = errors.Join(err, src.Close()) }()
	live := filepath.Join(statePath, FirewallJournalPath)
	db := &DB{bolt: src.db, path: live}
	// bbolt counts free pages when a write transaction ends.
	tx, err := src.db.Begin(true)
	if err != nil {
		return 0, 0, "", err
	}
	if err = tx.Rollback(); err != nil {
		return 0, 0, "", err
	}
	size, err := db.Size()
	if err != nil {
		return 0, 0, "", err
	}
	free, err := db.FreeBytes()
	if err != nil || !due(size, free) {
		return 0, 0, "", err
	}
	tmp := filepath.Join(filepath.Dir(live), firewallCompactName)
	if srcSize, dstSize, err = db.CompactInto(tmp, 0); err != nil {
		return 0, 0, "", fmt.Errorf("compacting the firewall database: %w", err)
	}
	if preview {
		return srcSize, dstSize, tmp, nil
	}
	if err = dir.ReplaceTo(firewallCompactName, dir, FirewallJournalName); err != nil {
		return 0, 0, "", errors.Join(err, dir.Remove(firewallCompactName))
	}
	return srcSize, dstSize, live, dir.Sync()
}

// SweepReputationOlderThan deletes reputation entries whose CheckedAt is
// strictly older than cutoff. The bucket is keyed by IP and not by time,
// so the sweep inspects each value; malformed rows are skipped rather than
// aborting the sweep.
func (db *DB) SweepReputationOlderThan(cutoff time.Time) (int, error) {
	var deleted int
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("reputation"))
		if b == nil {
			return nil
		}
		var stale [][]byte
		if err := b.ForEach(func(k, v []byte) error {
			var e ReputationEntry
			// Malformed rows are skipped: a bad Unmarshal here must not
			// abort the sweep for the rest of the bucket. Expressed as
			// "proceed only when the row parses and is stale" so the
			// happy path stays on the left of the guard.
			if err := json.Unmarshal(v, &e); err == nil && e.CheckedAt.Before(cutoff) {
				// Copy k because the slice is only valid for the
				// duration of the callback.
				stale = append(stale, append([]byte(nil), k...))
			}
			return nil
		}); err != nil {
			return err
		}
		for _, k := range stale {
			if err := b.Delete(k); err != nil {
				return err
			}
			deleted++
		}
		return nil
	})
	return deleted, err
}
