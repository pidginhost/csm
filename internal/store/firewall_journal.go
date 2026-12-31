package store

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/safepath"
	bolt "go.etcd.io/bbolt"
)

// FirewallJournalName is the firewall database, beside state.json.
const FirewallJournalName = "firewall.db"

const firewallJournalTemp = ".csm-journal-"

// FirewallJournalPath is its place below the state directory.
const FirewallJournalPath = "firewall/" + FirewallJournalName

// maxClosedFirewallActions bounds the settled history.
const maxClosedFirewallActions = 1000

var (
	journalActions     = []byte("actions")     // ID -> record
	journalOrder       = []byte("order")       // creation time and ID
	journalOpen        = []byte("open")        // IDs without an outcome
	journalUndelivered = []byte("undelivered") // IDs whose audit is due
	journalUndoing     = []byte("undoing")     // original ID -> open undo ID
	journalBuckets     = [][]byte{journalActions, journalOrder, journalOpen, journalUndelivered, journalUndoing}
)

// FirewallDB holds the action journal, the saved rows and the firewall clock
// in one root-only file, so a fault in it cannot reach csm.db.
type FirewallDB struct {
	db      *bolt.DB
	dir     *safepath.Dir // pinned with the database, nil for an archive
	openAs  string        // its key in openFirewalls
	rowsMu  sync.Mutex    // one change of the rows or the copies at a time
	rows    atomic.Pointer[firewallRows]
	rowsErr error // a revision lookup must not advertise known corrupt rows
	copies  firewallCopies
}

var _ firewall.Journal = (*FirewallDB)(nil)

func (j *FirewallDB) Close() error {
	j.rowsMu.Lock()
	defer j.rowsMu.Unlock()
	// A package downgrade can follow a clean stop immediately. Publish
	// the last row rename durably while we still hold the database lock.
	if j.dir != nil {
		j.copies.syncErr = syncCopyDirectory(j.dir)
	}
	openFirewalls.CompareAndDelete(j.openAs, j)
	j.rows.Store(nil)
	j.rowsErr = nil
	err := j.db.Close()
	if j.dir != nil {
		err = errors.Join(j.copies.syncErr, err, j.dir.Close())
		j.dir = nil
	}
	return err
}

func (j *FirewallDB) updateJournal(fn func(*bolt.Tx) error) error {
	return j.db.Update(func(tx *bolt.Tx) error {
		if err := checkFirewallFormat(tx); err != nil {
			return err
		}
		return fn(tx)
	})
}

// A missing index entry can hide work from recovery or let a sweep drop it.
// Check both membership and counts so extra keys cannot reach the cursors.
func checkJournalRecords(tx *bolt.Tx) error {
	for _, name := range journalBuckets {
		if tx.Bucket(name) == nil {
			return fmt.Errorf("%w: missing %s bucket", errDamagedJournal, name)
		}
	}
	order, open := tx.Bucket(journalOrder), tx.Bucket(journalOpen)
	due, undoing := tx.Bucket(journalUndelivered), tx.Bucket(journalUndoing)
	var records, pending, audits, claims int
	err := tx.Bucket(journalActions).ForEach(func(id, _ []byte) error {
		rec, err := readJournalRecord(tx, string(id))
		if err != nil {
			return fmt.Errorf("%w: %w", errDamagedJournal, err)
		}
		records++
		if order.Get(journalOrderKey(rec)) == nil || rec.Open() != (open.Get(id) != nil) || rec.AuditPending != (due.Get(id) != nil) {
			return fmt.Errorf("%w: inconsistent action index", errDamagedJournal)
		}
		if rec.Open() {
			pending++
		}
		if rec.AuditPending {
			audits++
		}
		if of := rec.Request.UndoOf; of != "" && rec.Open() {
			original, err := readJournalRecord(tx, of)
			if err != nil || original.Phase != firewall.JournalApplied || original.UndoneBy != "" ||
				string(undoing.Get([]byte(of))) != rec.Request.ID {
				return fmt.Errorf("%w: inconsistent undo reservation", errDamagedJournal)
			}
			claims++
		}
		return nil
	})
	if err != nil {
		return err
	}
	if order.Stats().KeyN != records || open.Stats().KeyN != pending || due.Stats().KeyN != audits || undoing.Stats().KeyN != claims {
		return fmt.Errorf("%w: stray index entries", errDamagedJournal)
	}
	return nil
}

func validJournalRecord(rec firewall.JournalRecord) bool {
	if rec.Request.ID == "" || !utf8.ValidString(rec.Request.ID) || rec.UndoneBy != "" && rec.Phase != firewall.JournalApplied {
		return false
	}
	switch rec.Phase {
	case firewall.JournalPlanned:
		return rec.Version == 1 && !rec.AuditPending
	case firewall.JournalUnknown:
		return rec.Version == 2
	case firewall.JournalApplied, firewall.JournalFailed, firewall.JournalSuperseded:
		// Only an intervening unknown outcome adds a third version.
		return rec.Version == 2 || rec.Version == 3
	}
	return false
}

func readJournalRecord(tx *bolt.Tx, id string) (firewall.JournalRecord, error) {
	var rec firewall.JournalRecord
	raw := tx.Bucket(journalActions).Get([]byte(id))
	if raw == nil {
		return rec, fmt.Errorf("%w: %s", firewall.ErrActionMissing, id)
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return firewall.JournalRecord{}, fmt.Errorf("firewall action %s: %w", id, err)
	}
	if rec.Request.ID != id || !validJournalRecord(rec) {
		return firewall.JournalRecord{}, fmt.Errorf("invalid firewall action %s", id)
	}
	return rec, nil
}

// putJournalRecord writes the record and keeps the two work lists in step.
func putJournalRecord(tx *bolt.Tx, rec firewall.JournalRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	id := []byte(rec.Request.ID)
	if err = tx.Bucket(journalActions).Put(id, raw); err != nil {
		return err
	}
	for name, listed := range map[string]bool{string(journalOpen): rec.Open(), string(journalUndelivered): rec.AuditPending} {
		b := tx.Bucket([]byte(name))
		if listed {
			err = b.Put(id, []byte{1})
		} else {
			err = b.Delete(id)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func journalOrderKey(rec firewall.JournalRecord) []byte {
	// #nosec G115 -- creation times are after 1970.
	key := binary.BigEndian.AppendUint64(nil, uint64(rec.CreatedAt.UnixNano()))
	return append(key, rec.Request.ID...)
}

func journalOrderID(key []byte) ([]byte, error) {
	if len(key) <= 8 {
		return nil, fmt.Errorf("%w: short order key", errDamagedJournal)
	}
	return key[8:], nil
}

// BeginFirewallAction commits an intent. An undo also claims its original,
// so two requests cannot both undo one action.
func (j *FirewallDB) BeginFirewallAction(rec firewall.JournalRecord) error {
	if rec.Phase != firewall.JournalPlanned || !validJournalRecord(rec) {
		return errors.New("invalid initial firewall action")
	}
	return j.updateJournal(func(tx *bolt.Tx) error {
		if tx.Bucket(journalActions).Get([]byte(rec.Request.ID)) != nil {
			return fmt.Errorf("firewall action %s already exists", rec.Request.ID)
		}
		if of := rec.Request.UndoOf; of != "" {
			original, err := readJournalRecord(tx, of)
			if err != nil {
				return err
			}
			if original.UndoneBy != "" {
				return fmt.Errorf("%w by %s", firewall.ErrActionUndone, original.UndoneBy)
			}
			undoing := tx.Bucket(journalUndoing)
			if pending := undoing.Get([]byte(of)); pending != nil {
				return fmt.Errorf("%w: undo %s is pending", firewall.ErrActionUndone, pending)
			}
			if original.Phase != firewall.JournalApplied || original.Summary != nil {
				return fmt.Errorf("firewall action %s cannot be undone", of)
			}
			if err := undoing.Put([]byte(of), []byte(rec.Request.ID)); err != nil {
				return err
			}
		}
		// The key orders retention by date. Undo needs write order even
		// across a wall-clock step or two identical timestamps.
		order := tx.Bucket(journalOrder)
		seq, err := order.NextSequence()
		if err != nil {
			return err
		}
		if err := order.Put(journalOrderKey(rec), binary.BigEndian.AppendUint64(nil, seq)); err != nil {
			return err
		}
		return putJournalRecord(tx, rec)
	})
}

// FinishFirewallAction records the outcome of an open action and makes its
// audit due. A settled outcome never changes.
func (j *FirewallDB) FinishFirewallAction(id, phase, detail string, at time.Time, appliedTTL *time.Duration) (rec firewall.JournalRecord, err error) {
	switch phase {
	case firewall.JournalApplied, firewall.JournalFailed, firewall.JournalUnknown, firewall.JournalSuperseded:
	default:
		return rec, fmt.Errorf("%q is not a firewall action outcome", phase)
	}
	err = j.updateJournal(func(tx *bolt.Tx) error {
		if rec, err = readJournalRecord(tx, id); err != nil {
			return err
		}
		if !rec.Open() || rec.Phase == phase {
			return fmt.Errorf("firewall action %s is already %s", id, rec.Phase)
		}
		if appliedTTL != nil {
			rec.AppliedTTL = appliedTTL
		}
		return finishJournalRecord(tx, &rec, phase, detail, at)
	})
	if err != nil {
		return firewall.JournalRecord{}, err
	}
	return rec, nil
}

func finishJournalRecord(tx *bolt.Tx, rec *firewall.JournalRecord, phase, detail string, at time.Time) error {
	rec.Phase, rec.Detail, rec.UpdatedAt = phase, detail, at
	rec.Version++
	rec.AuditPending = true
	if of := rec.Request.UndoOf; of != "" && !rec.Open() {
		undoing := tx.Bucket(journalUndoing)
		if string(undoing.Get([]byte(of))) != rec.Request.ID {
			return fmt.Errorf("firewall action %s lost its undo reservation", rec.Request.ID)
		}
		if phase == firewall.JournalApplied {
			original, err := readJournalRecord(tx, of)
			if err != nil {
				return err
			}
			original.UndoneBy = rec.Request.ID
			if err := putJournalRecord(tx, original); err != nil {
				return err
			}
		}
		if err := undoing.Delete([]byte(of)); err != nil {
			return err
		}
	}
	return putJournalRecord(tx, *rec)
}

func (j *FirewallDB) AckFirewallAudit(id string, version uint64) error {
	return j.updateJournal(func(tx *bolt.Tx) error {
		rec, err := readJournalRecord(tx, id)
		if err != nil || rec.Version != version || !rec.AuditPending {
			return err
		}
		rec.AuditPending = false
		return putJournalRecord(tx, rec)
	})
}

func (j *FirewallDB) FirewallActionRecord(id string) (rec firewall.JournalRecord, err error) {
	err = j.db.View(func(tx *bolt.Tx) error {
		rec, err = readJournalRecord(tx, id)
		return err
	})
	return rec, err
}

func (j *FirewallDB) OpenFirewallActions() ([]firewall.JournalRecord, error) {
	return j.listed(journalOpen)
}

func (j *FirewallDB) UndeliveredFirewallActions() ([]firewall.JournalRecord, error) {
	return j.listed(journalUndelivered)
}

// LaterFirewallActions reads what was recorded after action id.
func (j *FirewallDB) LaterFirewallActions(id string) ([]firewall.JournalRecord, error) {
	var out []firewall.JournalRecord
	err := j.db.View(func(tx *bolt.Tx) error {
		first, readErr := readJournalRecord(tx, id)
		if readErr != nil {
			return readErr
		}
		order := tx.Bucket(journalOrder)
		start := journalOrderKey(first)
		seq, readErr := journalSequence(order.Get(start))
		if readErr != nil {
			return readErr
		}
		var ids []string
		writes := make(map[uint64]string)
		if err := order.ForEach(func(key, value []byte) error {
			n, err := journalSequence(value)
			if err != nil {
				return err
			}
			later, err := journalOrderID(key)
			if err != nil {
				return err
			}
			switch {
			case n > order.Sequence() || writes[n] != "":
				return fmt.Errorf("%w: inconsistent action order", errDamagedJournal)
			case n != 0:
				writes[n] = string(later)
			case seq == 0 && bytes.Compare(key, start) > 0:
				// Entries that predate write numbers have only date order.
				ids = append(ids, string(later))
			}
			return nil
		}); err != nil {
			return err
		}
		// A sweep can keep an older action whose audit is still due.
		// Missing later decisions make its undo unsafe.
		for i := range order.Sequence() - seq {
			next, ok := writes[seq+i+1]
			if !ok {
				return fmt.Errorf("%w: later history is incomplete", firewall.ErrActionStale)
			}
			ids = append(ids, next)
		}
		for _, later := range ids {
			rec, readErr := readJournalRecord(tx, later)
			if readErr != nil {
				return readErr
			}
			out = append(out, rec)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func journalSequence(value []byte) (uint64, error) {
	switch {
	case len(value) == 8 && binary.BigEndian.Uint64(value) != 0:
		return binary.BigEndian.Uint64(value), nil
	case value != nil && len(value) == 0:
		return 0, nil
	default:
		return 0, fmt.Errorf("%w: invalid action order", errDamagedJournal)
	}
}

// listed returns the records of one work list, oldest first.
func (j *FirewallDB) listed(list []byte) (out []firewall.JournalRecord, err error) {
	err = j.db.View(func(tx *bolt.Tx) error {
		out, err = listedJournalRecords(tx, list)
		return err
	})
	return out, err
}

func listedJournalRecords(tx *bolt.Tx, list []byte) ([]firewall.JournalRecord, error) {
	if k, _ := tx.Bucket(list).Cursor().First(); k == nil {
		return nil, nil
	}
	var out []firewall.JournalRecord
	err := tx.Bucket(journalOrder).ForEach(func(key, _ []byte) error {
		id, err := journalOrderID(key)
		if err != nil {
			return err
		}
		if tx.Bucket(list).Get(id) == nil {
			return nil
		}
		rec, err := readJournalRecord(tx, string(id))
		if err != nil {
			return err
		}
		out = append(out, rec)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Sweep keeps the newest maxClosedFirewallActions settled, delivered actions.
// A nonzero cutoff also drops older actions. Open undos pin their originals.
func (j *FirewallDB) Sweep(before time.Time) (removed int, err error) {
	err = j.updateJournal(func(tx *bolt.Tx) error {
		var drop [][]byte
		kept := 0
		c := tx.Bucket(journalOrder).Cursor()
		for key, _ := c.Last(); key != nil; key, _ = c.Prev() {
			id, keyErr := journalOrderID(key)
			if keyErr != nil {
				return keyErr
			}
			// A pending undo needs its original until the outcome commits.
			if tx.Bucket(journalOpen).Get(id) != nil || tx.Bucket(journalUndelivered).Get(id) != nil ||
				tx.Bucket(journalUndoing).Get(id) != nil {
				continue
			}
			// #nosec G115 -- written by journalOrderKey from an int64.
			created := time.Unix(0, int64(binary.BigEndian.Uint64(key[:8])))
			if kept < maxClosedFirewallActions && (before.IsZero() || !created.Before(before)) {
				kept++
				continue
			}
			drop = append(drop, key)
		}
		for _, key := range drop {
			if dropErr := errors.Join(tx.Bucket(journalActions).Delete(key[8:]), tx.Bucket(journalOrder).Delete(key)); dropErr != nil {
				return dropErr
			}
		}
		removed = len(drop)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return removed, nil
}

// The configured root can be a symlink. Descendants must not be.
func openFirewallDir(statePath string) (*safepath.Dir, error) {
	root, err := safepath.OpenDir(statePath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.Walk(filepath.Dir(FirewallJournalPath))
}

// ArchiveJournalSource identifies the live file to exclude from every input
// tree. Protect the state files even before the first write creates them.
func ArchiveJournalSource(statePath, output string) (os.FileInfo, error) {
	parent, name := filepath.Split(output)
	if parent == "" {
		parent = "."
	}
	if protectedStateName(name) {
		src, err := os.Stat(statePath)
		if os.IsNotExist(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		dst, err := os.Stat(parent)
		if err != nil {
			return nil, err
		}
		if os.SameFile(src, dst) {
			return nil, fmt.Errorf("archive output must not overwrite %s", name)
		}
	}
	dir, err := openFirewallDir(statePath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	if name == "state.json" || protectedFirewallName(name) {
		src, statErr := dir.Info()
		if statErr != nil {
			return nil, statErr
		}
		dst, statErr := os.Stat(parent)
		if statErr != nil {
			return nil, statErr
		}
		if os.SameFile(src, dst) {
			return nil, errors.New("archive output must not overwrite the firewall journal or its saved state")
		}
	}
	info, err := dir.Stat(FirewallJournalName)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return info, checkDatabaseOwner(info)
}

func warnDamagedJournal(err error) bool {
	if !damagedJournal(err) || errors.Is(err, firewall.ErrStateCorrupt) {
		return false
	}
	// A failed cleanup can accompany the structural error. Never turn
	// a filesystem failure into a successful backup.
	if _, failed := errors.AsType[syscall.Errno](err); failed {
		return false
	}
	fmt.Fprintf(os.Stderr, "store: the firewall action journal is damaged and is not in the archive: %v\n", err)
	return true
}

// CopyFirewallFiles writes what a backup keeps of the firewall below statePath
// to the directory out, when no daemon has the database open. A file the host
// lacks is not in out. Size checks run on a verified database, before any
// output.
func CopyFirewallFiles(statePath, out string, checks ...func(int64) error) error {
	dir, err := openFirewallDir(statePath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	f, err := dir.OpenFile(FirewallJournalName, os.O_RDONLY, 0)
	if err == nil {
		if err = copyClosedFirewall(dir, f, out, checks); warnDamagedJournal(err) {
			err = nil
		}
	} else if os.IsNotExist(err) {
		err = nil
	}
	if err != nil {
		return err
	}
	return copyFirewallCopies(dir, out, true)
}

func copyClosedFirewall(dir *safepath.Dir, f *os.File, out string, checks []func(int64) error) error {
	j, err := openFirewallDB(dir, f, journalReadOnly)
	if err != nil {
		if j != nil {
			err = errors.Join(err, j.Close())
		}
		return err
	}
	err = j.db.View(func(tx *bolt.Tx) error {
		for _, check := range checks {
			if checkErr := check(tx.Size()); checkErr != nil {
				return checkErr
			}
		}
		return nil
	})
	if err == nil {
		err = j.SnapshotArchive(out)
	}
	return errors.Join(err, j.Close())
}

// copyFirewallCopies adds state.json and lease.json as they are where the
// database gave none. With newer it also takes those an older version wrote,
// which a daemon would import at its next start.
func copyFirewallCopies(dir *safepath.Dir, out string, newer bool) error {
	// A snapshot with rows also tells us if there was no clock. Never
	// fill that absence from a later commit or from a stale stamped file.
	_, statErr := os.Stat(filepath.Join(out, firewallStateCopy))
	if statErr != nil && !os.IsNotExist(statErr) {
		return statErr
	}
	haveRows := statErr == nil
	if haveRows && !newer {
		return nil
	}
	for _, name := range []string{firewallStateCopy, firewallLeaseCopy, filepath.Base(clockResetPath)} {
		if !newer && name == filepath.Base(clockResetPath) {
			continue
		}
		f, err := dir.OpenFile(name, os.O_RDONLY, 0)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		data, err := io.ReadAll(f)
		if err = errors.Join(err, f.Close()); err != nil {
			return fmt.Errorf("reading %s: %w", name, err)
		}
		path := filepath.Join(out, name)
		if haveRows && name != filepath.Base(clockResetPath) {
			changed, decodeErr := unstampedCopy(name, data)
			if decodeErr != nil {
				return fmt.Errorf("reading %s: %w", name, decodeErr)
			}
			if !changed {
				continue
			}
		}
		if err = atomicio.AtomicWrite(path, 0o600, data); err != nil {
			return err
		}
	}
	return nil
}

func unstampedCopy(name string, data []byte) (bool, error) {
	var stamp *firewall.CopyStamp
	var err error
	if name == firewallLeaseCopy {
		_, stamp, err = firewall.DecodeLeaseFile(data)
	} else {
		_, stamp, err = firewall.DecodeStateFile(data)
	}
	return stamp == nil, err
}

// SnapshotArchive writes a consistent copy of the database to the directory
// out, and the state.json and lease.json that belong to it. Its open actions
// are closed and its audits settled: a restore must neither resume work nor
// report old changes again.
func (j *FirewallDB) SnapshotArchive(out string) error {
	return j.SnapshotWithLedger(out, nil)
}

// SnapshotWithLedger pins a read of csm.db between two reads of the
// firewall commit number. Retry the pin if a change landed in between.
// No firewall transaction calls back into the ledger or waits for a writer.
func (j *FirewallDB) SnapshotWithLedger(out string, pin func() error) error {
	dir, err := safepath.OpenDir(out)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	// Until disarmed, the copy needs a name that backup walkers skip
	// and scheduled export recovery can distinguish from unrelated files.
	f, err := dir.OpenFile(firewallJournalTemp+rand.Text(), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	for version := -1; ; {
		var changed bool
		err = j.db.View(func(tx *bolt.Tx) error {
			if pin != nil && tx.ID() != version {
				version, changed = tx.ID(), true
				return nil
			}
			// A live journal from before the first saved rows still
			// needs the files an older version wrote. Read them before
			// releasing the transaction and the caller's copy lock.
			if pin != nil && j.openAs == "" && j.dir != nil {
				meta := tx.Bucket(firewallMetaBucket)
				if meta == nil || meta.Get(firewallMetaKey) == nil {
					if copyErr := copyFirewallCopies(j.dir, out, false); copyErr != nil {
						return copyErr
					}
				}
			}
			_, copyErr := tx.WriteTo(f)
			return copyErr
		})
		if err != nil || !changed {
			break
		}
		if err = pin(); err != nil {
			break
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		err = errors.Join(err, f.Close())
	} else {
		err = disarmJournalFile(dir, f, dir)
		// A failed page check can stop before the snapshot even reveals
		// its row buckets. A settled database always has rows, including
		// while a writer has invalidated the cache.
		if damagedJournal(err) && (j.openAs != "" || j.rows.Load() != nil) && !errors.Is(err, firewall.ErrStateCorrupt) {
			err = fmt.Errorf("%w: cannot omit saved firewall state: %w", firewall.ErrStateCorrupt, err)
		}
	}
	if err == nil {
		err = dir.RenameTo(f.Name(), dir, FirewallJournalName)
	}
	if err != nil {
		return errors.Join(err, dir.Remove(f.Name()))
	}
	return dir.Sync()
}

// DisarmFirewallJournalSnapshot checks a private, staged journal. Older
// archives could contain the original database with work still pending.
func DisarmFirewallJournalSnapshot(path string) error {
	dir, err := safepath.OpenDir(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	f, err := dir.OpenFile(filepath.Base(path), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if err = disarmJournalFile(dir, f, nil); damagedJournal(err) || errors.Is(err, firewall.ErrStateCorrupt) {
		return fmt.Errorf("%w: %w", ErrCorruptArchive, err)
	}
	return err
}

// disarmJournalFile takes ownership of f. The copies of its rows go to copies,
// if given.
func disarmJournalFile(dir *safepath.Dir, f *os.File, copies *safepath.Dir) error {
	copied, err := openFirewallDB(dir, f, journalSnapshot)
	if err != nil {
		return err
	}
	// Validate the actual snapshot, including a clock saved before the
	// first rows. Older journal-only databases have neither.
	if _, err = loadFirewallRows(copied.db); err == nil || errors.Is(err, firewall.ErrStateUninitialized) {
		_, err = copied.ReadLeaseCheckpoint()
	}
	if err != nil {
		return errors.Join(err, copied.Close())
	}
	// A write transaction rewrites the metadata even if it changes no rows.
	var pending bool
	err = copied.db.View(func(tx *bolt.Tx) error {
		open, _ := tx.Bucket(journalOpen).Cursor().First()
		due, _ := tx.Bucket(journalUndelivered).Cursor().First()
		pending = open != nil || due != nil
		return nil
	})
	if err == nil && pending {
		err = copied.disarm(time.Now())
	}
	if err == nil && copies != nil {
		copied.dir = copies
		err = copied.RefreshCopy()
		copied.dir = nil // the caller closes it
	}
	return errors.Join(err, copied.Close())
}

func (j *FirewallDB) disarm(at time.Time) error {
	return j.updateJournal(func(tx *bolt.Tx) error {
		open, err := listedJournalRecords(tx, journalOpen)
		if err != nil {
			return err
		}
		for i := range open {
			if err = finishJournalRecord(tx, &open[i], firewall.JournalSuperseded, "open when the backup was taken", at); err != nil {
				return err
			}
		}
		due, err := listedJournalRecords(tx, journalUndelivered)
		if err != nil {
			return err
		}
		for _, rec := range due {
			rec.AuditPending = false
			if err := putJournalRecord(tx, rec); err != nil {
				return err
			}
		}
		return nil
	})
}
