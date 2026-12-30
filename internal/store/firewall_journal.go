package store

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

// FirewallJournalName is the firewall database, beside state.json.
const FirewallJournalName = "firewall.db"

// maxClosedFirewallActions bounds the settled history.
const maxClosedFirewallActions = 1000

var (
	journalActions     = []byte("actions")     // ID -> record
	journalOrder       = []byte("order")       // creation time and ID
	journalOpen        = []byte("open")        // IDs without an outcome
	journalUndelivered = []byte("undelivered") // IDs whose audit is due
	journalBuckets     = [][]byte{journalActions, journalOrder, journalOpen, journalUndelivered}
)

// FirewallJournal implements firewall.Journal in its own root-only file, so
// a fault in it cannot reach csm.db or the saved firewall state.
type FirewallJournal struct{ db *bolt.DB }

// OpenFirewallJournal opens or creates the journal in dir. A damaged file
// is kept under the returned name and replaced by an empty journal.
func OpenFirewallJournal(dir string) (j *FirewallJournal, setAside string, err error) {
	path := filepath.Join(dir, FirewallJournalName)
	j, err = openFirewallJournal(path)
	if err == nil || !damagedJournal(err) {
		return j, "", err
	}
	cause := err
	base := path + ".unreadable-" + time.Now().UTC().Format("20060102T150405Z")
	setAside = base
	for i := 1; ; i++ {
		if _, statErr := os.Lstat(setAside); errors.Is(statErr, os.ErrNotExist) {
			break
		} else if statErr != nil {
			return nil, "", errors.Join(cause, statErr)
		}
		setAside = fmt.Sprintf("%s-%d", base, i)
	}
	if err = os.Rename(path, setAside); err != nil {
		return nil, "", errors.Join(cause, err)
	}
	j, err = openFirewallJournal(path)
	return j, setAside, err
}

// damagedJournal separates a file that cannot be read as a journal from one
// that is in use or that the system refused to open.
func damagedJournal(err error) bool {
	var errno syscall.Errno
	return !errors.Is(err, bolterrors.ErrTimeout) && !errors.As(err, &errno) && !errors.Is(err, os.ErrPermission)
}

func openFirewallJournal(path string) (_ *FirewallJournal, err error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("opening firewall journal: %w", err)
	}
	// bbolt panics on a damaged page.
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("damaged firewall journal: %v", p)
		}
		if err != nil {
			_ = db.Close()
		}
	}()
	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range journalBuckets {
			if _, bucketErr := tx.CreateBucketIfNotExists(name); bucketErr != nil {
				return bucketErr
			}
		}
		return tx.Bucket(journalActions).ForEach(func(id, _ []byte) error {
			_, readErr := readJournalRecord(tx, string(id))
			return readErr
		})
	})
	if err != nil {
		return nil, fmt.Errorf("reading firewall journal: %w", err)
	}
	return &FirewallJournal{db: db}, nil
}

func (j *FirewallJournal) Close() error { return j.db.Close() }

func readJournalRecord(tx *bolt.Tx, id string) (firewall.JournalRecord, error) {
	var rec firewall.JournalRecord
	raw := tx.Bucket(journalActions).Get([]byte(id))
	if raw == nil {
		return rec, fmt.Errorf("%w: %s", firewall.ErrActionMissing, id)
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return rec, fmt.Errorf("firewall action %s: %w", id, err)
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

// BeginFirewallAction commits an intent. An undo also claims its original,
// so two requests cannot both undo one action.
func (j *FirewallJournal) BeginFirewallAction(rec firewall.JournalRecord) error {
	if rec.Request.ID == "" || rec.Phase != firewall.JournalPlanned {
		return errors.New("a firewall action starts planned and with an ID")
	}
	return j.db.Update(func(tx *bolt.Tx) error {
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
			if original.Phase != firewall.JournalApplied {
				return fmt.Errorf("firewall action %s is %s and cannot be undone", of, original.Phase)
			}
			original.UndoneBy = rec.Request.ID
			if err := putJournalRecord(tx, original); err != nil {
				return err
			}
		}
		if err := tx.Bucket(journalOrder).Put(journalOrderKey(rec), nil); err != nil {
			return err
		}
		return putJournalRecord(tx, rec)
	})
}

// FinishFirewallAction records the outcome of an open action and makes its
// audit due. A settled outcome never changes.
func (j *FirewallJournal) FinishFirewallAction(id, phase, detail string, at time.Time) (rec firewall.JournalRecord, err error) {
	switch phase {
	case firewall.JournalApplied, firewall.JournalFailed, firewall.JournalUnknown, firewall.JournalSuperseded:
	default:
		return rec, fmt.Errorf("%q is not a firewall action outcome", phase)
	}
	err = j.db.Update(func(tx *bolt.Tx) error {
		if rec, err = readJournalRecord(tx, id); err != nil {
			return err
		}
		if !rec.Open() {
			return fmt.Errorf("firewall action %s is already %s", id, rec.Phase)
		}
		return finishJournalRecord(tx, &rec, phase, detail, at)
	})
	return rec, err
}

func finishJournalRecord(tx *bolt.Tx, rec *firewall.JournalRecord, phase, detail string, at time.Time) error {
	rec.Phase, rec.Detail, rec.UpdatedAt = phase, detail, at
	rec.Version++
	rec.AuditPending = true
	if of := rec.Request.UndoOf; of != "" && (phase == firewall.JournalFailed || phase == firewall.JournalSuperseded) {
		original, err := readJournalRecord(tx, of)
		if err == nil && original.UndoneBy == rec.Request.ID {
			original.UndoneBy = ""
			err = putJournalRecord(tx, original)
		}
		// Retention may have dropped the original meanwhile.
		if err != nil && !errors.Is(err, firewall.ErrActionMissing) {
			return err
		}
	}
	return putJournalRecord(tx, *rec)
}

func (j *FirewallJournal) AckFirewallAudit(id string, version uint64) error {
	return j.db.Update(func(tx *bolt.Tx) error {
		rec, err := readJournalRecord(tx, id)
		if err != nil || rec.Version != version || !rec.AuditPending {
			return err
		}
		rec.AuditPending = false
		return putJournalRecord(tx, rec)
	})
}

func (j *FirewallJournal) FirewallActionRecord(id string) (rec firewall.JournalRecord, err error) {
	err = j.db.View(func(tx *bolt.Tx) error {
		rec, err = readJournalRecord(tx, id)
		return err
	})
	return rec, err
}

func (j *FirewallJournal) OpenFirewallActions() ([]firewall.JournalRecord, error) {
	return j.listed(journalOpen)
}

func (j *FirewallJournal) UndeliveredFirewallActions() ([]firewall.JournalRecord, error) {
	return j.listed(journalUndelivered)
}

// listed returns the records of one work list, oldest first.
func (j *FirewallJournal) listed(list []byte) (out []firewall.JournalRecord, err error) {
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
		id := key[8:]
		if tx.Bucket(list).Get(id) == nil {
			return nil
		}
		rec, err := readJournalRecord(tx, string(id))
		out = append(out, rec)
		return err
	})
	return out, err
}

// Sweep drops settled, delivered actions: all but the newest
// maxClosedFirewallActions, and those created before before unless it is zero.
func (j *FirewallJournal) Sweep(before time.Time) (removed int, err error) {
	err = j.db.Update(func(tx *bolt.Tx) error {
		var drop [][]byte
		kept := 0
		c := tx.Bucket(journalOrder).Cursor()
		for key, _ := c.Last(); key != nil; key, _ = c.Prev() {
			id := key[8:]
			if tx.Bucket(journalOpen).Get(id) != nil || tx.Bucket(journalUndelivered).Get(id) != nil {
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
	return removed, err
}

// SnapshotTo writes a consistent copy to path for a backup. Its open
// actions are closed and its audits settled: a restore must neither resume
// work nor report old changes again.
func (j *FirewallJournal) SnapshotTo(path string) (err error) {
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- backup staging path.
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	err = j.db.View(func(tx *bolt.Tx) error {
		_, copyErr := tx.WriteTo(out)
		return copyErr
	})
	if err = errors.Join(err, out.Close()); err != nil {
		return err
	}
	copied, err := openFirewallJournal(path)
	if err != nil {
		return err
	}
	return errors.Join(copied.disarm(time.Now()), copied.Close())
}

func (j *FirewallJournal) disarm(at time.Time) error {
	return j.db.Update(func(tx *bolt.Tx) error {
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
