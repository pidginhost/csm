package store

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/safepath"
	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

var errDamagedJournal = errors.New("damaged firewall journal")

// Only a failed structural check proves damage. Some bbolt errors lose the
// underlying system error, including failures reading the metadata pages.
func damagedJournal(err error) bool { return errors.Is(err, errDamagedJournal) }

type journalOpenMode int

const (
	journalReadOnly journalOpenMode = iota
	journalSnapshot
	journalChecked // locked and page-checked before reading the copies
	journalCreate
)

// openFirewallDB takes ownership of f, including on failure. In read-only
// and settlement modes the caller must close a non-nil database even when
// the journal is damaged. Its clock can still be read independently.
func openFirewallDB(dir *safepath.Dir, f *os.File, mode journalOpenMode) (j *FirewallDB, err error) {
	var db *bolt.DB
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("reading firewall journal: %v", p)
		}
		if db == nil {
			_ = f.Close()
		} else if j == nil || j.db != db {
			_ = db.Close()
		}
	}()
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	// Even opening bbolt writable can persist a missing freelist. A backup
	// must never chmod, initialize or repair the source.
	existing := mode == journalReadOnly || mode == journalSnapshot
	if existing {
		lock := syscall.LOCK_EX
		if mode == journalReadOnly {
			lock = syscall.LOCK_SH
		}
		var info os.FileInfo
		if info, err = lockDatabaseFile(dir, f, lock); err == nil {
			err = checkJournalPages(f, info.Size())
		}
	} else if mode != journalChecked {
		err = checkJournalFile(dir, f)
	}
	if err == nil {
		// Pass the locked descriptor through to bbolt. Reopening by name
		// would race another writer and lose the lock during replacement.
		db, err = bolt.Open(f.Name(), 0o600, &bolt.Options{
			ReadOnly:       mode == journalReadOnly,
			NoFreelistSync: true,
			OpenFile:       func(string, int, os.FileMode) (*os.File, error) { return f, nil },
		})
		if err == nil {
			// Defer a missing freelist write to the first approved commit.
			// Opening a newer format must leave every page untouched.
			db.NoFreelistSync = false
			err = db.View(checkFirewallFormat)
		}
		if err == nil && mode == journalChecked {
			// A refused newer format must keep even its original permissions.
			if info, statErr := f.Stat(); statErr != nil {
				err = statErr
			} else if info.Mode().Perm() != 0o600 {
				err = f.Chmod(0o600)
			}
		}
		if err == nil && existing {
			err = db.View(func(tx *bolt.Tx) error {
				recordErr := checkJournalRecords(tx)
				if damagedJournal(recordErr) && (tx.Bucket(firewallMetaBucket) != nil || hasFirewallRowBuckets(tx)) {
					return fmt.Errorf("%w: cannot omit saved firewall state: %w", firewall.ErrStateCorrupt, recordErr)
				}
				return recordErr
			})
		} else if err == nil {
			err = initJournal(db)
		}
	}
	if err == nil || (mode == journalChecked || mode == journalReadOnly) && db != nil && damagedJournal(err) {
		return &FirewallDB{db: db}, err
	}
	return nil, err
}

func initJournal(db *bolt.DB) error {
	var empty bool
	err := db.View(func(tx *bolt.Tx) error {
		if k, _ := tx.Cursor().First(); k == nil {
			empty = true
			return nil
		}
		return checkJournalRecords(tx)
	})
	if err != nil || !empty {
		return err
	}
	return db.Update(func(tx *bolt.Tx) error {
		for _, name := range journalBuckets {
			if _, err := tx.CreateBucket(name); err != nil {
				return err
			}
		}
		return nil
	})
}

func checkJournalFile(dir *safepath.Dir, f *os.File) error {
	info, err := lockDatabaseFile(dir, f, syscall.LOCK_EX)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			return err
		}
	}
	if info.Size() == 0 {
		return nil
	}
	return checkJournalPages(f, info.Size())
}

func lockDatabaseFile(dir *safepath.Dir, f *os.File, how int) (os.FileInfo, error) {
	// Take bbolt's lock before checking pages. A live writer can otherwise
	// make a good file look torn, and bbolt maps the freelist during Open.
	deadline := time.Now().Add(2 * time.Second)
	for {
		// #nosec G115 -- an open descriptor fits in int.
		err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, bolterrors.ErrTimeout
		}
		time.Sleep(50 * time.Millisecond)
	}
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return currentDatabaseFile(dir, info)
}

// The lock follows the open file, not its name. Recheck the directory
// entry after taking the lock and before publishing a compacted copy.
func currentDatabaseFile(dir *safepath.Dir, opened os.FileInfo) (os.FileInfo, error) {
	current, err := dir.Stat(opened.Name())
	if err != nil {
		return nil, err
	}
	if !os.SameFile(opened, current) {
		return nil, fmt.Errorf("%s changed while open", opened.Name())
	}
	return current, checkDatabaseOwner(current)
}

func checkDatabaseOwner(info os.FileInfo) error {
	stat := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || stat.Nlink != 1 || int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("%s must be a private regular file owned by the daemon", info.Name())
	}
	return nil
}

// The snapshot verifier tries the other metadata page on a read failure.
// Keep the first I/O error even if it reports invalid metadata instead.
type journalReader struct {
	io.ReaderAt
	err error
}

func (r *journalReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.ReaderAt.ReadAt(p, off)
	if r.err == nil {
		r.err = err
	}
	return n, err
}

func checkJournalPages(src io.ReaderAt, size int64) error {
	r := &journalReader{ReaderAt: src}
	err := checkSnapshot(r, size)
	if r.err != nil {
		return r.err
	}
	// As for other live databases, leaked pages waste space but are safe.
	if err != nil && !errors.Is(err, errLeakedPages) {
		return fmt.Errorf("%w: %w", errDamagedJournal, err)
	}
	return nil
}

// Prepare and sync a replacement before changing the old name. Keep both
// files locked until the new one is in place, and never overwrite a prior
// damaged copy, even if the clock repeats. fill writes the first rows of the
// replacement.
func replaceFirewallDB(dir *safepath.Dir, fill func(*FirewallDB, string) error) (db *FirewallDB, aside string, err error) {
	for {
		var name string
		name, err = nextFirewallAside(dir, FirewallJournalName)
		if err != nil {
			return nil, "", err
		}
		// Only the replacement's committed import can identify this file
		// as the original after an interrupted exchange.
		tmp := name + ".pending"
		var f *os.File
		f, err = dir.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		db, err = publishFirewallDB(dir, f, name, fill)
		if err != nil {
			return nil, "", err
		}
		return db, name, nil
	}
}

// Publish only an initialized database. Without a file to keep, refuse
// to replace a database another opener has created in the meantime.
func publishFirewallDB(dir *safepath.Dir, f *os.File, kept string, fill func(*FirewallDB, string) error) (db *FirewallDB, err error) {
	tmp := f.Name()
	var fresh *FirewallDB
	defer func() {
		if db == nil {
			if fresh != nil {
				err = errors.Join(err, fresh.Close())
			}
			err = errors.Join(err, dir.Remove(tmp))
		}
	}()
	fresh, err = openFirewallDB(dir, f, journalCreate)
	if err != nil {
		return nil, err
	}
	if fill != nil {
		if err = fill(fresh, kept); err != nil {
			return nil, err
		}
	}
	if kept == "" {
		err = dir.RenameTo(tmp, dir, FirewallJournalName)
	} else {
		err = dir.ExchangeTo(tmp, dir, FirewallJournalName)
	}
	if err != nil {
		return nil, err
	}
	return fresh, nil
}
