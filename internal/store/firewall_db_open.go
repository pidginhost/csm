package store

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

// OpenFirewallDB opens or creates the journal in dir. A damaged file
// is kept under the returned name and replaced by an empty journal.
func OpenFirewallDB(dir string) (j *FirewallDB, setAside string, err error) {
	root, err := safepath.OpenDir(dir)
	if err != nil {
		return nil, "", err
	}
	defer func() {
		if j == nil {
			_ = root.Close()
		}
	}()
	f, err := root.OpenFile(FirewallJournalName, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, "", err
	}
	j, setAside, err = openFirewallDB(root, f, journalRepair)
	if setAside != "" {
		setAside = filepath.Join(dir, setAside)
	}
	if err != nil {
		return nil, setAside, fmt.Errorf("opening firewall journal: %w", err)
	}
	// bbolt syncs its pages, but the name must also survive the first intent.
	if err = root.Sync(); err != nil {
		return nil, setAside, errors.Join(err, j.Close())
	}
	j.dir = root
	return j, setAside, nil
}

type journalOpenMode int

const (
	journalReadOnly journalOpenMode = iota
	journalSnapshot
	journalChecked // locked and page-checked before reading the copies
	journalCreate
	journalRepair
)

// openFirewallDB takes ownership of f, including on failure.
func openFirewallDB(dir *safepath.Dir, f *os.File, mode journalOpenMode) (j *FirewallDB, aside string, err error) {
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
		if info, err = lockJournalFile(dir, f, lock); err == nil {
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
	if err == nil || mode == journalChecked && db != nil && damagedJournal(err) {
		// During settlement, keep even a damaged journal locked through
		// replacement. Its clock can still be read independently.
		return &FirewallDB{db: db}, "", err
	}
	if mode != journalRepair || !damagedJournal(err) {
		return nil, "", err
	}
	return replaceFirewallDB(dir, nil)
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
	info, err := lockJournalFile(dir, f, syscall.LOCK_EX)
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

func lockJournalFile(dir *safepath.Dir, f *os.File, how int) (os.FileInfo, error) {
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
	current, err := dir.Stat(f.Name())
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, current) {
		return nil, errors.New("firewall journal changed while waiting for the lock")
	}
	return info, checkJournalOwner(info)
}

func checkJournalOwner(info os.FileInfo) error {
	stat := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || stat.Nlink != 1 || int(stat.Uid) != os.Geteuid() {
		return errors.New("firewall journal must be a private regular file owned by the daemon")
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
// damaged copy, even if the clock repeats. fill, if given, writes the first
// rows of the replacement.
func replaceFirewallDB(dir *safepath.Dir, fill func(*FirewallDB, string) error) (db *FirewallDB, aside string, err error) {
	for {
		var name string
		name, err = nextFirewallAside(dir, FirewallJournalName)
		if err != nil {
			return nil, "", err
		}
		tmp := name
		if fill != nil {
			// Only the replacement's committed import can identify this
			// file as the original after an interrupted exchange.
			tmp += ".pending"
		}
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
	fresh, _, err = openFirewallDB(dir, f, journalCreate)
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
