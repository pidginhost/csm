package store

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/safepath"
	bolterrors "go.etcd.io/bbolt/errors"
)

// maxFirewallSetAside limits the damaged files kept, per file.
const maxFirewallSetAside = 3

// firewallSettleStep lets tests stop between two changes on disk.
var firewallSettleStep func()

func settleStep() {
	if firewallSettleStep != nil {
		firewallSettleStep()
	}
}

// openFirewalls are the databases this process has open, by directory: a
// second descriptor could not lock the file. firewallFilesMu keeps a reader
// of the files away from the process's own opening of them.
var (
	openFirewalls   sync.Map
	firewallFilesMu sync.RWMutex
)

func init() { firewall.SetStateSource(ReadFirewallRows) }

// FirewallSettled says how the saved rows were found.
type FirewallSettled struct {
	Imported     bool                // state.json was written by an older version or by hand
	Recovered    *firewall.CopyStamp // the database was lost; the rows are from this copy
	RecoveredAt  time.Time           // when that copy was written
	SetAside     []string            // damaged files, where they are kept
	StartedEmpty bool                // damage, and nothing to recover from
	Warning      string
	Rows         int
}

// firewallFiles is what state.json and lease.json hold.
type firewallFiles struct {
	state      firewall.FirewallState
	stateStamp *firewall.CopyStamp
	stateTime  time.Time
	stateErr   error // fs.ErrNotExist, or why it is unreadable
	lease      *firewall.LeaseCheckpoint
	leaseStamp *firewall.CopyStamp
	leaseErr   error
	keptAside  bool // an unfinished import moved a damaged state.json away
}

func readFirewallFiles(dir *safepath.Dir) (firewallFiles, error) {
	var f firewallFiles
	data, err := readFirewallCopy(dir, firewallStateCopy)
	if firewall.PassingReadError(err) {
		return f, err
	}
	if err == nil {
		f.state, f.stateStamp, err = firewall.DecodeStateFile(data)
	}
	if f.stateErr = err; err == nil && f.stateStamp != nil {
		info, statErr := dir.Stat(firewallStateCopy)
		if statErr != nil {
			return f, statErr
		}
		f.stateTime = info.ModTime().UTC()
	}
	data, err = readFirewallCopy(dir, firewallLeaseCopy)
	if firewall.PassingReadError(err) {
		return f, err
	}
	if err == nil {
		var ck firewall.LeaseCheckpoint
		var stamp *firewall.CopyStamp
		ck, stamp, err = firewall.DecodeLeaseFile(data)
		if err == nil && !ck.Valid() {
			err = errors.New("incomplete clock")
		}
		if err == nil {
			f.lease, f.leaseStamp = &ck, stamp
		}
	}
	f.leaseErr = err
	// A crash can leave the file under its pending name before the
	// database records the finding. An offline command must not finish
	// that import and deprive startup of its only evidence.
	entries, err := listFirewallFiles(dir)
	if err != nil {
		return f, err
	}
	f.keptAside = slices.ContainsFunc(entries, func(e os.DirEntry) bool {
		_, pending := pendingFirewallAside(e)
		return pending
	})
	return f, nil
}

type firewallDBCondition int

const (
	firewallDBNew     firewallDBCondition = iota // rows were never saved in it
	firewallDBReady                              // every row can be read
	firewallDBDamaged                            // a structure or checksum check failed
)

// condition is an error if the database must be left alone.
func (j *FirewallDB) condition(openErr error) (firewallDBCondition, error) {
	if errors.Is(openErr, firewall.ErrStateUnsupported) {
		return 0, openErr
	}
	if damagedJournal(openErr) {
		return firewallDBDamaged, nil
	}
	if errors.Is(openErr, bolterrors.ErrTimeout) {
		return 0, fmt.Errorf("%w: %w", firewall.ErrStateHeld, openErr)
	}
	if openErr != nil {
		return 0, openErr
	}
	_, clockErr := j.ReadLeaseCheckpoint()
	_, rowsErr := j.committed()
	damaged := false
	for _, err := range []error{clockErr, rowsErr} {
		switch {
		case err == nil || errors.Is(err, firewall.ErrStateUninitialized):
		case errors.Is(err, firewall.ErrStateUnsupported):
			return 0, err
		case errors.Is(err, firewall.ErrStateCorrupt):
			damaged = true
		default:
			return 0, err
		}
	}
	if damaged {
		return firewallDBDamaged, nil
	}
	if j.rows.Load() != nil {
		return firewallDBReady, nil
	}
	return firewallDBNew, nil
}

// firewallPlan is what settling has to change.
type firewallPlan struct {
	rows       *firewall.FirewallState   // replaces the saved rows
	lease      *firewall.LeaseCheckpoint // replaces the saved clock
	stateAside bool
	dbAside    bool
	fresh      bool     // there were no rows anywhere
	clearLease bool     // a restored database without a clock supersedes a stamped copy
	recopy     bool     // the database stands and a copy differs from it
	pending    []string // set-aside files awaiting their final names
	result     FirewallSettled
}

// planFirewall decides between the database and the files. Our own copy never
// overrides the database. A file without our stamp is newer than the database:
// only an older version or a person writes one.
func planFirewall(db *FirewallDB, condition firewallDBCondition, f firewallFiles) (firewallPlan, error) {
	p := firewallPlan{dbAside: condition == firewallDBDamaged}
	missing := errors.Is(f.stateErr, fs.ErrNotExist)
	p.stateAside = f.stateErr != nil && !missing
	switch {
	case f.stateErr == nil && f.stateStamp == nil:
		p.rows, p.result.Imported = &f.state, true
	case condition == firewallDBReady:
		rows := db.rows.Load()
		meta := rows.meta
		stamp := f.stateStamp
		p.recopy = stamp == nil || stamp.Store != meta.Store || stamp.Revision != meta.Revision ||
			!reflect.DeepEqual(f.state, rows.state)
		switch {
		case missing:
			p.result.Warning = "state.json was missing; it was written again from the firewall database"
		case stamp != nil && (stamp.Store != meta.Store || stamp.Revision > meta.Revision):
			p.result.Warning = "state.json was a copy of another firewall database; it was written again from this one"
		}
	case f.stateErr == nil:
		p.rows, p.result.Recovered, p.result.RecoveredAt = &f.state, f.stateStamp, f.stateTime
	default:
		p.rows = &firewall.FirewallState{}
		p.result.StartedEmpty = p.stateAside || p.dbAside
		p.fresh = !p.result.StartedEmpty
	}
	if condition == firewallDBReady {
		if pending := db.rows.Load().meta.Pending; pending != nil {
			// A later unstamped file still wins over an interrupted import.
			if p.rows == nil {
				p.result = *pending
			}
			p.result.SetAside = slices.Clone(pending.SetAside)
		}
	}
	var saved *firewall.LeaseCheckpoint
	if db != nil {
		var err error
		saved, err = db.ReadLeaseCheckpoint()
		if err != nil && (!p.dbAside || !errors.Is(err, firewall.ErrStateCorrupt)) {
			return p, err
		}
	}
	switch {
	case f.lease != nil && f.leaseStamp == nil:
		p.lease = f.lease
	case p.dbAside && saved != nil:
		// Row damage does not roll a readable clock back to an old copy.
		p.lease = saved
	case saved == nil && condition != firewallDBReady:
		p.lease = f.lease
	case saved == nil:
		p.clearLease = f.leaseStamp != nil
	case condition == firewallDBReady:
		p.recopy = p.recopy || f.lease == nil || !sameStoredRow(f.lease, saved) || f.leaseStamp.Store != db.rows.Load().meta.Store
	}
	return p, nil
}

// openForSettlement reads the copies under the database lock. A passing
// read error must not create even an empty database or change permissions.
// If bbolt cannot take a damaged file, keep its lock until the exchange.
func openForSettlement(root *safepath.Dir, create bool) (*FirewallDB, firewallFiles, *os.File, error) {
	file, err := root.OpenFile(FirewallJournalName, os.O_RDWR, 0)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, firewallFiles{}, nil, err
	}
	var damage error
	if file != nil {
		info, lockErr := lockDatabaseFile(root, file, syscall.LOCK_EX)
		if lockErr != nil {
			return nil, firewallFiles{}, nil, errors.Join(lockErr, file.Close())
		}
		damage = checkJournalPages(file, info.Size())
		if damage != nil && !damagedJournal(damage) {
			return nil, firewallFiles{}, nil, errors.Join(damage, file.Close())
		}
	}
	files, err := readFirewallFiles(root)
	if err != nil {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
		return nil, files, nil, err
	}
	if damage != nil {
		return nil, files, file, damage
	}
	if file == nil {
		if !create {
			return nil, files, nil, nil
		}
		// An interrupted first write must not look like a truncated
		// database at the next start.
		file, err = root.OpenFile(firewallJournalTemp+rand.Text(), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, files, nil, err
		}
		db, publishErr := publishFirewallDB(root, file, "", nil)
		return db, files, nil, publishErr
	}
	db, err := openFirewallDB(root, file, journalChecked)
	return db, files, nil, err
}

// OpenFirewall opens the firewall database below statePath and settles it with
// the files older versions use, before anything reads a row. The caller holds
// the state lock. ledgerMark reads the admission ledger's saved time; it is
// asked only to finish an interrupted clock reset.
func OpenFirewall(statePath string, ledgerMark func() (time.Time, error)) (db *FirewallDB, result FirewallSettled, err error) {
	if statePath == "" {
		return nil, result, errors.New("state path is empty")
	}
	dir := filepath.Join(statePath, "firewall")
	firewallFilesMu.Lock()
	defer firewallFilesMu.Unlock()
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return nil, result, err
	}
	key, err := firewallStateKey(statePath)
	if err != nil {
		return nil, result, err
	}
	root, err := openFirewallDir(statePath)
	if err != nil {
		return nil, result, err
	}
	defer func() {
		if root != nil {
			_ = root.Close()
		}
	}()
	db, files, damaged, openErr := openForSettlement(root, true)
	if damaged != nil {
		defer func() { _ = damaged.Close() }()
	}
	settled := false
	defer func() {
		// Also on a panic: the lock must not outlive a failed start.
		if !settled && db != nil {
			err = errors.Join(err, db.Close())
			db = nil
		}
	}()
	condition, err := db.condition(openErr)
	if err != nil {
		return db, result, fmt.Errorf("opening the firewall database: %w", err)
	}
	resetting, err := firewall.ClockResetPending(statePath)
	if err == nil && resetting {
		if err = finishFirewallClockReset(statePath, root, db, condition, files, ledgerMark); err == nil {
			files, err = readFirewallFiles(root)
		}
	}
	if err != nil {
		return db, result, err
	}
	if err = rewriteEmptyWindow(root); err != nil {
		return db, result, err
	}
	plan, err := planFirewall(db, condition, files)
	if err != nil {
		return db, result, err
	}
	defer func() { result = plan.outcome(dir) }()
	if err = plan.prepareFiles(root, files, condition); err != nil {
		return db, result, err
	}
	if plan.dbAside {
		// Keep the original locked until the complete replacement has taken
		// its name. No reader should find an empty replacement in between.
		original := db
		var kept string
		db, kept, err = replaceFirewallDB(root, func(fresh *FirewallDB, name string) error {
			replacement := plan
			replacement.result.SetAside = append(replacement.result.SetAside, name)
			return fresh.importFirewall(replacement)
		})
		if original != nil {
			err = errors.Join(err, original.Close())
		}
		if kept != "" {
			plan.result.SetAside = append(plan.result.SetAside, kept)
			plan.pending = append(plan.pending, kept)
		}
		if err != nil {
			return db, result, fmt.Errorf("replacing the damaged firewall database: %w", err)
		}
		if err = pruneFirewallSetAside(root, FirewallJournalName, kept+".pending"); err != nil {
			return db, result, err
		}
	} else if err = db.importFirewall(plan); err != nil {
		return db, result, fmt.Errorf("saving the firewall state in its database: %w", err)
	}
	db.dir, root = root, nil
	if err = plan.finishFiles(db.dir, db); err != nil {
		return db, result, err
	}
	// The marker of a finished reset stays until the copies are current.
	if err = finishFirewallClockReset(statePath, db.dir, db, firewallDBReady, firewallFiles{}, ledgerMark); err != nil {
		return db, result, err
	}
	settled = true
	db.openAs = key
	openFirewalls.Store(key, db)
	return db, result, nil
}

// Keep only basenames in the database. A restored directory can have a
// different path, and the caller needs the actual location on failure.
func (p firewallPlan) outcome(dir string) FirewallSettled {
	out := p.result
	out.SetAside = slices.Clone(out.SetAside)
	for i, kept := range out.SetAside {
		if slices.Contains(p.pending, kept) {
			kept += ".pending"
		}
		out.SetAside[i] = filepath.Join(dir, kept)
	}
	return out
}

func (p *firewallPlan) prepareFiles(root *safepath.Dir, files firewallFiles, condition firewallDBCondition) error {
	if err := p.removeFirewallLeftovers(root); err != nil {
		return err
	}
	settleStep()
	// With no saved clock the refresh has nothing to write over a bad
	// file. Older versions must see the same absence as the database.
	if files.leaseErr != nil && !errors.Is(files.leaseErr, fs.ErrNotExist) {
		if err := keepBadClock(root); err != nil {
			return err
		}
	}
	if p.stateAside {
		kept, asideErr := setFirewallFileAside(root, firewallStateCopy)
		if kept != "" {
			// A later sync, prune or listing can still fail. Report
			// where the file actually went on every return path.
			name := strings.TrimSuffix(kept, ".pending")
			p.result.SetAside = append(p.result.SetAside, name)
			p.pending = append(p.pending, name)
		}
		if asideErr != nil {
			return fmt.Errorf("%w: %w", firewall.ErrStateNotKeptAside, asideErr)
		}
		if err := pruneFirewallSetAside(root, firewallStateCopy, kept); err != nil {
			return err
		}
		settleStep()
	}
	entries, err := root.ReadDir()
	if err != nil {
		return err
	}
	// A repeated failure may have displaced a previously reported file
	// from the three kept. Do not send the operator to a missing file.
	p.result.SetAside = slices.DeleteFunc(p.result.SetAside, func(name string) bool {
		return !slices.ContainsFunc(entries, func(e os.DirEntry) bool {
			return e.Name() == name || e.Name() == name+".pending"
		})
	})
	p.pending = p.pending[:0]
	for _, entry := range entries {
		if name, ok := pendingFirewallAside(entry); ok {
			p.pending = append(p.pending, name)
		}
	}
	for _, kept := range p.pending {
		if !slices.Contains(p.result.SetAside, kept) {
			p.result.SetAside = append(p.result.SetAside, kept)
		}
		if condition == firewallDBNew && files.stateErr != nil {
			p.result.StartedEmpty = true
		}
	}
	return nil
}

func keepBadClock(root *safepath.Dir) error {
	kept, err := setFirewallFileAside(root, firewallLeaseCopy)
	if err != nil {
		return err
	}
	return pruneFirewallSetAside(root, firewallLeaseCopy, kept)
}

func (p *firewallPlan) finishFiles(root *safepath.Dir, db *FirewallDB) error {
	if p.clearLease {
		if err := root.Remove(firewallLeaseCopy); err != nil {
			return err
		}
	}
	if err := root.Sync(); err != nil {
		return err
	}
	settleStep()
	rows := db.rows.Load()
	p.result.Rows = rows.count()
	if rows.meta.Pending != nil {
		// Until both copies are on disk the import is unfinished. Ordinary
		// copy lag after a committed change never blocks a start.
		if err := db.RefreshCopy(); err != nil {
			return err
		}
	} else if p.recopy {
		_ = db.RefreshCopy() // reported by CopyError
	}
	settleStep()
	for len(p.pending) > 0 {
		kept := p.pending[0]
		if err := root.RenameTo(kept+".pending", root, kept); err != nil {
			return err
		}
		p.pending = p.pending[1:]
		if err := root.Sync(); err != nil {
			return err
		}
	}
	if rows.meta.Pending != nil {
		return db.finishImport()
	}
	return nil
}

// FinishFirewallClockReset finishes an interrupted clock reset and settles
// nothing else. The daemon calls it before the ledger's clock ticks, because a
// tick can hide whether the ledger had moved. The caller holds the state lock.
func FinishFirewallClockReset(statePath string, ledgerMark func() (time.Time, error)) error {
	pending, err := firewall.ClockResetPending(statePath)
	if err != nil || !pending {
		return err
	}
	root, err := openFirewallDir(statePath)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	firewallFilesMu.Lock()
	defer firewallFilesMu.Unlock()
	db, files, damaged, openErr := openForSettlement(root, false)
	if damaged != nil {
		defer func() { _ = damaged.Close() }()
	}
	condition := firewallDBNew
	if db != nil || openErr != nil {
		condition, err = db.condition(openErr)
	}
	if err == nil {
		err = finishFirewallClockReset(statePath, root, db, condition, files, ledgerMark)
	}
	if db != nil {
		err = errors.Join(err, db.Close())
	}
	return err
}

func finishFirewallClockReset(statePath string, root *safepath.Dir, db *FirewallDB, condition firewallDBCondition, files firewallFiles, ledgerMark func() (time.Time, error)) error {
	pending, err := firewall.ClockResetPending(statePath)
	if err != nil || !pending {
		return err
	}
	if ledgerMark == nil {
		return errors.New("a clock reset was not finished")
	}
	mark, err := ledgerMark()
	if err != nil {
		return fmt.Errorf("finishing the clock reset: %w", err)
	}
	if condition != firewallDBReady {
		var saved *firewall.LeaseCheckpoint
		if db != nil {
			saved, err = db.ReadLeaseCheckpoint()
			if err != nil && !errors.Is(err, firewall.ErrStateCorrupt) {
				return err
			}
		}
		if files.leaseErr != nil && !errors.Is(files.leaseErr, fs.ErrNotExist) {
			if err := keepBadClock(root); err != nil {
				return err
			}
		}
		return firewall.FinishClockResetFromCopies(statePath, saved, mark)
	}
	// The copies follow the move, but never replace a file that has to be
	// kept aside first.
	before := db.dir
	defer func() { db.dir = before }()
	if files.stateErr == nil && (files.leaseErr == nil || errors.Is(files.leaseErr, fs.ErrNotExist)) {
		db.dir = root
	}
	return firewall.FinishClockReset(statePath, db, mark)
}

// ResetFirewallClock preserves the result of an unfinished import and the
// distinction between a fresh host and a saved empty list. Moving timestamps
// is neither a new list nor an acknowledgement of damage.
func (j *FirewallDB) ResetFirewallClock(revision uint64, state firewall.FirewallState, lease *firewall.LeaseCheckpoint) error {
	j.rowsMu.Lock()
	defer j.rowsMu.Unlock()
	old, err := j.committedLocked()
	if err != nil {
		return err
	}
	if _, err = j.replaceLocked(revision, state, lease, old.meta.Pending, old.meta.Fresh); err != nil {
		return err
	}
	_ = j.copyLocked(lease != nil, true, false)
	return nil
}

// rewriteEmptyWindow writes the "no saved rows" of an older version's open
// window in full. It would answer "{}" by removing state.json.
func rewriteEmptyWindow(root *safepath.Dir) error {
	const name = "rollback.nft.state.json"
	data, err := readFirewallCopy(root, name)
	if firewall.PassingReadError(err) {
		return err
	}
	if err != nil {
		return nil //nolint:nilerr // leave missing or damaged windows to rollback recovery
	}
	// Older versions can also have saved a stamped copy verbatim. Their
	// rollback must count as a new list at the next start.
	rows, stamp, decodeErr := firewall.DecodeStateFile(data)
	if decodeErr != nil || stamp == nil && string(data) != "{}" {
		return nil //nolint:nilerr // only the rollback may reject a damaged window
	}
	data, err = json.Marshal(rows)
	if err != nil {
		return err
	}
	return writeFirewallCopy(root, name, data)
}

// importFirewall commits the planned rows and clock together and reads them
// back from the file.
func (j *FirewallDB) importFirewall(p firewallPlan) error {
	if p.rows == nil && p.lease == nil {
		return nil
	}
	j.rowsMu.Lock()
	defer j.rowsMu.Unlock()
	var revision uint64
	rows, err := j.committedLocked()
	if err == nil {
		revision = rows.meta.Revision
	} else if !errors.Is(err, firewall.ErrStateUninitialized) {
		return err
	}
	var next *firewallRows
	if p.rows != nil {
		next, err = j.replaceLocked(revision, *p.rows, p.lease, &p.result, p.fresh && !p.result.StartedEmpty)
	} else {
		updated := *rows
		updated.meta.Pending = &p.result
		next, err = j.commitRowsLocked(rows, &updated, nil, p.lease)
	}
	if err != nil {
		return err
	}
	j.rows.Store(nil)
	saved, err := j.committedLocked()
	if errors.Is(err, firewall.ErrStateUninitialized) {
		// After a commit, absence is a mismatch. The engine treats an
		// uninitialized store as permission to install an empty list.
		return fmt.Errorf("reading back: %w: missing rows", firewall.ErrStateCorrupt)
	}
	if err != nil {
		return fmt.Errorf("reading back: %w", err)
	}
	if !reflect.DeepEqual(saved, next) {
		return fmt.Errorf("reading back: %w: different rows", firewall.ErrStateCorrupt)
	}
	if p.lease != nil {
		ck, readErr := j.ReadLeaseCheckpoint()
		if readErr != nil {
			return fmt.Errorf("reading back the clock: %w", readErr)
		}
		if ck == nil || !sameStoredRow(ck, p.lease) {
			return fmt.Errorf("reading back: %w: different clock", firewall.ErrStateCorrupt)
		}
	}
	return nil
}

func (j *FirewallDB) finishImport() error {
	j.rowsMu.Lock()
	defer j.rowsMu.Unlock()
	old := j.rows.Load()
	next := *old
	next.meta.Pending = nil
	_, err := j.commitRowsLocked(old, &next, nil, nil)
	return err
}

// SettleStagedFirewall settles the firewall files of an unpacked archive and
// reports whether it holds saved rows. ledger is the database unpacked with
// them. Damaged files are refused: a restore must not lose rows unnoticed.
func SettleStagedFirewall(statePath, ledger string) (bool, error) {
	err := DisarmFirewallJournalSnapshot(filepath.Join(statePath, FirewallJournalPath))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	// Check both files even on a fresh host. A missing list is legitimate,
	// but must not hide a damaged checkpoint or an unfinished reset.
	dir, err := openFirewallDir(statePath)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	files, err := readFirewallFiles(dir)
	if err = errors.Join(err, dir.Close()); err != nil {
		return false, err
	}
	for _, readErr := range []error{files.stateErr, files.leaseErr} {
		if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
			return false, fmt.Errorf("%w: a firewall copy is damaged: %w", ErrCorruptArchive, readErr)
		}
	}
	ledgerMark := func() (time.Time, error) {
		_, at, readErr := readLedgerPosition(ledger, true)
		return at, readErr
	}
	if err = FinishFirewallClockReset(statePath, ledgerMark); err != nil {
		return false, fmt.Errorf("%w: unfinished clock reset: %w", ErrCorruptArchive, err)
	}
	// A reset can still need OpenFirewall to catch up a copy. Nothing
	// else can be writing to the private staging directory.
	_, err = readOfflineFirewallRows(statePath)
	if errors.Is(err, firewall.ErrStateUninitialized) {
		return false, nil
	}
	if err == nil {
		var db *FirewallDB
		var result FirewallSettled
		db, result, err = OpenFirewall(statePath, ledgerMark)
		if err == nil {
			err = errors.Join(db.CopyError(), db.Close())
		}
		if err == nil && (result.StartedEmpty || len(result.SetAside) != 0) {
			err = fmt.Errorf("%w: a saved file is damaged", firewall.ErrStateCorrupt)
		}
	}
	if errors.Is(err, firewall.ErrStateCorrupt) {
		err = fmt.Errorf("%w: firewall state: %w", ErrCorruptArchive, err)
	}
	return err == nil, err
}

// HasFirewallState tells restore whether replacing a journal-only archive
// would also discard a list or clock. A fresh database can have a checkpoint
// even though row readers still fall back to the legacy tracker.
func HasFirewallState(statePath string) (bool, error) {
	var present bool
	err := viewFirewall(statePath, func(db *FirewallDB, condition firewallDBCondition, f firewallFiles) error {
		fresh := false
		if condition == firewallDBReady {
			_, err := db.SavedRows()
			if fresh = errors.Is(err, firewall.ErrStateUninitialized); err != nil && !fresh {
				return err
			}
		}
		// Beside a fresh database our own copy holds nothing either.
		copyOnly := fresh && f.stateErr == nil && f.stateStamp != nil
		present = condition != firewallDBNew && !fresh || f.keptAside || !copyOnly && !errors.Is(f.stateErr, fs.ErrNotExist) ||
			f.lease != nil || f.leaseErr != nil && !errors.Is(f.leaseErr, fs.ErrNotExist)
		if present || db.db == nil {
			return nil
		}
		saved, err := db.ReadLeaseCheckpoint()
		present = saved != nil
		return err
	})
	return present, err
}

// PrepareFirewallRestore settles a private archive and carries forward the
// target's checkpoint when the archive has rows but no clock of its own.
// Keeping only the old stamped file would lose it beside the new database.
func PrepareFirewallRestore(stage, ledger, target string) (bool, error) {
	rows, err := SettleStagedFirewall(stage, ledger)
	if err != nil {
		return false, err
	}
	if rows {
		if _, err = os.Stat(filepath.Join(stage, "firewall", firewallLeaseCopy)); err == nil || !errors.Is(err, fs.ErrNotExist) {
			return true, err
		}
	}
	// A marker left on the target names the outgoing ledger. It must
	// never be interpreted against the incoming clock.
	if err = FinishFirewallClockReset(target, func() (time.Time, error) {
		_, at, readErr := readLedgerPosition(filepath.Join(target, "csm.db"), true)
		return at, readErr
	}); err != nil {
		return false, err
	}
	if !rows {
		return false, checkOfflineFirewallRead(target)
	}
	var saved *firewall.LeaseCheckpoint
	err = viewFirewall(target, func(db *FirewallDB, condition firewallDBCondition, f firewallFiles) error {
		if f.lease != nil && f.leaseStamp == nil {
			saved = f.lease
			return nil
		}
		if db != nil && db.db != nil {
			var readErr error
			saved, readErr = db.ReadLeaseCheckpoint()
			if readErr != nil && !errors.Is(readErr, firewall.ErrStateCorrupt) {
				return readErr
			}
		}
		if saved == nil && condition != firewallDBReady {
			saved = f.lease
		}
		if saved == nil && f.leaseErr != nil && !errors.Is(f.leaseErr, fs.ErrNotExist) {
			return fmt.Errorf("cannot keep the target firewall clock: %w", f.leaseErr)
		}
		return nil
	})
	if err != nil || saved == nil {
		return true, err
	}
	db, _, err := OpenFirewall(stage, nil)
	if err != nil {
		return false, err
	}
	err = db.SaveLeaseCheckpoint(*saved)
	return true, errors.Join(err, db.CopyError(), db.Close())
}

// ReadFirewallRows answers from the database if this process has it open.
// Otherwise it decides like OpenFirewall and writes nothing. It is an error,
// never an empty answer, if no saved rows can be read.
func ReadFirewallRows(statePath string) (rows firewall.FirewallState, err error) {
	if db := openFirewallAt(statePath); db != nil {
		return db.SavedRows()
	}
	firewallFilesMu.RLock()
	defer firewallFilesMu.RUnlock()
	if db := openFirewallAt(statePath); db != nil {
		return db.SavedRows()
	}
	if err = checkOfflineFirewallRead(statePath); err != nil {
		return firewall.FirewallState{}, err
	}
	rows, err = readOfflineFirewallRows(statePath)
	if changed := checkOfflineFirewallRead(statePath); changed != nil {
		return firewall.FirewallState{}, changed
	}
	return rows, err
}

// A restore can move a database out of the way. A clock reset can leave
// expiries on the old clock. Neither is an ordinary offline snapshot.
func checkOfflineFirewallRead(statePath string) error {
	if _, err := os.Lstat(filepath.Join(statePath, replaceListName)); err == nil {
		return errors.New("the state restore has not finished")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if pending, err := firewall.ClockResetPending(statePath); err != nil {
		return err
	} else if pending {
		return errors.New("the firewall clock reset has not finished")
	}
	return nil
}

func readOfflineFirewallRows(statePath string) (rows firewall.FirewallState, err error) {
	err = viewFirewall(statePath, func(db *FirewallDB, condition firewallDBCondition, f firewallFiles) error {
		switch {
		case f.stateErr == nil && (f.stateStamp == nil || condition != firewallDBReady):
			rows = f.state
			return nil
		case db.unfinished().StartedEmpty:
			return fmt.Errorf("%w: the interrupted recovery found no readable saved rows", firewall.ErrStateCorrupt)
		case condition == firewallDBReady:
			var readErr error
			rows, readErr = db.SavedRows()
			return readErr
		case errors.Is(f.stateErr, fs.ErrNotExist) && condition == firewallDBNew && !f.keptAside:
			return firewall.ErrStateUninitialized
		}
		return fmt.Errorf("%w: no saved rows can be read: state.json: %w", firewall.ErrStateCorrupt, f.stateErr)
	})
	return rows, err
}

// Only the configured state directory may be a symlink. Resolving its
// firewall child as well would let a different state borrow this handle.
func firewallStateKey(statePath string) (string, error) {
	root, err := filepath.Abs(statePath)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(root)
}

func openFirewallAt(statePath string) *FirewallDB {
	key, err := firewallStateKey(statePath)
	if err != nil {
		return nil
	}
	db, _ := openFirewalls.Load(key)
	open, _ := db.(*FirewallDB)
	return open
}

// SavedRows tells a host that never saved a row from one with empty lists.
func (j *FirewallDB) SavedRows() (firewall.FirewallState, error) {
	rows, err := j.committed()
	if err == nil && rows.meta.Fresh {
		err = firewall.ErrStateUninitialized
	}
	if err != nil {
		return firewall.FirewallState{}, err
	}
	return rows.detached(), nil
}

// unfinished is what an interrupted import had found, if there is one.
func (j *FirewallDB) unfinished() (found FirewallSettled) {
	if j != nil {
		if rows := j.rows.Load(); rows != nil && rows.meta.Pending != nil {
			found = *rows.meta.Pending
		}
	}
	return found
}

// CheckFirewall reports damage that the next opening would repair or set
// aside. A command that nobody watches leaves that to the daemon.
func CheckFirewall(statePath string) error {
	return viewFirewall(statePath, checkFirewallDamage)
}

func checkFirewallDamage(db *FirewallDB, condition firewallDBCondition, f firewallFiles) error {
	found := db.unfinished()
	if condition == firewallDBDamaged || f.keptAside || condition == firewallDBNew && f.stateStamp != nil ||
		found.StartedEmpty || found.Recovered != nil || len(found.SetAside) != 0 ||
		f.stateErr != nil && !errors.Is(f.stateErr, fs.ErrNotExist) {
		return fmt.Errorf("%w: the saved firewall state is damaged; start CSM once to recover it, then try again", firewall.ErrStateCorrupt)
	}
	return nil
}

// viewFirewall reads the database and the files and writes nothing.
func viewFirewall(statePath string, view func(*FirewallDB, firewallDBCondition, firewallFiles) error) error {
	db := &FirewallDB{}
	condition := firewallDBNew
	root, err := openFirewallDir(statePath)
	if errors.Is(err, fs.ErrNotExist) {
		if _, rootErr := safepath.DirExists(statePath); rootErr != nil {
			return rootErr
		}
		return view(db, condition, firewallFiles{stateErr: fs.ErrNotExist})
	}
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	file, err := root.OpenFile(FirewallJournalName, os.O_RDONLY, 0)
	if err == nil {
		var openErr error
		db, openErr = openFirewallDB(root, file, journalReadOnly)
		if db != nil {
			defer func() { _ = db.Close() }()
		}
		condition, err = db.condition(openErr)
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return fmt.Errorf("reading the firewall database: %w", err)
	}
	f, err := readFirewallFiles(root)
	if err != nil {
		return err
	}
	return view(db, condition, f)
}

func (r *firewallRows) count() int {
	total := 0
	for _, list := range r.meta.Lists {
		total += list.Rows
	}
	return total
}

var (
	renameFirewallAside = (*safepath.Dir).RenameTo // no replace
	syncFirewallAside   = (*safepath.Dir).Sync
)

var firewallSetAsideName = regexp.MustCompile(`^(.+)\.unreadable-(\d{8}T\d{6}Z)(?:-(\d+))?$`)

// Each listing needs its own directory offset.
func listFirewallFiles(root *safepath.Dir) ([]os.DirEntry, error) {
	list, err := root.Walk(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = list.Close() }()
	return list.ReadDir()
}

// Do not reuse gaps left by pruning. Otherwise the most recent file of
// the same second can have the lowest number and be pruned next.
func nextFirewallAside(root *safepath.Dir, name string) (string, error) {
	entries, err := listFirewallFiles(root)
	if err != nil {
		return "", err
	}
	stamp := time.Now().UTC().Format("20060102T150405Z")
	base := name + ".unreadable-" + stamp
	next := 0
	for _, entry := range entries {
		m := firewallSetAsideName.FindStringSubmatch(strings.TrimSuffix(entry.Name(), ".pending"))
		if m != nil && m[1] == name && m[2] == stamp {
			n, _ := strconv.Atoi(m[3])
			next = max(next, n+1)
		}
	}
	if next == 0 {
		return base, nil
	}
	return fmt.Sprintf("%s-%d", base, next), nil
}

// Until the import is complete a kept state file must be distinguishable
// from an old one. Otherwise a crash just after the rename would turn a
// lost list into a fresh install on the next start.
func setFirewallFileAside(root *safepath.Dir, name string) (string, error) {
	for {
		kept, err := nextFirewallAside(root, name)
		if err != nil {
			return "", err
		}
		if name == firewallStateCopy {
			kept += ".pending"
		}
		err = renameFirewallAside(root, name, root, kept)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		return kept, syncFirewallAside(root)
	}
}

// pruneFirewallSetAside removes all but the newest kept files of one name.
// The one just kept stays, even if the clock went back.
func pruneFirewallSetAside(root *safepath.Dir, name, kept string) error {
	entries, err := listFirewallFiles(root)
	if err != nil {
		return err
	}
	type aside struct {
		name, time string
		n          int
		directory  bool
		pending    bool
	}
	var old []aside
	for _, e := range entries {
		base := e.Name()
		pendingName, pending := pendingFirewallAside(e)
		if pending {
			base = pendingName
		}
		if m := firewallSetAsideName.FindStringSubmatch(base); m != nil && m[1] == name && e.Name() != kept && (e.Type().IsRegular() || e.IsDir()) {
			n, _ := strconv.Atoi(m[3])
			old = append(old, aside{e.Name(), m[2], n, e.IsDir(), pending})
		}
	}
	slices.SortFunc(old, func(a, b aside) int {
		// An unfinished import always follows the completed ones, even
		// when the clock went back before an interrupted rename.
		if a.pending != b.pending {
			if a.pending {
				return -1
			}
			return 1
		}
		if c := strings.Compare(b.time, a.time); c != 0 {
			return c
		}
		return b.n - a.n
	})
	limit := maxFirewallSetAside
	if kept != "" {
		limit--
	}
	for i := limit; i < len(old); i++ {
		if old[i].directory {
			// A directory in place of a copy may contain operator data.
			if err := root.RemoveDir(old[i].name); err != nil && !errors.Is(err, syscall.ENOTEMPTY) {
				return err
			}
			continue
		}
		if err := root.Remove(old[i].name); err != nil {
			return err
		}
	}
	return nil
}

var firewallCopyTemp = regexp.MustCompile(`^(?:\.(?:state|lease)\.json\.[0-9]+|(?:state|lease)\.json)\.tmp$`)

func pendingFirewallAside(e os.DirEntry) (string, bool) {
	name, ok := strings.CutSuffix(e.Name(), ".pending")
	if !ok || (!e.Type().IsRegular() && !e.IsDir()) {
		return "", false
	}
	m := firewallSetAsideName.FindStringSubmatch(name)
	return name, m != nil && (m[1] == firewallStateCopy || m[1] == FirewallJournalName && e.Type().IsRegular())
}

// removeFirewallLeftovers drops incomplete writes and finishes any
// pruning interrupted between a rename and a directory sync.
func (p *firewallPlan) removeFirewallLeftovers(root *safepath.Dir) error {
	entries, err := listFirewallFiles(root)
	if err != nil {
		return err
	}
	counts := make(map[string]int)
	for _, e := range entries {
		if !e.Type().IsRegular() && !e.IsDir() {
			continue
		}
		if kept, ok := pendingFirewallAside(e); ok {
			kind, _, _ := strings.Cut(kept, ".unreadable-")
			if kind == FirewallJournalName && p.dbAside && !slices.Contains(p.result.SetAside, kept) {
				// The exchange did not publish this replacement. It
				// cannot displace a damaged database from the three kept.
				if err := root.Remove(e.Name()); err != nil {
					return err
				}
				continue
			}
			counts[kind]++
		} else if m := firewallSetAsideName.FindStringSubmatch(e.Name()); m != nil {
			counts[m[1]]++
		}
		scratch := strings.HasPrefix(e.Name(), firewallJournalTemp) && IsExportScratch(e.Name())
		if e.Type().IsRegular() && (firewallCopyTemp.MatchString(e.Name()) || scratch) {
			if err := root.Remove(e.Name()); err != nil {
				return err
			}
		}
	}
	for _, name := range []string{firewallStateCopy, firewallLeaseCopy, FirewallJournalName} {
		if counts[name] > maxFirewallSetAside {
			if err := pruneFirewallSetAside(root, name, ""); err != nil {
				return err
			}
		}
	}
	return nil
}
