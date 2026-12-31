package store

import (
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
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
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
}

func readFirewallFiles(dir string) (firewallFiles, error) {
	var f firewallFiles
	path := filepath.Join(dir, firewallStateCopy)
	data, err := readFirewallCopy(path)
	if firewall.PassingReadError(err) {
		return f, err
	}
	if err == nil {
		f.state, f.stateStamp, err = firewall.DecodeStateFile(data)
	}
	if f.stateErr = err; err == nil {
		if info, statErr := os.Stat(path); statErr == nil {
			f.stateTime = info.ModTime()
		}
	}
	data, err = readFirewallCopy(filepath.Join(dir, firewallLeaseCopy))
	if firewall.PassingReadError(err) {
		return f, err
	}
	if err == nil {
		var ck firewall.LeaseCheckpoint
		ck, f.leaseStamp, err = firewall.DecodeLeaseFile(data)
		if err == nil && !ck.Valid() {
			err = errors.New("incomplete clock")
		}
		if err == nil {
			f.lease = &ck
		}
	}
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
	for _, err := range []error{clockErr, rowsErr} {
		switch {
		case err == nil || errors.Is(err, firewall.ErrStateUninitialized):
		case errors.Is(err, firewall.ErrStateCorrupt):
			return firewallDBDamaged, nil
		default:
			return 0, err
		}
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
	recopy     bool // the database stands and a copy differs from it
	fresh      bool // there were no rows anywhere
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
		meta := db.rows.Load().meta
		stamp := f.stateStamp
		p.recopy = stamp == nil || stamp.Store != meta.Store || stamp.Revision != meta.Revision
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
	if condition == firewallDBDamaged {
		p.lease = f.lease
		return p, nil
	}
	saved, err := db.ReadLeaseCheckpoint()
	if err != nil {
		return p, err
	}
	if f.lease != nil && (f.leaseStamp == nil || saved == nil) {
		p.lease = f.lease
	} else if saved != nil {
		p.recopy = p.recopy || f.lease == nil || *f.lease != *saved || f.leaseStamp.Store != db.rows.Load().meta.Store
	}
	return p, nil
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
	key, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, result, err
	}
	root, err := safepath.OpenDir(dir)
	if err != nil {
		return nil, result, err
	}
	defer func() { _ = root.Close() }()
	settled := false
	defer func() {
		// Also on a panic: the lock must not outlive a failed start.
		if !settled && db != nil {
			err = errors.Join(err, db.Close())
			db = nil
		}
	}()
	file, err := root.OpenFile(FirewallJournalName, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, result, err
	}
	db, _, openErr := openFirewallDB(root, file, journalCreate)
	condition, err := db.condition(openErr)
	if err != nil {
		return db, result, fmt.Errorf("opening the firewall database: %w", err)
	}
	if err = finishFirewallClockReset(statePath, db, condition, ledgerMark); err != nil {
		return db, result, err
	}
	if err = removeFirewallLeftovers(root, dir); err != nil {
		return db, result, err
	}
	if err = rewriteEmptyWindow(dir); err != nil {
		return db, result, err
	}
	files, err := readFirewallFiles(dir)
	if err != nil {
		return db, result, err
	}
	plan, err := planFirewall(db, condition, files)
	if err != nil {
		return db, result, err
	}
	result = plan.result
	settleStep()
	if plan.stateAside {
		kept, asideErr := setFirewallFileAside(root, dir, firewallStateCopy)
		if kept != "" {
			result.SetAside = append(result.SetAside, filepath.Join(dir, kept))
		}
		if asideErr != nil {
			return db, result, fmt.Errorf("%w: %w", firewall.ErrStateNotKeptAside, asideErr)
		}
		settleStep()
	}
	if plan.dbAside {
		if db != nil {
			if err = db.Close(); err != nil {
				return nil, result, err
			}
		}
		// The replacement is complete before it takes the name, so a crash
		// cannot leave a database that looks new and hides the damage.
		var kept string
		db, kept, err = replaceFirewallDB(root, func(fresh *FirewallDB) error { return fresh.importFirewall(plan) })
		if err != nil {
			return db, result, fmt.Errorf("replacing the damaged firewall database: %w", err)
		}
		result.SetAside = append(result.SetAside, filepath.Join(dir, kept))
		if err = pruneFirewallSetAside(root, dir, FirewallJournalName, kept); err != nil {
			return db, result, err
		}
	} else if err = db.importFirewall(plan); err != nil {
		return db, result, fmt.Errorf("saving the firewall state in its database: %w", err)
	}
	if err = root.Sync(); err != nil {
		return db, result, err
	}
	settleStep()
	db.dir = dir
	if plan.rows != nil || plan.lease != nil {
		// Until both copies are on disk a file without our stamp stays the
		// complete record, so no change may follow.
		err = db.RefreshCopy()
	} else if plan.recopy {
		_ = db.RefreshCopy() // reported by CopyError
	}
	if err != nil {
		return db, result, err
	}
	settleStep()
	rows, err := db.committed()
	if err != nil {
		return db, result, err
	}
	result.Rows = rows.count()
	// The marker of a finished reset stays until the copies are current.
	if err = finishFirewallClockReset(statePath, db, firewallDBReady, ledgerMark); err != nil {
		return db, result, err
	}
	settled = true
	db.openAs = key
	openFirewalls.Store(key, db)
	return db, result, nil
}

// FinishFirewallClockReset finishes an interrupted clock reset and settles
// nothing else. The daemon calls it before the ledger's clock ticks, because a
// tick can hide whether the ledger had moved. The caller holds the state lock.
func FinishFirewallClockReset(statePath string, ledgerMark func() (time.Time, error)) error {
	pending, err := firewall.ClockResetPending(statePath)
	if err != nil || !pending {
		return err
	}
	root, err := safepath.OpenDir(filepath.Join(statePath, "firewall"))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	firewallFilesMu.Lock()
	defer firewallFilesMu.Unlock()
	file, err := root.OpenFile(FirewallJournalName, os.O_RDWR, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return finishFirewallClockReset(statePath, nil, firewallDBNew, ledgerMark)
	}
	if err != nil {
		return err
	}
	db, _, openErr := openFirewallDB(root, file, journalCreate)
	condition, err := db.condition(openErr)
	if err == nil {
		err = finishFirewallClockReset(statePath, db, condition, ledgerMark)
	}
	if db != nil {
		err = errors.Join(err, db.Close())
	}
	return err
}

func finishFirewallClockReset(statePath string, db *FirewallDB, condition firewallDBCondition, ledgerMark func() (time.Time, error)) error {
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
		return firewall.FinishClockReset(statePath, nil, mark)
	}
	// The copies follow the move, but never replace a file that has to be
	// kept aside first.
	before := db.dir
	defer func() { db.dir = before }()
	dir := filepath.Join(statePath, "firewall")
	if data, readErr := readFirewallCopy(filepath.Join(dir, firewallStateCopy)); readErr == nil {
		if _, _, decodeErr := firewall.DecodeStateFile(data); decodeErr == nil {
			db.dir = dir
		}
	}
	return firewall.FinishClockReset(statePath, db, mark)
}

// rewriteEmptyWindow writes the "no saved rows" of an older version's open
// window in full. It would answer "{}" by removing state.json.
func rewriteEmptyWindow(dir string) error {
	path := filepath.Join(dir, "rollback.nft.state.json")
	data, err := readFirewallCopy(path)
	if err != nil || string(data) != "{}" {
		if firewall.PassingReadError(err) {
			return err
		}
		return nil
	}
	return atomicio.AtomicWriteJSON(path, 0o600, firewall.FirewallState{})
}

// importFirewall commits the planned rows and clock together and reads them
// back from the file.
func (j *FirewallDB) importFirewall(p firewallPlan) error {
	if p.rows == nil {
		if p.lease == nil {
			return nil
		}
		return j.SaveLeaseCheckpoint(*p.lease)
	}
	j.rowsMu.Lock()
	defer j.rowsMu.Unlock()
	var revision uint64
	if rows, err := j.committedLocked(); err == nil {
		revision = rows.meta.Revision
	} else if !errors.Is(err, firewall.ErrStateUninitialized) {
		return err
	}
	next, err := j.replaceLocked(revision, *p.rows, p.lease, p.fresh)
	if err != nil {
		return err
	}
	j.rows.Store(nil)
	saved, err := j.committedLocked()
	if err != nil {
		return fmt.Errorf("reading back: %w", err)
	}
	if !reflect.DeepEqual(saved, next) {
		return fmt.Errorf("reading back: %w: different rows", firewall.ErrStateCorrupt)
	}
	return nil
}

// SettleStagedFirewall settles the firewall files of an unpacked archive and
// reports whether it holds saved rows. ledger is the database unpacked with
// them. Damaged files are refused: a restore must not lose rows unnoticed.
func SettleStagedFirewall(statePath, ledger string) (bool, error) {
	err := DisarmFirewallJournalSnapshot(filepath.Join(statePath, FirewallJournalPath))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	_, err = ReadFirewallRows(statePath)
	if errors.Is(err, firewall.ErrStateUninitialized) {
		return false, nil
	}
	if err == nil {
		var db *FirewallDB
		var result FirewallSettled
		db, result, err = OpenFirewall(statePath, func() (time.Time, error) {
			_, at, readErr := readLedgerPosition(ledger, true)
			return at, readErr
		})
		if err == nil {
			err = db.Close()
		}
		if err == nil && len(result.SetAside) != 0 {
			err = fmt.Errorf("%w: a saved file is damaged", firewall.ErrStateCorrupt)
		}
	}
	if errors.Is(err, firewall.ErrStateCorrupt) {
		err = fmt.Errorf("%w: firewall state: %w", ErrCorruptArchive, err)
	}
	return err == nil, err
}

// ReadFirewallRows answers from the database if this process has it open.
// Otherwise it decides like OpenFirewall and writes nothing. It is an error,
// never an empty answer, if no saved rows can be read.
func ReadFirewallRows(statePath string) (rows firewall.FirewallState, err error) {
	if db := openFirewallAt(statePath); db != nil {
		return db.savedRows()
	}
	firewallFilesMu.RLock()
	defer firewallFilesMu.RUnlock()
	if db := openFirewallAt(statePath); db != nil {
		return db.savedRows()
	}
	err = viewFirewall(statePath, func(db *FirewallDB, condition firewallDBCondition, f firewallFiles) error {
		switch {
		case f.stateErr == nil && (f.stateStamp == nil || condition != firewallDBReady):
			rows = f.state
			return nil
		case condition == firewallDBReady:
			var readErr error
			rows, readErr = db.savedRows()
			return readErr
		case errors.Is(f.stateErr, fs.ErrNotExist) && condition == firewallDBNew:
			return firewall.ErrStateUninitialized
		}
		return fmt.Errorf("%w: no saved rows can be read: state.json: %w", firewall.ErrStateCorrupt, f.stateErr)
	})
	return rows, err
}

func openFirewallAt(statePath string) *FirewallDB {
	key, err := filepath.EvalSymlinks(filepath.Join(statePath, "firewall"))
	if err != nil {
		return nil
	}
	db, _ := openFirewalls.Load(key)
	open, _ := db.(*FirewallDB)
	return open
}

// savedRows tells a host that never saved a row from one with empty lists.
func (j *FirewallDB) savedRows() (firewall.FirewallState, error) {
	rows, err := j.committed()
	if err == nil && rows.meta.Fresh {
		err = firewall.ErrStateUninitialized
	}
	if err != nil {
		return firewall.FirewallState{}, err
	}
	return rows.detached(), nil
}

// CheckFirewall reports damage that the next opening would repair or set
// aside. A command that nobody watches leaves that to the daemon.
func CheckFirewall(statePath string) error {
	return viewFirewall(statePath, func(_ *FirewallDB, condition firewallDBCondition, f firewallFiles) error {
		if condition == firewallDBDamaged || condition == firewallDBNew && f.stateStamp != nil ||
			f.stateErr != nil && !errors.Is(f.stateErr, fs.ErrNotExist) {
			return fmt.Errorf("%w: the saved firewall state is damaged; start CSM once to recover it, then try again", firewall.ErrStateCorrupt)
		}
		return nil
	})
}

// viewFirewall reads the database and the files and writes nothing.
func viewFirewall(statePath string, view func(*FirewallDB, firewallDBCondition, firewallFiles) error) error {
	dir := filepath.Join(statePath, "firewall")
	db := &FirewallDB{}
	condition := firewallDBNew
	root, err := safepath.OpenDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return view(db, condition, firewallFiles{stateErr: fs.ErrNotExist})
	}
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	file, err := root.OpenFile(FirewallJournalName, os.O_RDONLY, 0)
	if err == nil {
		var openErr error
		db, _, openErr = openFirewallDB(root, file, journalReadOnly)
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
	f, err := readFirewallFiles(dir)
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

// setFirewallFileAside keeps a damaged file under a dated name. It returns
// the name with an error if the file moved but may not stay there.
func setFirewallFileAside(root *safepath.Dir, dir, name string) (string, error) {
	base := name + ".unreadable-" + time.Now().UTC().Format("20060102T150405Z")
	kept := base
	for i := 1; ; i++ {
		err := renameFirewallAside(root, name, root, kept)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
		kept = fmt.Sprintf("%s-%d", base, i)
	}
	if err := syncFirewallAside(root); err != nil {
		return kept, err
	}
	return kept, pruneFirewallSetAside(root, dir, name, kept)
}

var firewallSetAsideName = regexp.MustCompile(`^(.+)\.unreadable-(\d{8}T\d{6}Z)(?:-(\d+))?$`)

// pruneFirewallSetAside removes all but the newest kept files of one name.
// The one just kept stays, even if the clock went back.
func pruneFirewallSetAside(root *safepath.Dir, dir, name, kept string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	type aside struct {
		name, time string
		n          int
	}
	var old []aside
	for _, e := range entries {
		if m := firewallSetAsideName.FindStringSubmatch(e.Name()); m != nil && m[1] == name && e.Name() != kept && e.Type().IsRegular() {
			n, _ := strconv.Atoi(m[3])
			old = append(old, aside{e.Name(), m[2], n})
		}
	}
	slices.SortFunc(old, func(a, b aside) int {
		if c := strings.Compare(b.time, a.time); c != 0 {
			return c
		}
		return b.n - a.n
	})
	for i := maxFirewallSetAside - 1; i < len(old); i++ {
		if err := root.Remove(old[i].name); err != nil {
			return err
		}
	}
	return nil
}

// removeFirewallLeftovers drops what a crash left of a write to a copy.
func removeFirewallLeftovers(root *safepath.Dir, dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		for _, name := range []string{firewallStateCopy, firewallLeaseCopy} {
			part, _ := filepath.Match("."+name+".*.tmp", e.Name())
			if (part || e.Name() == name+".tmp") && e.Type().IsRegular() {
				if err := root.Remove(e.Name()); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
