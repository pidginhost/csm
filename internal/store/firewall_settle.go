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

// passingReadError reports a read that may work next time, such as one
// without a free file descriptor. It says nothing about the file, so a start
// fails and is tried again instead of going on without the saved rows.
func passingReadError(err error) bool {
	return err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.EIO) && !errors.Is(err, syscall.EISDIR)
}

func readFirewallFiles(dir string) (firewallFiles, error) {
	var f firewallFiles
	path := filepath.Join(dir, firewallStateCopy)
	data, err := readFirewallCopy(path)
	if passingReadError(err) {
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
	if passingReadError(err) {
		return f, err
	}
	if err == nil {
		var ck firewall.LeaseCheckpoint
		ck, f.leaseStamp, err = firewall.DecodeLeaseFile(data)
		if err == nil && (ck.Lease.IsZero() || ck.BootID == "" || ck.SinceBoot < 0) {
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
	dir := filepath.Join(statePath, "firewall")
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return nil, result, err
	}
	if err = finishFirewallClockReset(statePath, ledgerMark); err != nil {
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
	if err = removeFirewallLeftovers(root, dir); err != nil {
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
	settled = true
	return db, result, nil
}

func finishFirewallClockReset(statePath string, ledgerMark func() (time.Time, error)) error {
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
	return firewall.FinishClockReset(statePath, mark)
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
	next, err := j.replaceLocked(revision, *p.rows, p.lease)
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

// SettleStagedFirewall settles the files of an unpacked archive.
func SettleStagedFirewall(statePath string) (FirewallSettled, error) {
	db, result, err := OpenFirewall(statePath, nil)
	if err != nil {
		return result, err
	}
	return result, db.Close()
}

// ReadFirewallRows decides like OpenFirewall and writes nothing. It is an
// error, never an empty answer, if no saved rows can be read.
func ReadFirewallRows(statePath string) (firewall.FirewallState, error) {
	none := firewall.FirewallState{}
	dir := filepath.Join(statePath, "firewall")
	root, err := safepath.OpenDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return none, nil
	}
	if err != nil {
		return none, err
	}
	defer func() { _ = root.Close() }()
	db := &FirewallDB{}
	condition := firewallDBNew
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
		return none, fmt.Errorf("reading the firewall database: %w", err)
	}
	f, err := readFirewallFiles(dir)
	if err != nil {
		return none, err
	}
	switch {
	case f.stateErr == nil && (f.stateStamp == nil || condition != firewallDBReady):
		return f.state, nil
	case condition == firewallDBReady:
		rows, _, readErr := db.ReadFirewallState()
		return rows, readErr
	case errors.Is(f.stateErr, fs.ErrNotExist) && condition == firewallDBNew:
		return none, nil
	}
	return none, fmt.Errorf("%w: no saved rows can be read", firewall.ErrStateCorrupt)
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
