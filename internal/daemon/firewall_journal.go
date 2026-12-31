package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/store"
)

// firewallJournal is the daemon's hold on the firewall database: the saved
// rows, the clock, and the journal of the changes the admission ledger does
// not record.
type firewallJournal struct {
	mu       sync.Mutex
	db       *store.FirewallDB
	reader   atomic.Pointer[firewallRowSource]
	setAside string // where a damaged one was kept
	closed   bool
}

// A reader can be called while the engine holds its lock. Publish the
// handle or the opening error together, without taking either lock to read.
type firewallRowSource struct {
	path string
	root os.FileInfo
	db   *store.FirewallDB
	err  error
}

func (src *firewallRowSource) matches(path string) bool {
	if src.path == path {
		return true
	}
	// A caller can use another name for this directory. Even an open
	// failure belongs to the directory, not just its configured name.
	info, err := os.Stat(path)
	return err == nil && src.root != nil && os.SameFile(src.root, info)
}

func (j *firewallJournal) readRows(path string) (firewall.FirewallState, error) {
	src := j.reader.Load()
	if src == nil || !src.matches(path) {
		return store.ReadFirewallRows(path)
	}
	if src.err != nil {
		return firewall.FirewallState{}, src.err
	}
	return src.db.SavedRows()
}

type firewallOpen func(statePath string) (*store.FirewallDB, store.FirewallSettled, error)

// openFirewallStore settles the database with the files older versions use.
func openFirewallStore(statePath string) (*store.FirewallDB, store.FirewallSettled, error) {
	return store.OpenFirewall(statePath, func() (time.Time, error) {
		clock, err := store.ReadAdmissionClock(store.Global())
		return clock.Now(), err
	})
}

// start opens the database once. settled is empty when it was open already.
func (j *firewallJournal) start(statePath string, open firewallOpen) (*store.FirewallDB, store.FirewallSettled, error) {
	// A timer must not restore the file between settlement and publication.
	// The window lock is always outside the journal and engine locks.
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil, store.FirewallSettled{}, firewall.ErrJournalUnavailable
	}
	if j.db != nil {
		return j.db, store.FirewallSettled{}, nil
	}
	if open == nil {
		open = openFirewallStore
	}
	db, settled, err := open(statePath)
	for _, kept := range settled.SetAside {
		if strings.HasPrefix(filepath.Base(kept), store.FirewallJournalName) {
			j.setAside = kept
		}
	}
	root, _ := os.Stat(statePath)
	j.reader.Store(&firewallRowSource{path: statePath, root: root, db: db, err: err})
	if err != nil {
		return nil, settled, err
	}
	j.db = db
	firewallRollbackStore = db
	return db, settled, nil
}

func (j *firewallJournal) isOpen() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.db != nil || j.closed
}

// copyError says why the files older versions read are behind.
func (j *firewallJournal) copyError() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.db == nil {
		return nil
	}
	return j.db.CopyError()
}

// repairCopy writes the files older versions read again if they are behind.
// The store logs a failure once, and status shows it until it clears.
func (j *firewallJournal) repairCopy() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.db != nil && j.db.CopyError() != nil {
		_ = j.db.RefreshCopy()
	}
}

// status is the place of a damaged journal and the open fault.
func (j *firewallJournal) status() (setAside string, err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if src := j.reader.Load(); src != nil {
		return j.setAside, src.err
	}
	return j.setAside, nil
}

// record reads one action. open lists those without a settled outcome.
func (j *firewallJournal) record(id string) (firewall.JournalRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.db == nil {
		return firewall.JournalRecord{}, firewall.ErrJournalUnavailable
	}
	return j.db.FirewallActionRecord(id)
}

func (j *firewallJournal) open() ([]firewall.JournalRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.db == nil {
		return nil, firewall.ErrJournalUnavailable
	}
	return j.db.OpenFirewallActions()
}

// copyTo writes the files of a backup. The lock keeps the database from being
// opened while nobody but the copy holds it.
func (j *firewallJournal) copyTo(statePath, dir string, pin func() error) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.db == nil {
		if err := pin(); err != nil {
			return err
		}
		return store.CopyFirewallFiles(statePath, dir)
	}
	return j.db.SnapshotWithLedger(dir, pin)
}

func (j *firewallJournal) close() {
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return
	}
	j.closed = true
	j.reader.Store(nil)
	// Leave the marker for the next process. No old timer may write to
	// the files after we give up the database and the state lock.
	firewallDeadmanArmed = nil
	firewallDeadmanOnRollback = nil
	firewallDeadmanAlert = nil
	firewallRollbackMonitor = nil
	firewallRollbackStore = nil
	firewallBatchHold, firewallRowGate, firewallRetime = nil, nil, nil
	firewallRetimeDue = false
	if j.db == nil {
		return
	}
	if err := j.db.Close(); err != nil {
		csmlog.Warn("firewall action journal did not close cleanly", "err", err)
	}
	j.db = nil
}

// maintain settles unclear changes, sends the audits still due, and bounds
// the history.
func (j *firewallJournal) maintain(engine *firewall.Engine, before time.Time) {
	j.mu.Lock()
	closed := j.closed
	j.mu.Unlock()
	if closed {
		return
	}
	if err := engine.SettleOpenActions(); err != nil {
		csmlog.Warn("some firewall changes are still without a confirmed outcome or log entry", "err", err)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.db == nil {
		return
	}
	if _, err := j.db.Sweep(before); err != nil {
		csmlog.Warn("firewall action history could not be trimmed", "err", err)
	}
}

// maintainFirewallJournal runs on the maintenance tick.
func (d *Daemon) maintainFirewallJournal() {
	defer d.fwJournal.repairCopy()
	engine := d.fwEngine
	if engine == nil {
		if fw := config.EffectiveFirewallConfig(d.cfg); fw == nil || !fw.Enabled {
			d.openUnusedFirewall(nil)
		}
		return
	}
	cfg := d.currentCfg()
	var before time.Time
	if cfg.Retention.Enabled && cfg.Retention.HistoryDays > 0 {
		before = time.Now().AddDate(0, 0, -cfg.Retention.HistoryDays)
	}
	d.fwJournal.maintain(engine, before)
}
