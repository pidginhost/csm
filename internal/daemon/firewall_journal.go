package daemon

import (
	"path/filepath"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/store"
)

// firewallJournal is the daemon's hold on the journal of the firewall
// changes the admission ledger does not record.
type firewallJournal struct {
	mu       sync.Mutex
	db       *store.FirewallJournal
	err      error  // why it could not be opened
	setAside string // where a damaged one was kept
	closed   bool
}

// attach gives engine the journal, opening it first if needed. Without one
// the engine refuses automatic blocks the ledger does not record.
func (j *firewallJournal) attach(engine *firewall.Engine, statePath string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return
	}
	if j.db == nil {
		first := j.err == nil
		var aside string
		j.db, aside, j.err = store.OpenFirewallJournal(filepath.Join(statePath, "firewall"))
		if aside != "" {
			j.setAside = aside
			csmlog.Warn("firewall action journal was damaged and a new one was started", "kept", aside)
		}
		if first && j.err != nil {
			csmlog.Warn("firewall action journal unavailable; automatic blocks outside the ledger wait", "err", j.err)
		}
	}
	if j.db == nil {
		engine.AttachJournal(nil)
		return
	}
	engine.AttachJournal(j.db)
}

// status is the place of a damaged journal and the open fault.
func (j *firewallJournal) status() (setAside string, err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.setAside, j.err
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

// copyTo writes a backup copy. The lock keeps the journal from being opened
// while nobody but the copy holds it.
func (j *firewallJournal) copyTo(statePath, path string, pin func() error) (bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.db == nil {
		if err := pin(); err != nil {
			return false, err
		}
		return store.CopyFirewallJournal(statePath, path)
	}
	return true, j.db.SnapshotWithState(path, pin)
}

func (j *firewallJournal) close() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.closed = true
	if j.db == nil {
		return
	}
	if err := j.db.Close(); err != nil {
		csmlog.Warn("firewall action journal did not close cleanly", "err", err)
	}
	j.db = nil
}

// maintain settles unclear changes, sends the audits still due, and bounds
// the history. A journal that could not be opened is tried again.
func (j *firewallJournal) maintain(engine *firewall.Engine, statePath string, before time.Time) {
	j.mu.Lock()
	if j.closed {
		j.mu.Unlock()
		return
	}
	missing := j.db == nil
	j.mu.Unlock()
	if missing {
		j.attach(engine, statePath)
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
	engine := d.fwEngine
	if engine == nil {
		return
	}
	cfg := d.currentCfg()
	var before time.Time
	if cfg.Retention.Enabled && cfg.Retention.HistoryDays > 0 {
		before = time.Now().AddDate(0, 0, -cfg.Retention.HistoryDays)
	}
	d.fwJournal.maintain(engine, cfg.StatePath, before)
}
