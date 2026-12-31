//go:build linux

package daemon

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// windowOnDatabase is a daemon's open database with one block saved when the
// rollback window opens.
func windowOnDatabase(t *testing.T) (*firewall.Engine, *faultyRows, string) {
	t.Helper()
	d, _, rollbackFile, _, _ := setupFirewallDeadmanState(t)
	rows := rowsOnDisk(t, d.cfg.StatePath)
	firewallDeadmanMu.Lock()
	firewallRollbackStore = rows
	firewallDeadmanMu.Unlock()
	t.Cleanup(func() {
		firewallDeadmanMu.Lock()
		firewallRollbackStore = nil
		firewallDeadmanMu.Unlock()
	})
	saveRows(t, rows, firewall.FirewallState{Blocked: []firewall.BlockedEntry{{IP: "203.0.113.9", Reason: "before"}}})
	engine, err := engineOnDisk(t, &firewall.FirewallConfig{Enabled: true}, d.cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if err = snapshotFirewallState(rollbackFile); err != nil {
		t.Fatal(err)
	}
	return engine, rows, rollbackFile
}

// The running engine and the files of older versions both follow a rollback.
func TestRollbackRestoresRowsInTheDatabase(t *testing.T) {
	engine, rows, rollbackFile := windowOnDatabase(t)
	if raw := mustRead(t, firewallStateSnapshotPath(rollbackFile)); bytes.Contains(raw, []byte(`"copy"`)) {
		t.Fatalf("an older version would restore rows that look like our copy: %s", raw)
	}
	saveRows(t, rows, firewall.FirewallState{Allowed: []firewall.AllowedEntry{{IP: "192.0.2.20"}}})
	if engine.IsBlocked("203.0.113.9") {
		t.Fatal("the window's change was not seeded")
	}
	if restored, err := restoreFirewallStateSnapshot(rollbackFile); err != nil || !restored {
		t.Fatalf("restore = %t, %v", restored, err)
	}
	if !engine.IsBlocked("203.0.113.9") || engine.IsAllowed("192.0.2.20") {
		t.Fatal("the engine kept the window's rows")
	}
	state, ours, err := firewall.DecodeStateFile(mustRead(t, firewallStateFileFor(rollbackFile)))
	if err != nil || ours == nil || len(state.Blocked) != 1 || len(state.Allowed) != 0 {
		t.Fatalf("copy after the rollback: %+v, stamp %v, %v", state, ours, err)
	}
}

// An older version rolls a window back by copying the saved rows over
// state.json. The next start takes them, not the changes made inside the
// window, also when there were no rows to save.
func TestOlderVersionRollsTheWindowBack(t *testing.T) {
	for _, before := range []firewall.FirewallState{{}, {Blocked: []firewall.BlockedEntry{{IP: "203.0.113.9", Reason: "before"}}}} {
		_, rows, rollbackFile := windowOnDatabase(t)
		saveRows(t, rows, before)
		if err := snapshotFirewallState(rollbackFile); err != nil {
			t.Fatal(err)
		}
		saveRows(t, rows, firewall.FirewallState{Allowed: []firewall.AllowedEntry{{IP: "192.0.2.20"}}})
		firewallRollbackStore = nil
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		snapshot := mustRead(t, firewallStateSnapshotPath(rollbackFile))
		if string(snapshot) == "{}" {
			t.Fatal("an older version would remove state.json")
		}
		writeTestFile(t, firewallStateFileFor(rollbackFile), string(snapshot))
		db, settled, err := store.OpenFirewall(filepath.Dir(filepath.Dir(rollbackFile)), nil)
		if err != nil {
			t.Fatal(err)
		}
		state, _, err := db.ReadFirewallState()
		if err != nil || !settled.Imported || len(state.Allowed) != 0 || len(state.Blocked) != len(before.Blocked) {
			t.Fatalf("after the older rollback: %+v, %+v, %v", state, settled, err)
		}
		if err = db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// Older versions wrote "{}" when there was no state.json.
func TestRollbackFromAnOlderEmptySnapshot(t *testing.T) {
	engine, _, rollbackFile := windowOnDatabase(t)
	writeTestFile(t, firewallStateSnapshotPath(rollbackFile), "{}")
	if restored, err := restoreFirewallStateSnapshot(rollbackFile); err != nil || !restored || engine.IsBlocked("203.0.113.9") {
		t.Fatalf("restore = %t, %v", restored, err)
	}
}

// An older version can copy a stamped file verbatim when it opens a
// window. A rollback with no database open must survive the next start.
func TestRollbackWithNoStoreMakesStampedRowsAuthoritative(t *testing.T) {
	d, _, rollback, _, _ := setupFirewallDeadmanState(t)
	db, _, err := openFirewallStore(d.cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	saveRows(t, db, firewall.FirewallState{Blocked: []firewall.BlockedEntry{{IP: "203.0.113.9"}}})
	snapshot := mustRead(t, firewallStateFileFor(rollback))
	writeTestFile(t, firewallStateSnapshotPath(rollback), string(snapshot))
	saveRows(t, db, firewall.FirewallState{})
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	if restored, restoreErr := restoreFirewallStateSnapshot(rollback); restoreErr != nil || !restored {
		t.Fatalf("restore = %v, %v", restored, restoreErr)
	}
	db, result, err := openFirewallStore(d.cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	rows, _, err := db.ReadFirewallState()
	if err != nil || !result.Imported || len(rows.Blocked) != 1 || rows.Blocked[0].IP != "203.0.113.9" {
		t.Fatalf("lost rollback on restart: %+v, %+v, %v", rows, result, err)
	}
}

func TestRollbackReportsAFailedSave(t *testing.T) {
	_, rows, rollbackFile := windowOnDatabase(t)
	rows.noWrites.Store(true)
	if restored, err := restoreFirewallStateSnapshot(rollbackFile); restored || !errors.Is(err, errRowsFault) {
		t.Fatalf("restore = %t, %v", restored, err)
	}
	rows.noReads.Store(true)
	if err := snapshotFirewallState(rollbackFile); !errors.Is(err, errRowsFault) {
		t.Fatalf("a window opened without its rows: %v", err)
	}
}

// changingRows saves a change of the engine's between the rollback's read of
// the revision and its write.
type changingRows struct {
	*faultyRows
	changes int
}

func (c *changingRows) ReplaceFirewallState(revision uint64, state firewall.FirewallState) (uint64, error) {
	if c.changes > 0 {
		c.changes--
		if _, err := c.faultyRows.ReplaceFirewallState(revision, firewall.FirewallState{Allowed: []firewall.AllowedEntry{{IP: "192.0.2.20", Port: c.changes}}}); err != nil {
			return 0, err
		}
	}
	return c.faultyRows.ReplaceFirewallState(revision, state)
}

func TestRollbackWinsOverAConcurrentChange(t *testing.T) {
	engine, rows, rollbackFile := windowOnDatabase(t)
	firewallDeadmanMu.Lock()
	firewallRollbackStore = &changingRows{faultyRows: rows, changes: 3}
	firewallDeadmanMu.Unlock()
	if restored, err := restoreFirewallStateSnapshot(rollbackFile); err != nil || !restored {
		t.Fatalf("restore = %t, %v", restored, err)
	}
	if !engine.IsBlocked("203.0.113.9") || engine.IsAllowed("192.0.2.20") {
		t.Fatal("a change made during the rollback survived it")
	}
}

// Check the rows at the last instant the kernel snapshot is still protected
// by the engine lock. The next mutation must see the restored rows.
type rollbackObserver struct {
	afterCapture func()
	afterRestore func()
}

func (*rollbackObserver) AppliedRuleset() string { return "" }
func (m *rollbackObserver) CaptureRuleset(capture func() error) error {
	err := capture()
	m.afterCapture()
	return err
}
func (m *rollbackObserver) RestoreRuleset(_ string, restore func() error) (error, error) {
	err := restore()
	m.afterRestore()
	return err, nil
}

func TestRollbackPairsKernelAndRowsUnderTheEngineLock(t *testing.T) {
	_, rows, rollback := windowOnDatabase(t)
	snapshot := firewallStateSnapshotPath(rollback)
	writeTestFile(t, snapshot, "{}")
	captured := false
	m := &rollbackObserver{afterCapture: func() {
		got, stamp, err := firewall.DecodeStateFile(mustRead(t, snapshot))
		if err != nil || stamp != nil || len(got.Blocked) != 1 || got.Blocked[0].Reason != "before" {
			t.Fatalf("rows missing when kernel capture returned: %+v, %v", got, err)
		}
		requirePathExists(t, rollback)
		captured = true
	}}
	setFirewallRollbackMonitor(m)
	t.Cleanup(func() { setFirewallRollbackMonitor(nil) })
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	if err := writeFirewallRollbackFile(rollback); err != nil {
		t.Fatal(err)
	}
	if !captured {
		t.Error("kernel dump and saved rows were captured outside the engine lock")
	}
	saveRows(t, rows, firewall.FirewallState{})
	checked := false
	m.afterRestore = func() {
		checked = true
		got, _, err := rows.ReadFirewallState()
		if err != nil || len(got.Blocked) != 1 || got.Blocked[0].Reason != "before" {
			t.Errorf("engine lock released with the window's rows: %+v, %v", got, err)
		}
	}
	if err := applyFirewallRollbackFile(rollback); err != nil || !checked {
		t.Fatalf("restore = %v, checked = %v", err, checked)
	}
}

func TestDamagedRollbackRowsLeaveTheWindowPending(t *testing.T) {
	d, confirm, rollback, _, seen := setupFirewallDeadmanState(t)
	marker := newFirewallConfirmMarker(time.Now())
	writeTestFile(t, confirm, string(marker))
	writeTestFile(t, rollback, firewallTableReset)
	writeTestFile(t, firewallStateSnapshotPath(rollback), "{")
	writeTestFile(t, firewallStateFileFor(rollback), `{"blocked":[{"ip":"192.0.2.1"}]}`)
	t.Cleanup(func() { setFirewallDeadmanOnRollback(nil) })
	firewallDeadmanMu.Lock()
	firewallDeadmanArmed = marker
	firewallDeadmanMu.Unlock()
	if !fireFirewallDeadman(confirm, rollback, marker) {
		t.Error("damaged row snapshot disarmed the rollback")
	}
	requirePathExists(t, seen)
	requirePathExists(t, confirm)
	requirePathExists(t, firewallStateSnapshotPath(rollback))
	if w := firewallConfirmationStatus(d.cfg.StatePath); w == nil || w.Error == "" {
		t.Fatalf("unreported damage: %+v", w)
	}
}

// The timer must see either the files before open, or the database after
// open. A file restore during publication would be lost on the next save.
func TestRollbackWaitsForDatabasePublication(t *testing.T) {
	d, _, _, _, _ := setupFirewallDeadmanState(t)
	t.Cleanup(d.fwJournal.close)
	_, _, err := d.fwJournal.start(d.cfg.StatePath, func(path string) (*store.FirewallDB, store.FirewallSettled, error) {
		db, settled, err := openFirewallStore(path)
		if firewallDeadmanMu.TryLock() {
			firewallDeadmanMu.Unlock()
			t.Error("timer can restore the file while its database is being opened")
		}
		return db, settled, err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRollbackTimerCannotWriteAfterShutdown(t *testing.T) {
	d, confirm, rollback, _, seen := setupFirewallDeadmanState(t)
	db, _, err := d.fwJournal.start(d.cfg.StatePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.fwJournal.close)
	t.Cleanup(func() { setFirewallDeadmanOnRollback(nil) })
	saveRows(t, db, firewall.FirewallState{Blocked: []firewall.BlockedEntry{{IP: "192.0.2.1"}}})
	marker := newFirewallConfirmMarker(time.Now())
	writeTestFile(t, confirm, string(marker))
	writeTestFile(t, rollback, firewallTableReset)
	writeTestFile(t, firewallStateSnapshotPath(rollback), "{}")
	firewallDeadmanMu.Lock()
	firewallDeadmanArmed = marker
	firewallDeadmanMu.Unlock()
	d.fwJournal.close()
	before := mustRead(t, firewallStateFileFor(rollback))
	if fireFirewallDeadman(confirm, rollback, marker) {
		t.Fatal("deadman scheduled a retry after shutdown")
	}
	after, err := os.ReadFile(firewallStateFileFor(rollback))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the old timer changed saved rows after shutdown: %v", err)
	}
	requirePathMissing(t, seen)
	requirePathExists(t, confirm)
}
