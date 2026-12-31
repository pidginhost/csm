//go:build linux

package daemon

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// windowOnDatabase is a daemon's open database with one block saved when the
// rollback window opens.
func windowOnDatabase(t *testing.T) (*firewall.Engine, *faultyRows, string) {
	t.Helper()
	d, _, rollbackFile, _, _ := setupFirewallDeadmanState(t)
	rows := rowsOnDisk(t, d.cfg.StatePath)
	setFirewallRollbackStore(rows.FirewallDB)
	t.Cleanup(func() { setFirewallRollbackStore(nil) })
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
		setFirewallRollbackStore(nil)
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

func TestRollbackReportsAFailedSave(t *testing.T) {
	_, rows, rollbackFile := windowOnDatabase(t)
	firewallDeadmanMu.Lock()
	firewallRollbackStore = rows
	firewallDeadmanMu.Unlock()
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
