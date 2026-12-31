package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

// The apply-confirmed deadman restored the kernel ruleset from an nft
// snapshot but never touched state.json, so an address unblocked inside
// the window came back blocked in the kernel while the UI and `csm
// firewall status` said it was free. The snapshot now carries state.json
// and the restore puts it back.
func TestFirewallRollbackSnapshotCarriesStateJSON(t *testing.T) {
	dir := t.TempDir()
	fwDir := filepath.Join(dir, "firewall")
	if err := os.MkdirAll(fwDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(fwDir, "state.json")
	before := `{"blocked":[{"ip":"203.0.113.9","reason":"before"}]}`
	if err := os.WriteFile(stateFile, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	rollbackFile := filepath.Join(fwDir, "rollback.nft")

	if err := snapshotFirewallState(rollbackFile); err != nil {
		t.Fatal(err)
	}
	// Mutation inside the window.
	if err := os.WriteFile(stateFile, []byte(`{"blocked":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if restored, err := restoreFirewallStateSnapshot(rollbackFile); err != nil || !restored {
		t.Fatalf("state restore = %v, %v; want restored", restored, err)
	}
	requireSavedRows(t, stateFile, before)
	requirePathExists(t, firewallStateSnapshotPath(rollbackFile))
	// Only the window owner can discard recovery evidence after disarming it.
	if err := removeFirewallRollbackFiles(rollbackFile); err != nil {
		t.Fatal(err)
	}
	requirePathMissing(t, firewallStateSnapshotPath(rollbackFile))
}

// An empty snapshot is what a hard reset leaves of a file that never reached
// the disk. It must not read as "there was no saved state", which would delete
// every saved block and allow.
func TestFirewallRollbackKeepsStateWithEmptySnapshot(t *testing.T) {
	d, confirmFile, rollbackFile, _, seenFile := setupFirewallDeadmanState(t)
	stateFile := firewallStateFileFor(rollbackFile)
	saved := `{"blocked":[{"ip":"203.0.113.9","reason":"operator"}]}`
	writeTestFile(t, stateFile, saved)
	writeTestFile(t, confirmFile, string(newFirewallConfirmMarker(time.Now().Add(-time.Minute))))
	writeTestFile(t, rollbackFile, firewallTableReset)
	writeTestFile(t, firewallStateSnapshotPath(rollbackFile), "")

	d.recoverFirewallApplyConfirmed()

	requirePathExists(t, seenFile)
	requireFileContent(t, stateFile, saved)
	requirePathMissing(t, confirmFile)
}

// A host without saved state gets empty rows back, not an empty snapshot.
// The rows are written in full: a missing state.json would not tell an
// earlier database that they are gone.
func TestFirewallRollbackRecordsMissingState(t *testing.T) {
	_, _, rollbackFile, _, _ := setupFirewallDeadmanState(t)
	if err := snapshotFirewallState(rollbackFile); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(firewallStateSnapshotPath(rollbackFile))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != 4 {
		t.Fatalf("snapshot of a missing state = %q, %v; want four unstamped collections", raw, err)
	}
	for _, name := range []string{"blocked", "blocked_nets", "allowed", "port_allowed"} {
		if string(fields[name]) != "null" {
			t.Errorf("empty snapshot %s = %s, want null", name, fields[name])
		}
	}
	writeTestFile(t, firewallStateFileFor(rollbackFile), `{"blocked":[{"ip":"203.0.113.9"}]}`)
	if restored, err := restoreFirewallStateSnapshot(rollbackFile); err != nil || !restored {
		t.Fatalf("restore = %v, %v", restored, err)
	}
	requireSavedRows(t, firewallStateFileFor(rollbackFile), `{}`)
}

// A host that boots with a dead clock battery reads a deadline far ahead. The
// longest window is an hour, so a longer wait only keeps an operator out.
func TestFirewallWindowNeverWaitsLongerThanItsMaximum(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		confirmFile, _, _ := firewallRollbackFiles(dir)
		if err := os.MkdirAll(filepath.Dir(confirmFile), 0o700); err != nil {
			t.Fatal(err)
		}
		d := &Daemon{cfg: &config.Config{StatePath: dir}}
		t.Cleanup(func() { setFirewallDeadmanOnRollback(nil) })
		writeTestFile(t, confirmFile, string(newFirewallConfirmMarker(time.Now().AddDate(1, 0, 0))))

		d.recoverFirewallApplyConfirmed()
		requirePathExists(t, confirmFile)
		// Without its ruleset the rollback fails, which shows that it ran.
		time.Sleep(maxFirewallConfirmWindow + time.Second)
		synctest.Wait()
		firewallDeadmanMu.Lock()
		ran := firewallDeadmanRestoreErr != nil
		firewallDeadmanMu.Unlock()
		if !ran {
			t.Error("the rollback still waits for the boot clock")
		}
		requirePathExists(t, confirmFile)
		if err := os.Remove(confirmFile); err != nil {
			t.Fatal(err)
		}
		time.Sleep(400 * 24 * time.Hour) // ends the deadman, however long it waits
		synctest.Wait()
	})
}
