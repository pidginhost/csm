//go:build linux

package daemon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

func TestFirewallSettledFinding(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	stamp := &firewall.CopyStamp{Revision: 7}
	for _, tc := range []struct {
		name          string
		settled       store.FirewallSettled
		message, text string // empty message: nothing to report
		lost          string
	}{
		{"clean", store.FirewallSettled{Rows: 3}, "", "", ""},
		{"first import", store.FirewallSettled{Imported: true, Rows: 3}, "", "", ""},
		{"recovered", store.FirewallSettled{Recovered: stamp, RecoveredAt: at, Rows: 3, SetAside: []string{"/s/firewall.db.damaged"}},
			"restored from its copy", "2026-01-02T03:04:05Z (revision 7) and holds 3 entries. Changes made after it are missing. The damaged database was kept at /s/firewall.db.damaged.", ""},
		{"database gone", store.FirewallSettled{Recovered: stamp, RecoveredAt: at}, "restored from its copy", "are missing.", ""},
		{"damaged, newer file", store.FirewallSettled{Imported: true, SetAside: []string{"/s/firewall.db.damaged"}}, "restored from state.json", "history", ""},
		{"nothing left", store.FirewallSettled{StartedEmpty: true, SetAside: []string{"/s/state.json.unreadable"}}, "kept at /s/state.json.unreadable", "could not be restored", "/s/state.json.unreadable"},
		{"file not used", store.FirewallSettled{SetAside: []string{"/s/state.json.unreadable"}}, "kept at /s/state.json.unreadable", "are in use", "/s/state.json.unreadable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, lost := firewallSettledFinding(tc.settled)
			if tc.message == "" {
				if f != nil || lost != "" {
					t.Fatalf("%+v, %q", f, lost)
				}
				return
			}
			if f == nil || f.Severity != alert.Critical || !strings.Contains(f.Message, tc.message) || !strings.Contains(f.Details, tc.text) || lost != tc.lost {
				t.Fatalf("%+v, %q", f, lost)
			}
		})
	}
}

// A damaged database costs no blocks while its copy is there. The operator
// is told, and reports go on because the lists are complete.
func TestStartupRecoversADamagedDatabase(t *testing.T) {
	unproven := false
	d, state, start := gatedFirewall(t, &unproven)
	db, _, err := store.OpenFirewall(d.cfg.StatePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(filepath.Dir(state), store.FirewallJournalName), slices.Repeat([]byte("damaged "), 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	start()
	if len(readStartupRows(t, state)) != 3 || !d.fwEngine.IsBlocked(gateOperatorIP) {
		t.Fatalf("rows after recovery: %+v", readStartupRows(t, state))
	}
	status := d.AutomationStatus()
	if d.fwSettledFinding == nil || !strings.Contains(d.fwSettledFinding.Message, "restored from its copy") ||
		status.FirewallStateSetAside != "" || status.FirewallJournalSetAside == "" {
		t.Fatalf("finding %+v, status %+v", d.fwSettledFinding, status)
	}
}

// Changes go on while the copy for older versions cannot be written. Status
// says so until the regular check has written it again.
func TestFirewallCopyErrorUntilTheRegularCheck(t *testing.T) {
	unproven := false
	d, state, start := gatedFirewall(t, &unproven)
	start()
	if err := d.AutomationStatus().FirewallCopyError; err != "" {
		t.Fatalf("copy error after a clean start: %s", err)
	}
	if err := errors.Join(os.Remove(state), os.MkdirAll(filepath.Join(state, "in the way"), 0o700)); err != nil {
		t.Fatal(err)
	}
	rows, revision, err := d.fwJournal.db.ReadFirewallState()
	if err != nil {
		t.Fatal(err)
	}
	rows.Blocked = append(rows.Blocked, firewall.BlockedEntry{IP: "192.0.2.77", Reason: "test"})
	if _, err = d.fwJournal.db.ReplaceFirewallState(revision, rows); err != nil {
		t.Fatalf("change without a copy: %v", err)
	}
	d.maintainFirewallJournal()
	if err := d.AutomationStatus().FirewallCopyError; !strings.Contains(err, "state.json") {
		t.Fatalf("copy error = %q", err)
	}
	if err := os.RemoveAll(state); err != nil {
		t.Fatal(err)
	}
	d.maintainFirewallJournal()
	if err := d.AutomationStatus().FirewallCopyError; err != "" {
		t.Fatalf("copy error after the check: %s", err)
	}
	if rows := readStartupRows(t, state); !slices.ContainsFunc(rows, func(b firewall.BlockedEntry) bool { return b.IP == "192.0.2.77" }) {
		t.Fatalf("copy lacks the block: %+v", rows)
	}
}

// A host with the firewall off keeps its saved lists, and their copy.
func TestUnusedFirewallRepairsItsCopy(t *testing.T) {
	unproven := false
	d, state, _ := gatedFirewall(t, &unproven)
	d.cfg.Firewall.Enabled = false
	d.openUnusedFirewall(nil)
	if err := errors.Join(os.Remove(state), os.MkdirAll(filepath.Join(state, "in the way"), 0o700)); err != nil {
		t.Fatal(err)
	}
	if err := d.fwJournal.db.RefreshCopy(); err == nil || d.AutomationStatus().FirewallCopyError == "" {
		t.Fatalf("blocked copy = %v, status %q", err, d.AutomationStatus().FirewallCopyError)
	}
	if err := os.RemoveAll(state); err != nil {
		t.Fatal(err)
	}
	d.maintainFirewallJournal()
	if err := d.AutomationStatus().FirewallCopyError; err != "" || len(readStartupRows(t, state)) != 3 {
		t.Fatalf("copy error after the check: %q", err)
	}
}

// The action journal, the engine and status share one database. A final
// repair can race a status request or shutdown but cannot reopen it.
func TestFirewallCopyStatusDuringShutdown(t *testing.T) {
	unproven := false
	d, state, start := gatedFirewall(t, &unproven)
	checkStatus := func(want bool) {
		t.Helper()
		data, err := json.Marshal(d.AutomationStatus())
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		if fault, ok := fields["firewall_copy_error"]; ok != want || ok && !strings.Contains(string(fault), "state.json") {
			t.Fatalf("copy field present=%t, want %t, value %s", ok, want, fault)
		}
	}
	checkStatus(false)
	start()
	if err := errors.Join(os.Remove(state), os.Mkdir(state, 0o700)); err != nil {
		t.Fatal(err)
	}
	db := d.fwJournal.db
	if err := db.RefreshCopy(); err == nil {
		t.Fatal("refresh succeeded over a directory")
	}
	checkStatus(true)
	var workers sync.WaitGroup
	workers.Go(d.maintainFirewallJournal)
	workers.Go(d.fwJournal.close)
	workers.Go(func() { _ = d.AutomationStatus() })
	workers.Wait()
	checkStatus(false)
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	d.maintainFirewallJournal()
	if _, err := os.Stat(state); !os.IsNotExist(err) || d.fwJournal.db != nil {
		t.Fatalf("maintenance used the closed database: %v", err)
	}
}
