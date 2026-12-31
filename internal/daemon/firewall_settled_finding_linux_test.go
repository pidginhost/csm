//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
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
		status.FirewallStateSetAside != "" || status.FirewallJournalSetAside == "" || d.firewallListsLost() {
		t.Fatalf("finding %+v, status %+v", d.fwSettledFinding, status)
	}
}
