//go:build linux && nftkernel

package daemon

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

// A restart rebuilds the kernel from the saved rows, so it settles what the
// kernel never answered.
func TestKernelRestartSettlesOpenActions(t *testing.T) {
	isolatedNetns(t)
	useJournalSink(t)
	unproven := false
	d, state, start := gatedFirewall(t, &unproven, func(ops *firewallStartupOps) { ops.apply = (*firewall.Engine).Apply })
	writeStartupRows(t, state, nil)
	start()
	at := time.Now().UTC()
	row := firewall.BlockedEntry{IP: "192.0.2.90", Reason: "abuse", BlockedAt: at, ExpiresAt: at.Add(time.Hour)}
	rec := firewall.JournalRecord{
		Request: firewall.ActionRequest{ID: "unanswered", Operation: "block", Target: row.IP},
		After:   firewall.JournalRows{Blocked: []firewall.BlockedEntry{row}},
		Phase:   firewall.JournalPlanned, Version: 1, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	if err := d.fwJournal.db.BeginFirewallAction(rec); err != nil {
		t.Fatal(err)
	}
	saveRows(t, d.fwJournal.db, firewall.FirewallState{Blocked: []firewall.BlockedEntry{row}})
	d.maintainFirewallJournal()
	if got := journaled(t, d, "unanswered"); !got.Open() {
		t.Fatalf("settled against the kernel: %+v", got)
	}
	if err := applyFirewallEngine(d); err != nil {
		t.Fatal(err)
	}
	if got := journaled(t, d, "unanswered"); got.Phase != firewall.JournalApplied {
		t.Fatalf("after the restart: %+v", got)
	}

	// A promotion leaves the same address present. The heartbeat must
	// still distinguish the old timer from a permanent block.
	permanent := row
	permanent.ExpiresAt = time.Time{}
	rec.Request = firewall.ActionRequest{ID: "promote", Operation: "promote", Target: row.IP}
	rec.Before, rec.After = rec.After, firewall.JournalRows{Blocked: []firewall.BlockedEntry{permanent}}
	if err := d.fwJournal.db.BeginFirewallAction(rec); err != nil {
		t.Fatal(err)
	}
	saveRows(t, d.fwJournal.db, firewall.FirewallState{Blocked: []firewall.BlockedEntry{permanent}})
	d.maintainFirewallJournal()
	if got := journaled(t, d, "promote"); !got.Open() {
		t.Fatalf("permanent block settled against a timer: %+v", got)
	}
	saveRows(t, d.fwJournal.db, firewall.FirewallState{Blocked: []firewall.BlockedEntry{row}})
	d.maintainFirewallJournal()
	if got := journaled(t, d, "promote"); got.Phase != firewall.JournalFailed || got.AuditPending {
		t.Fatalf("saved and live timers agree: %+v", got)
	}
}
