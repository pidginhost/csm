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
	useJournalSink(t)
	unproven := false
	d, state, start := gatedFirewall(t, &unproven, func(ops *firewallStartupOps) { ops.apply = (*firewall.Engine).Apply })
	t.Cleanup(d.fwJournal.close)
	writeStartupRows(t, state, nil)
	start()
	row := firewall.BlockedEntry{IP: "192.0.2.90", Reason: "abuse", BlockedAt: time.Now().UTC().Round(0)}
	rec := firewall.JournalRecord{
		Request: firewall.ActionRequest{ID: "unanswered", Operation: "block", Target: row.IP},
		After:   firewall.JournalRows{Blocked: []firewall.BlockedEntry{row}},
		Phase:   firewall.JournalPlanned, Version: 1, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	if err := d.fwJournal.db.BeginFirewallAction(rec); err != nil {
		t.Fatal(err)
	}
	writeStartupRows(t, state, []firewall.BlockedEntry{row})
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
}
