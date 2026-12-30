//go:build linux

package daemon

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// Without a log to write to, a saved change is done with a warning.
func TestFirewallHandlersReportALateAudit(t *testing.T) {
	dir := t.TempDir()
	e, err := firewall.NewEngine(&firewall.FirewallConfig{Enabled: true}, dir)
	if err != nil {
		t.Fatal(err)
	}
	j, _, err := store.OpenFirewallJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	e.AttachJournal(j)
	actionlog.SetSink(nil, "")
	c := &ControlListener{d: &Daemon{fwEngine: e}}
	args := json.RawMessage(`{"ip":"192.0.2.10","port":443,"proto":"tcp"}`)
	for _, handler := range []func(json.RawMessage) (any, error){c.handleFirewallAllowPort, c.handleFirewallRemovePort} {
		result, err := handler(args)
		if err != nil {
			t.Fatal(err)
		}
		if ack := result.(control.FirewallAckResult); !strings.HasSuffix(ack.Message, "(warning: "+blockop.AuditPendingWarning+")") {
			t.Fatalf("ack %q", ack.Message)
		}
	}
	if due, err := j.UndeliveredFirewallActions(); err != nil || len(due) != 2 {
		t.Fatalf("%d records are due, %v", len(due), err)
	}
}
