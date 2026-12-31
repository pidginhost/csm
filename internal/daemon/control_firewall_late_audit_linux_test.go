//go:build linux

package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// Without a log to write to, a saved change is done with a warning.
func TestFirewallHandlersReportALateAudit(t *testing.T) {
	dir := t.TempDir()
	e, err := engineOnDisk(t, &firewall.FirewallConfig{Enabled: true}, dir)
	if err != nil {
		t.Fatal(err)
	}
	j, _, err := store.OpenFirewall(t.TempDir(), nil)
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

func TestLateAuditFlushAndCleanupFailure(t *testing.T) {
	failure := errors.New("cleanup unavailable")
	result := checks.AutoBlockFlushResult{Flushed: true, AuditPending: true}
	_, err := firewallFlushReply(result, failure)
	if !errors.Is(err, failure) || !strings.Contains(err.Error(), "firewall flushed but auto-block cleanup failed") ||
		strings.Count(err.Error(), blockop.AuditPendingWarning) != 1 {
		t.Fatalf("flush reply: %v", err)
	}
}

func TestLateAuditKeepsAppliedRuleset(t *testing.T) {
	for _, mode := range []string{"restart", "apply-confirmed", "startup", "reload", "restored window"} {
		t.Run(mode, func(t *testing.T) {
			d, write := noticeDaemon(t)
			write("  enabled: true\n  tcp_in: [443]\n")
			calls := 0
			apply := func(*firewall.Engine) error {
				calls++
				return fmt.Errorf("%w: disk busy", firewall.ErrActionAuditPending)
			}
			oldApply := applyFirewallEngine
			applyFirewallEngine = func(d *Daemon) error { return apply(d.fwEngine) }
			t.Cleanup(func() { applyFirewallEngine = oldApply })
			finish := captureCSMLog(t)
			t.Cleanup(func() { _ = finish() })
			confirm, rollback, legacy := firewallRollbackFiles(d.cfg.StatePath)
			var message string
			switch mode {
			case "restart", "apply-confirmed":
				c := &ControlListener{d: d}
				run := c.handleFirewallRestart
				if mode == "apply-confirmed" {
					run = c.handleFirewallApplyConfirmed
				}
				reply, err := run(nil)
				if err != nil {
					t.Fatal(err)
				}
				message = reply.(control.FirewallAckResult).Message
				if got := d.fwEngine.Config().TCPIn; len(got) != 1 || got[0] != 443 {
					t.Fatalf("reverted live ruleset: %v", got)
				}
				if mode == "apply-confirmed" {
					requirePathExists(t, confirm)
					if _, err := c.handleFirewallConfirm(nil); err != nil {
						t.Fatal(err)
					}
				}
			case "startup":
				t.Cleanup(d.fwJournal.close)
				engine, err := d.prepareFirewall(d.fwEngine.Config(), firewallStartupOps{
					newEngine: firewall.NewEngine, apply: apply,
					open: func(statePath string) (*store.FirewallDB, store.FirewallSettled, error) {
						return rowsOnDisk(t, statePath).FirewallDB, store.FirewallSettled{}, nil
					},
				})
				if err != nil || engine == nil {
					t.Fatalf("discarded live engine: %v", err)
				}
			case "reload":
				if err := d.reloadFirewall(); err != nil {
					t.Fatal(err)
				}
			case "restored window":
				writeTestFile(t, confirm, "restored")
				setFirewallDeadmanOnRollback(func() {})
				firewallDeadmanMu.Lock()
				d.settleRestoredFirewallWindowLocked(confirm, rollback, legacy)
				firewallDeadmanMu.Unlock()
			}
			requirePathMissing(t, confirm)
			requirePathMissing(t, os.Getenv("NFT_RESTORE_SEEN"))
			log := finish()
			if calls != 1 || strings.Count(message+log, blockop.AuditPendingWarning) != 1 {
				t.Fatalf("applied %d times, reply %q, log %q", calls, message, log)
			}
		})
	}
}
