package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

func smtpReportDaemon(t *testing.T, fw *firewall.FirewallConfig) *Daemon {
	t.Helper()
	t.Cleanup(config.SetProcNetPath(filepath.Join(t.TempDir(), "absent")))
	dir := t.TempDir()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	prev := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() {
		store.SetGlobal(prev)
		_ = db.Close()
	})
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &Daemon{
		cfg: &config.Config{StatePath: dir, Firewall: fw}, store: st,
		alertCh: make(chan alert.Finding, 4), stopCh: make(chan struct{}),
	}
}

func directMail(account, dst string, age time.Duration) alert.Finding {
	return alert.Finding{
		Severity: alert.High, Check: "direct_smtp_egress", TenantID: account, Timestamp: time.Now().Add(-age),
		Message: "Non-MTA process opened outbound SMTP connection to " + dst,
	}
}

// Before smtp_block takes effect the operator learns which accounts sent
// mail directly, also when none has a connection open at that moment.
func TestSMTPBlockReportsAccountsBeforeItApplies(t *testing.T) {
	fw := &firewall.FirewallConfig{Enabled: true, SMTPBlock: true, SMTPPorts: []int{25, 587}, SMTPAllowUsers: []string{"relay"}}
	d := smtpReportDaemon(t, fw)
	d.store.AppendHistory([]alert.Finding{
		directMail("bob", "203.0.113.25:587", time.Hour),
		directMail("alice", "203.0.113.25:25", 48*time.Hour),
		directMail("alice", "203.0.113.26:25", 2*time.Hour),
		directMail("relay", "203.0.113.25:25", time.Hour),
		directMail("oldie", "203.0.113.25:25", 30*24*time.Hour),
		directMail("carol", "203.0.113.25:465", time.Hour),
		directMail("dave", "[2001:db8::25]:25", time.Hour),
		directMail("", "203.0.113.25:25", time.Hour),
		{Check: "mail_bruteforce", TenantID: "erin", Message: "203.0.113.25:25", Timestamp: time.Now()},
	})

	reportedBeforeApply := false
	d.startFirewallUsing(firewallStartupOps{newEngine: func(*firewall.FirewallConfig, string) (*firewall.Engine, error) {
		reportedBeforeApply = len(d.alertCh) == 1
		return nil, errors.New("stop here")
	}})
	if !reportedBeforeApply {
		t.Fatal("the accounts were not reported before the firewall was set up")
	}
	f := <-d.alertCh
	if f.Check != "firewall" || f.Severity != alert.Warning || !strings.Contains(f.Message, "from: alice, bob.") {
		t.Fatalf("finding = %+v, want a firewall warning naming alice and bob only", f)
	}

	fw.IPv6 = true
	d.reportSMTPBlock(fw)
	if f := <-d.alertCh; !strings.Contains(f.Message, "from: alice, bob, dave.") {
		t.Errorf("with managed IPv6 the report is %q", f.Message)
	}
	fw.SMTPBlock = false
	d.reportSMTPBlock(fw)
	if len(d.alertCh) != 0 {
		t.Error("reported accounts with smtp_block off")
	}
}

// Turning the setting on and running `csm firewall restart` or
// `apply-confirmed` reports the accounts as well.
func TestSMTPBlockReportCoversTheReapplyCommands(t *testing.T) {
	d := smtpReportDaemon(t, &firewall.FirewallConfig{Enabled: true})
	d.store.AppendHistory([]alert.Finding{directMail("alice", "203.0.113.25:25", time.Hour)})
	d.cfg.ConfigFile = filepath.Join(d.cfg.StatePath, "csm.yaml")
	body := "hostname: host.example\nstate_path: " + d.cfg.StatePath + "\nfirewall:\n  enabled: true\n  smtp_block: true\n"
	if err := os.WriteFile(d.cfg.ConfigFile, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	d.fwEngine = &firewall.Engine{}
	if _, err := d.refreshFirewallFromDisk(); err != nil {
		t.Fatal(err)
	}
	if len(d.alertCh) != 1 || !strings.Contains((<-d.alertCh).Message, "alice") {
		t.Fatal("the re-apply commands do not report the accounts")
	}
}
