package daemon

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/netutil"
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
	d := &Daemon{
		cfg: &config.Config{StatePath: dir, Firewall: fw}, store: st,
		alertCh: make(chan alert.Finding, 4), stopCh: make(chan struct{}),
	}
	t.Cleanup(d.fwJournal.close)
	return d
}

// directMail is the finding direct SMTP detection records for uid's
// connection to dst.
func directMail(t *testing.T, uid uint32, name, dst string, age time.Duration) alert.Finding {
	t.Helper()
	addr := netip.MustParseAddrPort(dst)
	cfg := &config.Config{}
	cfg.Detection.DirectSMTPEgress.Enabled = true
	cfg.Detection.DirectSMTPEgress.Ports = []int{25, 465, 587}
	f, ok := checks.EvaluateDirectSMTPEgress(cfg, checks.DirectSMTPEgressInput{
		UID: uid, User: name, Comm: "php (x), UID: 0", DstIP: net.IP(addr.Addr().AsSlice()), DstPort: addr.Port(),
	})
	if !ok {
		t.Fatalf("detection does not record %s to %s", name, dst)
	}
	f.Timestamp = time.Now().Add(-age)
	return f
}

// Before smtp_block takes effect the operator learns which accounts sent
// mail directly, also when none has a connection open at that moment.
func TestSMTPBlockReportsAccountsBeforeItApplies(t *testing.T) {
	fw := &firewall.FirewallConfig{Enabled: true, SMTPBlock: true, SMTPPorts: []int{25, 587}, SMTPAllowUsers: []string{"nobody"}}
	d := smtpReportDaemon(t, fw)
	d.store.AppendHistory([]alert.Finding{
		directMail(t, 4000000001, "bob", "203.0.113.25:587", time.Hour),
		directMail(t, 4000000002, "alice", "203.0.113.25:25", 48*time.Hour),
		directMail(t, 4000000002, "alice", "203.0.113.26:25", 2*time.Hour),
		directMail(t, 65534, "nobody", "203.0.113.25:25", time.Hour),
		directMail(t, 4000000003, "oldie", "203.0.113.25:25", 30*24*time.Hour),
		directMail(t, 4000000004, "carol", "203.0.113.25:465", time.Hour),
		directMail(t, 4000000005, "dave", "[2001:db8::25]:25", time.Hour),
		directMail(t, 33, "www-data", "203.0.113.25:25", time.Hour),
		directMail(t, 4000000006, "uid:4000000006", "203.0.113.25:25", time.Hour),
		// Recorded before detection knew this mail server user.
		directMail(t, 8, "mail", "203.0.113.25:25", time.Hour),
		{Check: "mail_bruteforce", TenantID: "erin", Message: "203.0.113.25:25", Timestamp: time.Now()},
	})

	reportedBeforeApply := false
	d.startFirewallUsing(firewallStartupOps{newEngine: func(*firewall.FirewallConfig, string, firewall.StateStore) (*firewall.Engine, error) {
		reportedBeforeApply = len(d.alertCh) == 1
		return nil, errors.New("stop here")
	}})
	if !reportedBeforeApply {
		t.Fatal("the accounts were not reported before the firewall was set up")
	}
	f := <-d.alertCh
	if f.Check != "firewall" || f.Severity != alert.Warning || !strings.Contains(f.Message, "from: alice, bob, uid 4000000006, www-data.") {
		t.Fatalf("finding = %+v, want a firewall warning naming alice, bob, the unnamed UID and www-data only", f)
	}

	fw.IPv6 = true
	d.reportSMTPBlock(fw)
	if f := <-d.alertCh; !strings.Contains(f.Message, "from: alice, bob, dave, uid 4000000006, www-data.") {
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
	d.store.AppendHistory([]alert.Finding{directMail(t, 4000000002, "alice", "203.0.113.25:25", time.Hour)})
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

// Without direct SMTP detection there is no record of who sends mail, and
// such a connection is rarely open at the moment of the start. The operator
// is told once that direct mail is refused from now on.
func TestSMTPBlockSaysOnceThatItStartsToApply(t *testing.T) {
	fw := &firewall.FirewallConfig{Enabled: true, SMTPBlock: true, SMTPPorts: []int{25, 587}}
	d := smtpReportDaemon(t, fw)
	d.cfg.InfraIPs = []string{"192.0.2.0/24"}
	report := func() string {
		t.Helper()
		d.reportSMTPBlock(fw)
		if len(d.alertCh) == 0 {
			return ""
		}
		return (<-d.alertCh).Message
	}

	if got := report(); !strings.Contains(got, "every user except root") || !strings.Contains(got, "direct SMTP detection is off") {
		t.Fatalf("first start reports %q", got)
	}
	if got := report(); got != "" {
		t.Errorf("the next start repeats %q", got)
	}
	fw.SMTPPorts = []int{587, 25}
	if got := report(); got != "" {
		t.Errorf("the same ports in another order report %q", got)
	}
	fw.IPv6 = true
	if got := report(); got == "" {
		t.Error("nothing said when IPv6 mail is refused as well")
	}

	// Off and on again is a new start, also when the whole firewall was off.
	fw.Enabled = false
	d.startFirewallUsing(firewallStartupOps{})
	fw.Enabled = true
	d.cfg.Detection.DirectSMTPEgress.Enabled = true
	if got := report(); !strings.Contains(got, "infra_ips") || strings.Contains(got, "detection is off") {
		t.Errorf("with detection on the report is %q, want the infra_ips limit only", got)
	}

	// The limits also belong to a report that names accounts.
	d.store.AppendHistory([]alert.Finding{directMail(t, 4000000002, "alice", "203.0.113.25:25", time.Hour)})
	d.cfg.Detection.DirectSMTPEgress.Backend = "none"
	if got := report(); !strings.Contains(got, "from: alice.") || !strings.Contains(got, "direct SMTP detection is off") {
		t.Errorf("the report with accounts is %q", got)
	}
}

// A notice that could not be queued is not lost: the next start repeats it.
func TestSMTPBlockNoticeSurvivesAFullQueue(t *testing.T) {
	fw := &firewall.FirewallConfig{Enabled: true, SMTPBlock: true, SMTPPorts: []int{25}}
	d := smtpReportDaemon(t, fw)
	queue := d.alertCh
	d.alertCh = make(chan alert.Finding)
	d.reportSMTPBlock(fw)
	d.alertCh = queue
	d.reportSMTPBlock(fw)
	if len(d.alertCh) != 1 {
		t.Fatal("the notice was lost with the full queue")
	}
}

func TestSMTPBlockHistoryExcludesLocalDelivery(t *testing.T) {
	t.Cleanup(netutil.SetHostAddressLookup(func() ([]net.IP, error) {
		return []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8::10")}, nil
	}))
	fw := &firewall.FirewallConfig{Enabled: true, SMTPBlock: true, SMTPPorts: []int{25}, IPv6: true}
	d := smtpReportDaemon(t, fw)
	d.store.AppendHistory([]alert.Finding{
		directMail(t, 4000000001, "local4", "192.0.2.10:25", time.Hour),
		directMail(t, 4000000002, "local6", "[2001:db8::10]:25", time.Hour),
		directMail(t, 4000000003, "remote", "[2001:db8::20]:25", time.Hour),
	})
	d.reportSMTPBlock(fw)
	if len(d.alertCh) != 1 || !strings.Contains((<-d.alertCh).Message, "from: remote.") {
		t.Fatal("only the user connecting to another host should be named")
	}
}

func TestSMTPBlockNoticeFollowsEffectiveRestrictions(t *testing.T) {
	fw := &firewall.FirewallConfig{Enabled: true, SMTPBlock: true, SMTPPorts: []int{25}, SMTPAllowUsers: []string{"nobody"}}
	d := smtpReportDaemon(t, fw)
	d.reportSMTPBlock(fw)
	if len(d.alertCh) != 1 {
		t.Fatal("missing initial warning")
	}
	<-d.alertCh
	fw.SMTPPorts = []int{25, 25}
	fw.SMTPAllowUsers = []string{"root", "nobody"}
	d.reportSMTPBlock(fw)
	if len(d.alertCh) != 0 {
		t.Error("duplicate ports and already allowed users do not change the restriction")
		<-d.alertCh
	}
	fw.SMTPAllowUsers = nil
	d.reportSMTPBlock(fw)
	if len(d.alertCh) != 1 {
		t.Error("removing a sender starts restricting that user even without detection history")
	}
}

func TestSMTPBlockNoticeAfterFailedStartup(t *testing.T) {
	fw := &firewall.FirewallConfig{Enabled: true, SMTPBlock: true, SMTPPorts: []int{25}}
	d := smtpReportDaemon(t, fw)
	d.startFirewallUsing(firewallStartupOps{newEngine: func(*firewall.FirewallConfig, string, firewall.StateStore) (*firewall.Engine, error) {
		return nil, errors.New("failed startup")
	}})
	if len(d.alertCh) != 1 {
		t.Fatal("missing pre-apply notice")
	}
	<-d.alertCh
	d.reportSMTPBlock(fw)
	if len(d.alertCh) != 1 {
		t.Fatal("a failed startup suppressed the next notice")
	}
}

func TestSMTPBlockNoticeExplainsMissingHistory(t *testing.T) {
	fw := &firewall.FirewallConfig{Enabled: true, SMTPBlock: true, SMTPPorts: []int{25, 587}}
	d := smtpReportDaemon(t, fw)
	d.cfg.Detection.DirectSMTPEgress.Enabled = true
	d.cfg.Detection.DirectSMTPEgress.Ports = []int{25}
	d.cfg.InfraIPs = []string{"relay.example.com"}
	d.reportSMTPBlock(fw)
	if len(d.alertCh) != 1 {
		t.Fatal("missing initial warning")
	}
	msg := (<-d.alertCh).Message
	if !strings.Contains(msg, "587") || strings.Contains(msg, "infra_ips") {
		t.Fatalf("detection skips port 587 but does not skip hostnames: %s", msg)
	}
}
