//go:build linux

package daemon

import (
	"encoding/json"
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/challenge"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/netutil"
	"github.com/pidginhost/csm/internal/reporting"
	"github.com/pidginhost/csm/internal/state"
)

const (
	gateIP      = "198.51.100.20"
	gateControl = "203.0.113.77"
)

// reportedBy runs the reporter a daemon starts, calls change once it is
// running, hands findings to its alert hook and returns what was queued.
func reportedBy(t *testing.T, change func(*Daemon), findings ...alert.Finding) []reporting.Report {
	t.Helper()
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
	reportEveryAddress(t)
	prevHook, prevCfg := alert.ReportHook, config.Active()
	t.Cleanup(func() { alert.SetReportHook(prevHook); config.SetActive(prevCfg) })
	t.Setenv("CSM_REPORT_HMAC", "example-secret")
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.Reputation.Report.Enabled = true
	cfg.Reputation.Report.Classes = []string{"bruteforce", "php_relay", "credential_stuffing", "bad_asn_egress", "web_attack"}
	cfg.Reputation.Report.Targets = []reportTargetConfig{{
		Name: "priv", URL: "https://collector.example/report", Transport: "hmac",
		NodeID: "n1", KeyID: "k1", KeyEnv: "CSM_REPORT_HMAC",
	}}
	config.SetActive(cfg)
	_, restore := openTestBoltStore(t, cfg.StatePath)
	t.Cleanup(restore)
	d := New(cfg, nil, nil, "")
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	d.loadKnownCustomers()
	loop := d.startAbuseReporting()
	if loop == nil {
		t.Fatal("reporting did not start")
	}
	if change != nil {
		change(d)
	}
	go loop()
	for _, f := range findings {
		alert.ReportHook(f)
	}
	d.stopAbuseReporting()
	return readQueuedReports(t, filepath.Join(cfg.StatePath, abuseReportSpoolFile))
}

func readQueuedReports(t *testing.T, path string) []reporting.Report {
	t.Helper()
	spool, err := reporting.NewSpool(path, "reports", 100)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = spool.Close() }()
	var out []reporting.Report
	if _, err := spool.Drain(func(_ string, body []byte) error {
		var r reporting.Report
		if err := json.Unmarshal(body, &r); err != nil {
			return err
		}
		out = append(out, r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func gateFinding(check string, producer admission.ProducerID, ip string) alert.Finding {
	return alert.Finding{
		Check: check, Severity: alert.Critical, SourceIP: ip, Timestamp: time.Now(),
		Observation: alert.Observation{Producer: string(producer)},
	}
}

// Other servers act on a report, so an address a local account can write
// never leaves the host, while the same check from a source it cannot write
// is still reported.
func TestAbuseReportNeedsASourceLocalAccountsCannotWrite(t *testing.T) {
	for _, tc := range []struct {
		check    string
		producer admission.ProducerID
		want     bool
	}{
		{"pam_bruteforce", checkpolicy.ProducerSSHLog, false},
		{"pam_bruteforce", checkpolicy.ProducerSSHLoginScan, false},
		{"mail_bruteforce", checkpolicy.ProducerMailLog, false},
		{"smtp_bruteforce", checkpolicy.ProducerMailLog, false},
		{"ftp_bruteforce", checkpolicy.ProducerFTPLog, false},
		{"ftp_bruteforce", checkpolicy.ProducerFTPScan, false},
		{"wp_login_bruteforce", checkpolicy.ProducerHAProxyRewritten, false},
		{"xmlrpc_abuse", checkpolicy.ProducerHAProxyRewritten, false},
		{"admin_panel_bruteforce", checkpolicy.ProducerHAProxyRewritten, false},
		{"email_php_relay_abuse", "", false},
		{"email_php_relay_abuse", checkpolicy.ProducerPHPRelaySpool, false},
		{"email_php_form_relay", checkpolicy.ProducerPHPRelaySpool, false},
		{"email_php_form_relay", "", false},
		{"mail_bruteforce", "", false},
		{"smtp_bruteforce", "", false},
		{"ftp_bruteforce", "", false},
		{"mail_account_compromised", checkpolicy.ProducerMailLog, false},
		{"mail_account_compromised", "", false},
		{"modsec_block_escalation", "", false},
		{"modsec_csm_block_escalation", "", false},
		{"waf_attack_blocked", "", false},

		{"mail_bruteforce", checkpolicy.ProducerMailJournal, true},
		{"mail_bruteforce", checkpolicy.ProducerStalwartLog, true},
		{"smtp_bruteforce", checkpolicy.ProducerMailJournal, true},
		{"smtp_bruteforce", checkpolicy.ProducerEximLog, true},
		{"ftp_bruteforce", checkpolicy.ProducerFTPJournal, true},
		{"wp_login_bruteforce", checkpolicy.ProducerAccessLog, true},
		{"wp_login_bruteforce", checkpolicy.ProducerHAProxyJournal, true},
		{"pam_bruteforce", checkpolicy.ProducerPAMSocket, true},
		{"credential_stuffing", checkpolicy.ProducerPAMSocket, true},
		{"mail_account_compromised", checkpolicy.ProducerMailJournal, true},
		{"mail_account_compromised", checkpolicy.ProducerStalwartLog, true},
		{"stalwart_ban", checkpolicy.ProducerStalwartLog, true},
		{"webmail_bruteforce", checkpolicy.ProducerCpanelScan, true},
		{"bad_asn_outbound", "", true},
		{"modsec_block_escalation", checkpolicy.ProducerModSecLog, true},
		{"modsec_csm_block_escalation", checkpolicy.ProducerModSecLog, true},
		{"waf_attack_blocked", checkpolicy.ProducerModSecAuditScan, true},
	} {
		t.Run(tc.check+"/"+string(tc.producer), func(t *testing.T) {
			got := reportedBy(t, nil, gateFinding(tc.check, tc.producer, gateIP))
			if tc.want != (len(got) == 1 && got[0].IP == gateIP) || !tc.want && len(got) != 0 {
				t.Fatalf("reports = %+v, want reported %v", got, tc.want)
			}
		})
	}
}

// A line in a syslog file also names its own time. One that cannot be saved
// must not cost the finding its source, or a restart would let it pass.
func TestWritableSourceSurvivesRestart(t *testing.T) {
	f := gateFinding("mail_bruteforce", checkpolicy.ProducerMailLog, gateIP)
	f.Observation.ObservedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err = st.AppendPendingFindings([]alert.Finding{f}); err != nil {
		t.Fatal(err)
	}
	back, err := st.TakePendingFindings()
	if err != nil || len(back) != 1 {
		t.Fatalf("got %+v, error %v, want one finding", back, err)
	}
	if got := reportedBy(t, nil, back[0], gateFinding("pam_bruteforce", checkpolicy.ProducerPAMSocket, gateControl)); len(got) != 1 || got[0].IP != gateControl {
		t.Errorf("reports = %+v, want only the control", got)
	}
	central := centralStoreWith(t, []reporting.ScoredEntry{
		{IP: gateIP, Score: 95, Classes: []reporting.Class{reporting.ClassBruteforce}, LastSeen: time.Unix(1_700_000_000, 0).UTC()},
	})
	d := New(&config.Config{StatePath: t.TempDir()}, nil, nil, "")
	if _, ok := d.planCentralAction(central, reporting.ActionBlockIfLocalCorroborated, 80, func(string) bool { return false }, back[0]); ok {
		t.Error("central block planned from a source local accounts can write")
	}
}

// writeFirewallState saves rows the way the engine keeps them on disk.
func writeFirewallState(t *testing.T, d *Daemon, state firewall.FirewallState) {
	t.Helper()
	if rows := rowsOpenAt(d.cfg.StatePath); rows != nil {
		rows.noReads.Store(false)
		saveRows(t, rows, state)
		return
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	writeFirewallStateBytes(t, d, data)
}

func writeFirewallStateBytes(t *testing.T, d *Daemon, data []byte) {
	t.Helper()
	dir := filepath.Join(d.cfg.StatePath, "firewall")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func useFirewallEngine(t *testing.T, d *Daemon, cfg firewall.FirewallConfig) *firewall.Engine {
	t.Helper()
	engine, err := engineOnDisk(t, &cfg, d.cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	d.setFirewallEngine(engine)
	t.Cleanup(func() { setFirewallMetricsEngine(nil) })
	return engine
}

// Every group is set up after reporting started, as an operator changes a
// list at runtime. The control address proves the reporter still works.
func TestAbuseReportSkipsListedAndOwnAddresses(t *testing.T) {
	allowed := firewall.FirewallState{Allowed: []firewall.AllowedEntry{{IP: gateIP}}}
	portAllowed := firewall.FirewallState{PortAllowed: []firewall.PortAllowEntry{{IP: gateIP, Port: 22, Proto: "tcp"}}}
	expired := firewall.FirewallState{Allowed: []firewall.AllowedEntry{{IP: gateIP, ExpiresAt: time.Now().Add(-time.Hour)}}}
	hostAddresses := func(t *testing.T, ips []net.IP, err error) {
		t.Cleanup(netutil.SetHostAddressLookup(func() ([]net.IP, error) { return ips, err }))
	}
	both := []string{gateIP, gateControl}
	control := []string{gateControl}
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *Daemon)
		want   []string
	}{
		{"nothing listed", func(*testing.T, *Daemon) {}, both},
		{"unreadable state kept aside before startup retry", func(t *testing.T, d *Daemon) {
			d.fwStateAside = filepath.Join(d.cfg.StatePath, "firewall", "state.json.unreadable")
			useFirewallEngine(t, d, firewall.FirewallConfig{Enabled: true})
		}, nil},
		{"unreadable state kept aside during failed startup", func(t *testing.T, d *Daemon) {
			d.fwStateAside = filepath.Join(d.cfg.StatePath, "firewall", "state.json.unreadable")
		}, nil},
		{"running firewall lists nothing", func(t *testing.T, d *Daemon) {
			useFirewallEngine(t, d, firewall.FirewallConfig{Enabled: true})
		}, both},
		{"firewall allow list", func(t *testing.T, d *Daemon) {
			useFirewallEngine(t, d, firewall.FirewallConfig{Enabled: true})
			writeFirewallState(t, d, allowed)
		}, control},
		{"firewall port allow", func(t *testing.T, d *Daemon) {
			useFirewallEngine(t, d, firewall.FirewallConfig{Enabled: true})
			writeFirewallState(t, d, portAllowed)
		}, control},
		{"expired firewall allow", func(t *testing.T, d *Daemon) {
			useFirewallEngine(t, d, firewall.FirewallConfig{Enabled: true})
			writeFirewallState(t, d, expired)
		}, both},
		{"infrastructure hostname", func(t *testing.T, d *Daemon) {
			e := useFirewallEngine(t, d, firewall.FirewallConfig{Enabled: true, InfraIPs: []string{"panel.example"}})
			e.UpdateInfraResolved("panel.example", []string{gateIP})
		}, control},
		{"allow list without a running firewall", func(t *testing.T, d *Daemon) { writeFirewallState(t, d, allowed) }, control},
		{"port allow without a running firewall", func(t *testing.T, d *Daemon) { writeFirewallState(t, d, portAllowed) }, control},
		{"expired allow without a running firewall", func(t *testing.T, d *Daemon) { writeFirewallState(t, d, expired) }, both},
		{"unreadable allow list", func(t *testing.T, d *Daemon) { writeFirewallStateBytes(t, d, []byte("{")) }, nil},
		{"mapped threat whitelist", func(*testing.T, *Daemon) { checks.GetThreatDB().AddWhitelist("::ffff:" + gateIP) }, control},
		{"expired threat whitelist", func(*testing.T, *Daemon) { checks.GetThreatDB().TempWhitelist(gateIP, -time.Hour) }, both},
		{"threat whitelist", func(*testing.T, *Daemon) { checks.GetThreatDB().AddWhitelist(gateIP) }, control},
		{"temporary threat whitelist", func(*testing.T, *Daemon) { checks.GetThreatDB().TempWhitelist(gateIP, time.Hour) }, control},
		{"configured whitelist", func(*testing.T, *Daemon) { checks.GetThreatDB().SetConfigWhitelist([]string{gateIP}) }, control},
		{"whitelist not loaded", func(t *testing.T, _ *Daemon) { t.Cleanup(checks.ClearGlobalThreatDBForTest()) }, nil},
		{"trusted web proxy", func(_ *testing.T, d *Daemon) {
			reloaded := *d.cfg
			reloaded.WebServer.TrustedProxies = []string{"198.51.100.0/24"}
			config.SetActive(&reloaded)
		}, control},
		{"trusted challenge proxy", func(_ *testing.T, d *Daemon) {
			reloaded := *d.cfg
			reloaded.Challenge.TrustedProxies = []string{gateIP}
			config.SetActive(&reloaded)
		}, control},
		{"own address", func(t *testing.T, _ *Daemon) { hostAddresses(t, []net.IP{net.ParseIP(gateIP)}, nil) }, control},
		{"own addresses unknown", func(t *testing.T, _ *Daemon) { hostAddresses(t, nil, errors.New("no interfaces")) }, nil},
	} {
		// A dual-stack listener spells an IPv4 client in mapped form.
		for _, spelling := range []string{gateIP, "::ffff:" + gateIP} {
			t.Run(tc.name+"/"+spelling, func(t *testing.T) {
				reports := reportedBy(t, func(d *Daemon) { tc.change(t, d) },
					gateFinding("pam_bruteforce", checkpolicy.ProducerPAMSocket, spelling),
					gateFinding("pam_bruteforce", checkpolicy.ProducerPAMSocket, gateControl))
				var got []string
				for _, r := range reports {
					got = append(got, r.IP)
				}
				if !slices.Equal(got, tc.want) {
					t.Fatalf("reported %v, want %v", got, tc.want)
				}
			})
		}
	}
}

// A config an earlier release accepted keeps working: naming php_relay alone
// starts reporting, says why it sends nothing, and is no unknown class.
func TestPHPRelayClassStartsAndSaysItIsNotReported(t *testing.T) {
	prevHook := alert.ReportHook
	t.Cleanup(func() { alert.SetReportHook(prevHook) })
	var buf strings.Builder
	prevLog := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prevLog) })
	t.Setenv("CSM_REPORT_HMAC", "example-secret")

	cfg, err := config.LoadBytes([]byte(`
reputation:
  report:
    enabled: true
    classes: [php_relay]
    targets:
      - {name: priv, url: "https://collector.example/report", transport: hmac, node_id: n1, key_id: k1, key_env: CSM_REPORT_HMAC}
`))
	if err != nil {
		t.Fatalf("config with php_relay refused: %v", err)
	}
	cfg.StatePath = t.TempDir()
	d := New(cfg, nil, nil, "")
	loop := d.startAbuseReporting()
	if loop == nil {
		t.Fatal("reporting did not start with php_relay")
	}
	go loop()
	d.stopAbuseReporting()
	if out := buf.String(); strings.Count(out, "php_relay is not reported at present") != 1 || strings.Contains(out, "unknown report class") {
		t.Fatalf("log = %q, want one line saying php_relay is not reported", out)
	}
}

// The local finding is what turns a listing into a challenge or a block, so
// a line or header a local account can write is no confirmation.
func TestCentralNeedsConfirmationLocalAccountsCannotWrite(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.EmailProtection.PHPRelay.IPRecipientMode = "enforce"
	prevCfg := config.Active()
	config.SetActive(cfg)
	t.Cleanup(func() { config.SetActive(prevCfg) })
	store := centralStoreWith(t, []reporting.ScoredEntry{
		{IP: gateIP, Score: 95, Classes: []reporting.Class{reporting.ClassBruteforce}, LastSeen: time.Unix(1_700_000_000, 0).UTC()},
	})
	notProtected := func(string) bool { return false }
	for _, tc := range []struct {
		check    string
		producer admission.ProducerID
		want     bool
	}{
		{"pam_bruteforce", checkpolicy.ProducerSSHLog, false},
		{"pam_bruteforce", checkpolicy.ProducerSSHLoginScan, false},
		{"mail_bruteforce", checkpolicy.ProducerMailLog, false},
		{"smtp_bruteforce", checkpolicy.ProducerMailLog, false},
		{"mail_account_compromised", checkpolicy.ProducerMailLog, false},
		{"ftp_bruteforce", checkpolicy.ProducerFTPScan, false},
		{"ftp_auth_failure_realtime", checkpolicy.ProducerFTPLog, false},
		{"wp_login_bruteforce", checkpolicy.ProducerHAProxyRewritten, false},
		{"email_php_relay_abuse", "", false},
		{"email_php_form_relay", checkpolicy.ProducerPHPRelaySpool, false},
		{"email_php_form_relay", "", false},

		{"mail_bruteforce", checkpolicy.ProducerMailJournal, true},
		{"smtp_bruteforce", checkpolicy.ProducerEximLog, true},
		{"ftp_bruteforce", checkpolicy.ProducerFTPJournal, true},
		{"wp_login_bruteforce", checkpolicy.ProducerAccessLog, true},
		{"pam_bruteforce", checkpolicy.ProducerPAMSocket, true},
	} {
		t.Run(tc.check+"/"+string(tc.producer), func(t *testing.T) {
			d := New(cfg, nil, nil, "")
			d.ipList = challenge.NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
			f := gateFinding(tc.check, tc.producer, gateIP)
			d.applyCentral(store, reporting.ActionChallenge, 80, notProtected, f)
			if got := d.ipList.Contains(gateIP); got != tc.want {
				t.Errorf("challenged = %v, want %v", got, tc.want)
			}
			if _, ok := d.planCentralAction(store, reporting.ActionBlockIfLocalCorroborated, 80, notProtected, f); ok != tc.want {
				t.Errorf("block planned = %v, want %v", ok, tc.want)
			}
		})
	}
}

func TestAbuseReportAllowRanges(t *testing.T) {
	control := reporting.Report{IP: gateControl}
	for _, running := range []bool{false, true} {
		mode := "saved"
		if running {
			mode = "running"
		}
		t.Run(mode, func(t *testing.T) {
			cfg := &config.Config{StatePath: t.TempDir()}
			prev := config.Active()
			config.SetActive(cfg)
			t.Cleanup(func() { config.SetActive(prev) })
			t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
			d := New(cfg, nil, nil, "")
			if running {
				useFirewallEngine(t, d, firewall.FirewallConfig{Enabled: true})
			}
			for _, tc := range []struct {
				name  string
				state firewall.FirewallState
				ip    string
				want  bool
			}{
				{"mapped", firewall.FirewallState{Allowed: []firewall.AllowedEntry{{IP: "::ffff:" + gateIP}}}, gateIP, true},
				{"network", firewall.FirewallState{Allowed: []firewall.AllowedEntry{{IP: "198.51.100.0/24", ExpiresAt: time.Now().Add(time.Hour)}}}, gateIP, true},
				{"mapped network", firewall.FirewallState{PortAllowed: []firewall.PortAllowEntry{{IP: "::ffff:198.51.100.0/120", Port: 22, Proto: "tcp"}}}, gateIP, true},
				{"IPv6", firewall.FirewallState{Allowed: []firewall.AllowedEntry{{IP: "2001:db8::/64"}}}, "2001:db8::1", true},
				{"expired network", firewall.FirewallState{Allowed: []firewall.AllowedEntry{{IP: "198.51.100.0/24", ExpiresAt: time.Now().Add(-time.Hour)}}}, gateIP, false},
			} {
				writeFirewallState(t, d, tc.state)
				if got := d.neverReported(reporting.Report{IP: tc.ip}); got != tc.want {
					t.Errorf("%s protected = %v, want %v", tc.name, got, tc.want)
				}
				if d.neverReported(control) {
					t.Errorf("%s excluded unrelated address", tc.name)
				}
			}
			if running {
				rowsOpenAt(cfg.StatePath).noReads.Store(true)
			} else {
				writeFirewallStateBytes(t, d, []byte("{"))
			}
			if !d.neverReported(control) {
				t.Error("allowed report with unreadable state after a good read")
			}
			writeFirewallState(t, d, firewall.FirewallState{})
			if d.neverReported(control) {
				t.Error("reporting did not resume after state was readable")
			}
		})
	}
}

func TestAbuseReportColdFirewallState(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
	d := New(cfg, nil, nil, "")
	useFirewallEngine(t, d, firewall.FirewallConfig{Enabled: true})
	rowsOpenAt(cfg.StatePath).noReads.Store(true)
	if !d.neverReported(reporting.Report{IP: gateIP}) {
		t.Error("reported with unreadable firewall state")
	}
	if _, err := os.Stat(filepath.Join(cfg.StatePath, "firewall", "state.json")); err != nil {
		t.Errorf("report lookup disturbed firewall state: %v", err)
	}
}

// A firewall lookup can wait behind a reload. The consumer must see a
// protection published while it waited, including during the final drain.
func TestAbuseReportReloadDuringLookup(t *testing.T) {
	for _, change := range []string{"engine", "infra", "whitelist", "proxy"} {
		t.Run(change, func(t *testing.T) {
			got := reportedBy(t, func(d *Daemon) {
				e := useFirewallEngine(t, d, firewall.FirewallConfig{Enabled: true})
				replacement, err := engineOnDisk(t, &firewall.FirewallConfig{Enabled: true, InfraIPs: []string{gateIP}}, d.cfg.StatePath)
				if err != nil {
					t.Fatal(err)
				}
				e.SetSoftAllowChecker(func(ip string) bool {
					if ip == gateIP {
						switch change {
						case "engine":
							d.setFirewallEngine(replacement)
						case "infra":
							e.SetConfig(&firewall.FirewallConfig{Enabled: true, InfraIPs: []string{gateIP}})
						case "whitelist":
							checks.GetThreatDB().SetConfigWhitelist([]string{gateIP})
						case "proxy":
							cfg := *d.cfg
							cfg.WebServer.TrustedProxies = []string{gateIP}
							config.SetActive(&cfg)
						}
					}
					return false
				})
				close(d.stopCh)
			}, gateFinding("pam_bruteforce", checkpolicy.ProducerPAMSocket, gateIP),
				gateFinding("pam_bruteforce", checkpolicy.ProducerPAMSocket, gateControl))
			if len(got) != 1 || got[0].IP != gateControl {
				t.Fatalf("queued %+v, want only the control", got)
			}
		})
	}
}

// A site owner can trip the web firewall while editing their own site. The
// standing of a customer keeps web attacks out of reports, and nothing else.
func TestAbuseReportLeavesOutWebAttacksByCustomers(t *testing.T) {
	customer := func(*Daemon) {
		checks.SetCustomerStanding(func(ip string) bool { return ip == gateIP })
	}
	got := reportedBy(t, customer,
		gateFinding("modsec_block_escalation", checkpolicy.ProducerModSecLog, gateIP),
		gateFinding("modsec_csm_block_escalation", checkpolicy.ProducerModSecLog, gateIP),
		gateFinding("waf_attack_blocked", checkpolicy.ProducerModSecAuditScan, gateIP),
		gateFinding("pam_bruteforce", checkpolicy.ProducerPAMSocket, gateIP),
		gateFinding("modsec_block_escalation", checkpolicy.ProducerModSecLog, gateControl))
	if len(got) != 2 || got[0].IP != gateIP || got[0].Class != reporting.ClassBruteforce ||
		got[1].IP != gateControl || got[1].Class != reporting.ClassWebAttack {
		t.Fatalf("reports = %+v, want the customer's brute force and the other address's web attack", got)
	}
}

// A finding that arrived while its address had standing is still a customer's
// finding if the standing expires before the worker gets to it.
func TestAbuseReportCustomerAtIntake(t *testing.T) {
	const ip = "2001:db8:1::20"
	after := gateFinding("waf_attack_blocked", checkpolicy.ProducerModSecAuditScan, ip)
	got := reportedBy(t, func(d *Daemon) {
		d.knownCustomers.NoteTrusted("2001:db8:1::1", knownCustomerCpanel, "owner", time.Now(), serviceLog)
		before := gateFinding("modsec_csm_block_escalation", checkpolicy.ProducerModSecLog, ip)
		before.Timestamp = after.Timestamp.Add(-time.Minute)
		alert.ReportHook(before)
		if d.knownCustomers.Revoke("owner") != 1 {
			t.Fatal("expected one customer address")
		}
	}, after)
	if len(got) != 1 || got[0].IP != ip || got[0].Class != reporting.ClassWebAttack || !got[0].FirstSeen.Equal(after.Timestamp) {
		t.Fatalf("queued %+v, want only the web attack after standing was revoked", got)
	}
}

// If the watcher starts partway through a line, its suffix is not the
// server's client field even on a host that never rewrites addresses.
func TestAbuseReportWebAttackNeedsACompleteRecord(t *testing.T) {
	resetModSecCounters()
	t.Cleanup(resetModSecCounters)
	path := filepath.Join(t.TempDir(), "error.log")
	if err := os.WriteFile(path, []byte("unfinished message "), 0o600); err != nil {
		t.Fatal(err)
	}
	ch := make(chan alert.Finding, 16)
	spec := logWatchSpec{path: path, handler: parseModSecLogLineDeduped, producer: checkpolicy.ProducerModSecLog}
	w, err := newObservedLogWatcher(spec, &config.Config{}, ch)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.closeFile)
	stamp := time.Now().Add(-time.Minute).Format("[Mon Jan 02 15:04:05 2006] [error] ")
	deny := func(ip string) string {
		return stamp + `[client ` + ip + `] ModSecurity: Access denied with code 403 [id "9900133"]` + "\n"
	}
	appendLog(t, path, deny(gateIP)+deny(gateControl))
	w.readNewLines()
	got := reportedBy(t, nil, drainObservedFindings(ch)...)
	if len(got) != 1 || got[0].IP != gateControl || got[0].Class != reporting.ClassWebAttack {
		t.Fatalf("queued %+v, want only the complete denial", got)
	}
}

func TestAbuseReportCustomerDuringFirewallLookup(t *testing.T) {
	got := reportedBy(t, func(d *Daemon) {
		e := useFirewallEngine(t, d, firewall.FirewallConfig{Enabled: true})
		e.SetSoftAllowChecker(func(ip string) bool {
			if ip == gateIP {
				d.knownCustomers.NoteTrusted(ip, knownCustomerCpanel, "owner", time.Now(), serviceLog)
			}
			return false
		})
		close(d.stopCh)
	}, gateFinding("modsec_block_escalation", checkpolicy.ProducerModSecLog, "::ffff:"+gateIP),
		gateFinding("pam_bruteforce", checkpolicy.ProducerPAMSocket, gateIP))
	if len(got) != 1 || got[0].IP != gateIP || got[0].Class != reporting.ClassBruteforce {
		t.Fatalf("queued %+v during shutdown, want only the customer's brute force", got)
	}
}

// The start that lost the allow list writes a fresh empty one at once. An
// address the operator had allowed is not reported on the strength of that.
func TestAbuseReportsWaitAfterTheAllowListIsLost(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	prev := config.Active()
	config.SetActive(cfg)
	t.Cleanup(func() { config.SetActive(prev) })
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
	d := New(cfg, nil, nil, "")
	t.Cleanup(d.fwJournal.close)
	t.Cleanup(func() { setFirewallMetricsEngine(nil) })
	writeFirewallStateBytes(t, d, []byte("{"))
	engine, err := d.prepareFirewall(&firewall.FirewallConfig{Enabled: true}, firewallStartupOps{
		newEngine: firewall.NewEngine, apply: func(*firewall.Engine) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	d.setFirewallEngine(engine)
	if !d.neverReported(reporting.Report{IP: gateControl}) {
		t.Fatal("reported right after the allow list was lost")
	}
	// An automatic block saves the rows too, but restores no allow.
	saveRows(t, d.fwJournal.db, firewall.FirewallState{Blocked: []firewall.BlockedEntry{{IP: "192.0.2.77"}}})
	if !d.neverReported(reporting.Report{IP: gateControl}) {
		t.Fatal("a saved block ended the pause")
	}
	if found := d.fwSettledFinding; found == nil || !strings.Contains(found.Details, "Abuse reports stay paused until CSM restarts") {
		t.Fatalf("the operator is not told about the pause: %+v", found)
	}
}
