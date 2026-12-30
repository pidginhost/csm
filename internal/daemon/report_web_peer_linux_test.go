//go:build linux

package daemon

import (
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/challenge"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/netutil"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/reporting"
	"github.com/pidginhost/csm/internal/store"
)

// webPeerCases are the peers that can stand behind a logged web address on a
// server that replaces it, and whether another host may be told about it.
var webPeerCases = []struct {
	name, peer string
	want       bool
}{
	{"direct", gateIP, true},
	{"proxied", "192.0.2.10", true},
	{"forged", "192.0.2.77", false},
	{"unknown", "", false},
}

// rewrittenWebFinding is a finding from the access log of a server that
// replaces client addresses, after peer sent the request.
func rewrittenWebFinding(t *testing.T, peer string) alert.Finding {
	t.Helper()
	t.Cleanup(checks.ResetWebPeersForTest())
	previous := checks.CurrentHTTPRewrite()
	checks.SetHTTPRewrite(checks.HTTPRewrite{State: checks.RewriteActive, Server: platform.WSApache, Directive: "RemoteIPHeader X-Forwarded-For"})
	t.Cleanup(func() { checks.SetHTTPRewrite(previous) })
	at := time.Now().Add(-time.Minute).Truncate(time.Second)
	if peer != "" {
		cfg := &config.Config{}
		cfg.WebServer.TrustedProxies = []string{"192.0.2.10"}
		checks.ObserveWebPeer(at, netip.MustParseAddr(peer), netip.MustParseAddr(gateIP), cfg)
	}
	f := gateFinding("wp_login_bruteforce", checkpolicy.ProducerAccessLog, gateIP)
	f.Timestamp, f.Attribution = at, admission.AttributionHTTPPeer
	f.Observation.Stream, f.Observation.Cursor, f.Observation.ObservedAt = "access", "offset=9", at
	return f
}

func TestAbuseReportNeedsAVerifiedWebAddress(t *testing.T) {
	for _, tc := range webPeerCases {
		t.Run(tc.name, func(t *testing.T) {
			request := rewrittenWebFinding(t, tc.peer)
			for _, source := range []struct {
				check    string
				producer admission.ProducerID
				severity alert.Severity
				class    reporting.Class
			}{
				{"wp_login_bruteforce", checkpolicy.ProducerAccessLog, alert.Critical, reporting.ClassBruteforce},
				{"modsec_block_escalation", checkpolicy.ProducerModSecLog, alert.Critical, reporting.ClassWebAttack},
				{"modsec_csm_block_escalation", checkpolicy.ProducerModSecLog, alert.Critical, reporting.ClassWebAttack},
				{"waf_attack_blocked", checkpolicy.ProducerModSecAuditScan, alert.High, reporting.ClassWebAttack},
			} {
				t.Run(source.check, func(t *testing.T) {
					f := request
					f.Check, f.Severity, f.Observation.Producer = source.check, source.severity, string(source.producer)
					got := reportedBy(t, nil, f, gateFinding("pam_bruteforce", checkpolicy.ProducerPAMSocket, gateControl))
					want := 1
					if tc.want {
						want = 2
					}
					if len(got) != want || got[len(got)-1].IP != gateControl ||
						tc.want && (got[0].IP != gateIP || got[0].Class != source.class) {
						t.Fatalf("reported %+v, want the web address: %v", got, tc.want)
					}
				})
			}
		})
	}
}

func TestCentralNeedsAVerifiedWebAddress(t *testing.T) {
	store := centralStoreWith(t, []reporting.ScoredEntry{
		{IP: gateIP, Score: 95, Classes: []reporting.Class{reporting.ClassBruteforce}, LastSeen: time.Unix(1_700_000_000, 0).UTC()},
	})
	notProtected := func(string) bool { return false }
	for _, tc := range webPeerCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, blocker := applyWiringSetup(t)
			d := New(cfg, nil, nil, "")
			d.ipList = challenge.NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
			f := rewrittenWebFinding(t, tc.peer)
			d.applyCentral(store, reporting.ActionChallenge, 80, notProtected, f)
			if got := d.ipList.Contains(gateIP); got != tc.want {
				t.Errorf("challenged = %v, want %v", got, tc.want)
			}
			d.applyCentral(store, reporting.ActionBlockIfLocalCorroborated, 80, notProtected, f)
			if got := len(blocker.calls) == 1; got != tc.want {
				t.Errorf("blocks = %+v, want one: %v", blocker.calls, tc.want)
			}
		})
	}
}

// A refusal admission made while planning is counted once, like any other,
// and the unverified address is still left alone.
func TestCentralCountsAnUnverifiedWebAddressOnce(t *testing.T) {
	store := centralStoreWith(t, []reporting.ScoredEntry{
		{IP: gateIP, Score: 95, Classes: []reporting.Class{reporting.ClassBruteforce}, LastSeen: time.Unix(1_700_000_000, 0).UTC()},
	})
	cfg, blocker := applyWiringSetup(t)
	a := withRecordingAdmission(t)
	d := New(cfg, nil, nil, "")
	d.applyCentral(store, reporting.ActionBlockIfLocalCorroborated, 80, func(string) bool { return false }, rewrittenWebFinding(t, "192.0.2.77"))
	a.mu.Lock()
	defer a.mu.Unlock()
	want := derivedRefusal{admission.KindBlockIP, "wp_login_bruteforce", admission.EntryCentral, admission.ReasonAttribution}
	if len(blocker.calls) != 0 || len(a.refusals) != 1 || a.refusals[0] != want {
		t.Fatalf("blocks=%+v refusals=%+v, want no block and %+v", blocker.calls, a.refusals, want)
	}
}

const (
	queuedSpam     = "192.0.2.80"
	reportCustomer = "203.0.113.81"
	queuedWeb      = "203.0.113.82"
	newCustomer    = "203.0.113.83"
	freshWeb       = "203.0.113.84"
)

// The control follows all conditional reports, so its arrival proves that the
// collector's queue advanced past every discarded report.
func TestQueuedAbuseReportChecksTheListsBeforeSending(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*testing.T, *config.Config)
		want    []string
		keptWeb []string
	}{
		{"current list", func(*testing.T, *config.Config) {}, []string{queuedWeb, queuedSpam, gateControl, freshWeb, reportCustomer}, nil},
		{"shared mail services out of date", func(t *testing.T, cfg *config.Config) {
			writeSharedSenders(t, cfg.StatePath, time.Now().Add(-30*24*time.Hour))
		}, []string{queuedWeb, gateControl, freshWeb, reportCustomer}, nil},
		{"spam class turned off", func(_ *testing.T, cfg *config.Config) {
			cfg.Reputation.Report.Classes = []string{"bruteforce", "web_attack"}
		}, []string{queuedWeb, gateControl, freshWeb, reportCustomer}, nil},
		{"web attack class turned off", func(_ *testing.T, cfg *config.Config) {
			cfg.Reputation.Report.Classes = []string{"bruteforce", "spam"}
		}, []string{queuedSpam, gateControl, reportCustomer}, nil},
		{"customer history unreadable", func(t *testing.T, cfg *config.Config) {
			cfg.Reputation.Report.Classes = []string{"bruteforce", "web_attack"}
			if err := store.Global().Close(); err != nil {
				t.Fatal(err)
			}
		}, []string{gateControl, reportCustomer}, []string{reportCustomer, newCustomer, queuedWeb}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := checkQueuedReports(t, tc.change, nil, tc.want)
			var kept []string
			for _, r := range readQueuedReports(t, path) {
				if r.Class == reporting.ClassWebAttack {
					kept = append(kept, r.IP)
				}
			}
			if !slices.Equal(kept, tc.keptWeb) {
				t.Errorf("kept web reports for %v, want %v", kept, tc.keptWeb)
			}
		})
	}
}

// Pending logins should only hold the web attack reports. The last brute
// force report releases replay after a login clears one of those addresses.
func TestQueuedAbuseReportDeliversOtherClassesDuringReplay(t *testing.T) {
	checkQueuedReports(t, func(*testing.T, *config.Config) {}, newLogReplay(), []string{queuedSpam, gateControl, reportCustomer, freshWeb})
}

func TestSpamSourceStartupReportsStaleQueuePolicy(t *testing.T) {
	useSpamStore(t)
	cfg := spamSourceConfig(t)
	writeSharedSenders(t, cfg.StatePath, time.Now().Add(-30*24*time.Hour))
	var out strings.Builder
	prev := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(prev)
	d := New(cfg, nil, nil, "")
	if d.newSpamSources(classSet(cfg.Reputation.Report.Classes)) == nil || !strings.Contains(out.String(), "queued spam reports are discarded") {
		t.Fatal("expected the stale list warning to explain what happens to queued spam reports")
	}
}

func checkQueuedReports(t *testing.T, change func(*testing.T, *config.Config), replay *logReplay, want []string) string {
	t.Helper()
	useSpamStore(t)
	cfg := spamSourceConfig(t)
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
	reportEveryAddress(t)
	checks.GetThreatDB().AddWhitelist(gateIP)
	spool, err := reporting.NewSpool(cfg.Reputation.Report.SpoolPath, "reports", 10)
	if err != nil {
		t.Fatal(err)
	}
	// The allowed address is first in the queue, so the control's arrival
	// proves its turn has passed.
	for _, r := range []reporting.Report{
		{IP: gateIP, Class: reporting.ClassBruteforce, Count: 1},
		{IP: "203.0.113.80", Class: reporting.ClassSpam, Count: 1},
		{IP: reportCustomer, Class: reporting.ClassWebAttack, Count: 1},
		{IP: newCustomer, Class: reporting.ClassWebAttack, Count: 1},
		{IP: queuedWeb, Class: reporting.ClassWebAttack, Count: 1},
		{IP: queuedSpam, Class: reporting.ClassSpam, Count: 1},
		{IP: gateControl, Class: reporting.ClassBruteforce, Count: 1},
	} {
		body, marshalErr := json.Marshal(r)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if _, err = spool.Enqueue("priv", body); err != nil {
			t.Fatal(err)
		}
	}
	if err = spool.Close(); err != nil {
		t.Fatal(err)
	}
	sent := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		var r reporting.Report
		if decodeErr := json.NewDecoder(req.Body).Decode(&r); decodeErr != nil {
			t.Error(decodeErr)
		}
		sent <- r.IP
	}))
	defer srv.Close()
	prevEvery, prevHook := abuseReportDrainEvery, alert.ReportHook
	abuseReportDrainEvery = 10 * time.Millisecond
	t.Cleanup(func() { abuseReportDrainEvery = prevEvery; alert.SetReportHook(prevHook) })
	// One login was saved after the report was queued. Another comes in
	// while the firewall is looking up the address just before delivery.
	previous := New(cfg, nil, nil, "")
	previous.knownCustomers.NoteTrusted(reportCustomer, knownCustomerCpanel, "owner", time.Now(), serviceLog)
	previous.knownCustomers.NoteTrusted(gateControl, knownCustomerCpanel, "owner", time.Now(), serviceLog)
	previous.persistKnownCustomers()
	cfg.Reputation.Report.Classes = []string{"bruteforce", "spam", "web_attack"}
	change(t, cfg)
	cfg.Reputation.Report.Targets[0].URL = srv.URL
	d := New(cfg, nil, nil, "")
	d.spamSourceDNS = &spamDNS{}
	d.logReplay = replay
	d.loadKnownCustomers()
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	e := useFirewallEngine(t, d, firewall.FirewallConfig{Enabled: true})
	e.SetSoftAllowChecker(func(ip string) bool {
		if ip == newCustomer {
			d.knownCustomers.NoteTrusted(ip, knownCustomerCpanel, "other", time.Now(), serviceLog)
		}
		return false
	})
	loop := d.startAbuseReporting()
	if loop == nil {
		t.Fatal("reporting did not start")
	}
	alert.ReportHook(gateFinding("waf_attack_blocked", checkpolicy.ProducerModSecAuditScan, freshWeb))
	alert.ReportHook(gateFinding("pam_bruteforce", checkpolicy.ProducerPAMSocket, reportCustomer))
	go loop()
	defer d.stopAbuseReporting()
	for _, expected := range want {
		select {
		case ip := <-sent:
			if ip != expected {
				t.Fatalf("sent %s, want %s", ip, expected)
			}
			if replay != nil && ip == reportCustomer {
				d.knownCustomers.NoteTrusted(queuedWeb, knownCustomerCpanel, "owner", time.Now(), serviceLog)
				close(replay.live)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("report for %s was not sent", expected)
		}
	}
	return cfg.Reputation.Report.SpoolPath
}

// The lists refuse a new report when unreadable, and say so, which is what
// keeps a queued one.
func TestReportProtectionTellsProtectedFromUnknown(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
	d := New(cfg, nil, nil, "")
	checks.GetThreatDB().AddWhitelist(gateIP)
	control := reporting.Report{IP: gateControl}
	if protected, known := d.reportProtection(reporting.Report{IP: gateIP}); !protected || !known {
		t.Errorf("whitelisted: protected=%v known=%v", protected, known)
	}
	if protected, known := d.reportProtection(control); protected || !known {
		t.Errorf("unlisted: protected=%v known=%v", protected, known)
	}
	writeFirewallStateBytes(t, d, []byte("{"))
	if protected, known := d.reportProtection(control); protected || known {
		t.Errorf("unreadable: protected=%v known=%v", protected, known)
	}
}

// A login made during downtime can still be waiting in a log when the
// collector becomes reachable. Keep reports on disk until replay catches up.
func TestQueuedAbuseReportWaitsForStartupLogins(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
	_, restore := openTestBoltStore(t, cfg.StatePath)
	t.Cleanup(restore)
	d := New(cfg, nil, nil, "")
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	d.loadKnownCustomers()
	d.logReplay = newLogReplay()
	web := reporting.Report{IP: gateIP, Class: reporting.ClassWebAttack}
	if d.neverReported(web) {
		t.Error("discarded a new report instead of keeping it for delivery after replay")
	}
	if got := d.queuedReportProtection(web); got != reporting.ProtectionPending {
		t.Errorf("before replay: got %v, want the queued report held", got)
	}
	if got := d.queuedReportProtection(reporting.Report{IP: gateIP, Class: reporting.ClassBruteforce}); got != reporting.ProtectionClear {
		t.Errorf("before replay: got %v, want brute force deliverable", got)
	}
	d.knownCustomers.NoteTrusted(gateIP, knownCustomerCpanel, "owner", time.Now().Add(-time.Minute), serviceLog)
	if got := d.queuedReportProtection(web); got != reporting.ProtectionListed {
		t.Errorf("during replay: got %v, want the known customer dropped immediately", got)
	}
	close(d.logReplay.live)
	if got := d.queuedReportProtection(web); got != reporting.ProtectionListed {
		t.Errorf("after replay: got %v, want the customer's report dropped", got)
	}
	web.IP = gateControl
	if got := d.queuedReportProtection(web); got != reporting.ProtectionClear {
		t.Errorf("after replay: got %v, want other web reports deliverable", got)
	}
	// A stop during replay releases the live readers too.
	d.logReplay = newLogReplay()
	close(d.stopCh)
	close(d.logReplay.live)
	if got := d.queuedReportProtection(web); got != reporting.ProtectionPending || d.neverReported(web) {
		t.Errorf("interrupted replay: got %v, want the report kept on disk", got)
	}
}

func TestCentralWebReadRunsInWorker(t *testing.T) {
	store := centralStoreWith(t, []reporting.ScoredEntry{
		{IP: gateIP, Score: 95, Classes: []reporting.Class{reporting.ClassBruteforce}, LastSeen: time.Unix(1_700_000_000, 0).UTC()},
	})
	cfg, _ := applyWiringSetup(t)
	owner := withRecordingAdmission(t)
	d := New(cfg, nil, nil, "")
	d.ipList = challenge.NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
	f := rewrittenWebFinding(t, gateIP)
	reads := 0
	checks.SetWebPeerDrain(func(time.Duration) bool { reads++; return true })
	a, ok := d.planCentralAction(store, reporting.ActionChallenge, 80, func(string) bool { return false }, f)
	if !ok || reads != 0 {
		t.Fatalf("planned = %v, reads = %d, want queued without reading", ok, reads)
	}
	if err := d.performCentralAction(a); err != nil {
		t.Fatal(err)
	}
	got := owner.got()
	if reads != 1 || !d.ipList.Contains(gateIP) || len(got) != 1 || got[0].root.Check() != f.Check {
		t.Fatalf("reads = %d, responses = %+v, want one read and one local root", reads, got)
	}
}

func TestCentralNginxVerificationRunsInWorker(t *testing.T) {
	store := centralStoreWith(t, []reporting.ScoredEntry{
		{IP: gateIP, Score: 95, Classes: []reporting.Class{reporting.ClassBruteforce}, LastSeen: time.Unix(1_700_000_000, 0).UTC()},
	})
	const edge = "192.0.2.10"
	t.Cleanup(checks.SetCloudflarePrefixesForTest([]netip.Prefix{netip.MustParsePrefix(edge + "/32")}))
	for _, tc := range []struct {
		name   string
		action reporting.Action
		failAt int
	}{
		{"verified", reporting.ActionChallenge, 0},
		{"verification failed", reporting.ActionChallenge, 1},
		{"challenge admission failed", reporting.ActionChallenge, 2},
		{"block admission failed", reporting.ActionBlockIfLocalCorroborated, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, blocker := applyWiringSetup(t)
			owner := withRecordingAdmission(t)
			d := New(cfg, nil, nil, "")
			d.ipList = challenge.NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
			f := rewrittenWebFinding(t, "")
			checks.SetHTTPRewrite(checks.HTTPRewrite{State: checks.RewriteActive, Server: platform.WSNginx,
				RealIP: &checks.NginxRealIP{Headers: []string{"CF-Connecting-IP"}, From: []string{edge}}})
			lookups := 0
			t.Cleanup(netutil.SetHostAddressLookup(func() ([]net.IP, error) {
				lookups++
				if lookups == tc.failAt {
					return nil, errors.New("interfaces unavailable")
				}
				return nil, nil
			}))
			a, ok := d.planCentralAction(store, tc.action, 80, func(string) bool { return false }, f)
			if !ok || lookups != 0 {
				t.Errorf("planned = %v, interface reads = %d, want queued without reading", ok, lookups)
			}
			if err := d.performCentralAction(a); err != nil {
				t.Fatal(err)
			}
			got := owner.got()
			fail := tc.failAt != 0
			if lookups == 0 || lookups < tc.failAt || d.ipList.Contains(gateIP) == fail {
				t.Fatalf("interface reads = %d, challenged = %v, want challenge = %v", lookups, d.ipList.Contains(gateIP), !fail)
			}
			if fail {
				kind := admission.KindChallenge
				if tc.action == reporting.ActionBlockIfLocalCorroborated {
					kind = admission.KindBlockIP
				}
				want := derivedRefusal{kind, f.Check, admission.EntryCentral, admission.ReasonAttribution}
				if len(blocker.calls) != 0 || len(got) != 0 || len(owner.refusals) != 1 || owner.refusals[0] != want {
					t.Fatalf("blocks=%v responses=%v refusals=%v, want only %v", blocker.calls, got, owner.refusals, want)
				}
			} else if len(got) != 1 || got[0].root.Check() != f.Check {
				t.Fatal("want one response with the local root")
			}
		})
	}
}

func TestCentralWebVerificationAcrossReload(t *testing.T) {
	store := centralStoreWith(t, []reporting.ScoredEntry{
		{IP: gateIP, Score: 95, Classes: []reporting.Class{reporting.ClassBruteforce}, LastSeen: time.Unix(1_700_000_000, 0).UTC()},
	})
	cfg, _ := applyWiringSetup(t)
	d := New(cfg, nil, nil, "")
	d.ipList = challenge.NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
	f := rewrittenWebFinding(t, "")
	a, ok := d.planCentralAction(store, reporting.ActionChallenge, 80, func(string) bool { return false }, f)
	if !ok {
		t.Fatal("expected queued challenge")
	}
	checks.SetHTTPRewrite(checks.HTTPRewrite{State: checks.RewriteNone})
	if err := d.performCentralAction(a); err != nil || d.ipList.Contains(gateIP) {
		t.Fatalf("challenge after reload = %v, error = %v", d.ipList.Contains(gateIP), err)
	}
}

func TestAbuseReportBacklogSharesPeerTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		var timeout time.Duration
		f := rewrittenWebFinding(t, gateIP)
		reads := 0
		checks.SetWebPeerDrain(func(d time.Duration) bool { reads++; timeout = d; time.Sleep(d); return false })
		findings := make([]alert.Finding, abuseReportQueueSize(10000))
		for i := range findings {
			findings[i] = f
		}
		findings[len(findings)-1] = gateFinding("pam_bruteforce", checkpolicy.ProducerPAMSocket, gateControl)
		got := reportedBy(t, nil, findings...)
		if reads != 1 || time.Since(started) != timeout || len(got) != 1 || got[0].IP != gateControl {
			t.Fatalf("reads = %d, reports = %+v, want one timeout and the control", reads, got)
		}
	})
}
