//go:build linux

package daemon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/challenge"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/reporting"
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
	f := gateFinding("wp_login_bruteforce", checks.ProducerAccessLog, gateIP)
	f.Timestamp, f.Attribution = at, admission.AttributionHTTPPeer
	f.Observation.Stream, f.Observation.Cursor, f.Observation.ObservedAt = "access", "offset=9", at
	return f
}

func TestAbuseReportNeedsAVerifiedWebAddress(t *testing.T) {
	for _, tc := range webPeerCases {
		t.Run(tc.name, func(t *testing.T) {
			got := reportedBy(t, nil, rewrittenWebFinding(t, tc.peer), gateFinding("pam_bruteforce", checks.ProducerPAMSocket, gateControl))
			want := 1
			if tc.want {
				want = 2
			}
			if len(got) != want || got[len(got)-1].IP != gateControl {
				t.Fatalf("reported %+v, want the web address: %v", got, tc.want)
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

// An address the operator allowed while its report was queued is not sent.
// Neither is a spam report nothing can check any more, and it must not hold
// up the reports queued behind it.
func TestQueuedAbuseReportChecksTheListsBeforeSending(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *config.Config){
		"shared mail service": func(*testing.T, *config.Config) {},
		"shared mail services out of date": func(t *testing.T, cfg *config.Config) {
			writeSharedSenders(t, cfg.StatePath, time.Now().Add(-30*24*time.Hour))
		},
		"spam class turned off": func(_ *testing.T, cfg *config.Config) {
			cfg.Reputation.Report.Classes = []string{"bruteforce"}
		},
	} {
		t.Run(name, func(t *testing.T) { sendsOnlyTheControl(t, change) })
	}
}

func sendsOnlyTheControl(t *testing.T, change func(*testing.T, *config.Config)) {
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
	cfg.Reputation.Report.Classes = []string{"bruteforce", "spam"}
	change(t, cfg)
	cfg.Reputation.Report.Targets[0].URL = srv.URL
	d := New(cfg, nil, nil, "")
	d.spamSourceDNS = &spamDNS{}
	loop := d.startAbuseReporting()
	if loop == nil {
		t.Fatal("reporting did not start")
	}
	go loop()
	defer d.stopAbuseReporting()
	select {
	case ip := <-sent:
		if ip != gateControl {
			t.Fatalf("sent %s first, want only %s", ip, gateControl)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the control report was not sent")
	}
}

// The lists refuse a new report when unreadable, and say so, which is what
// keeps a queued one.
func TestReportProtectionTellsProtectedFromUnknown(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
	d := New(cfg, nil, nil, "")
	checks.GetThreatDB().AddWhitelist(gateIP)
	if protected, known := d.reportProtection(gateIP); !protected || !known {
		t.Errorf("whitelisted: protected=%v known=%v", protected, known)
	}
	if protected, known := d.reportProtection(gateControl); protected || !known {
		t.Errorf("unlisted: protected=%v known=%v", protected, known)
	}
	writeFirewallStateBytes(t, d, []byte("{"))
	if protected, known := d.reportProtection(gateControl); protected || known {
		t.Errorf("unreadable: protected=%v known=%v", protected, known)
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
		findings[len(findings)-1] = gateFinding("pam_bruteforce", checks.ProducerPAMSocket, gateControl)
		got := reportedBy(t, nil, findings...)
		if reads != 1 || time.Since(started) != timeout || len(got) != 1 || got[0].IP != gateControl {
			t.Fatalf("reads = %d, reports = %+v, want one timeout and the control", reads, got)
		}
	})
}
