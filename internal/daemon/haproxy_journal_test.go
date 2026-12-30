package daemon

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/maillog"
)

func setHAProxyRewrite(t *testing.T, rewrite string) (probes *int) {
	t.Helper()
	previous := haproxyRewrite
	t.Cleanup(func() { haproxyRewrite = previous })
	probes = new(int)
	haproxyRewrite = func(maillog.Line) string { *probes++; return rewrite }
	return probes
}

func haproxyEntry(unit, uid, transport, client, request string) maillog.Line {
	return maillog.JournalLine(map[string]string{
		"MESSAGE":           client + `:40112 [16/Dec/2026:20:00:00.123] web~ app/srv1 0/0/1/2/3 200 512 - - ---- 1/1/0/0/0 0/0 "` + request + ` HTTP/1.1"`,
		"SYSLOG_IDENTIFIER": "haproxy", "_PID": "812", "_SYSTEMD_UNIT": unit, "_UID": uid, "_TRANSPORT": transport,
	}, maillog.Position{Stream: "journal", Cursor: "jc1:00112233445566778899aabbccddeeff", ObservedAt: time.Now()})
}

// haproxyFindings sends n copies of line through the haproxy source.
func haproxyFindings(t *testing.T, cfg *config.Config, line maillog.Line, n int) []alert.Finding {
	t.Helper()
	d := New(cfg, nil, nil, "")
	src := haproxyJournalSource()
	for range n {
		if !d.dispatchJournalLine(src, line) {
			t.Fatal("delivery stopped")
		}
	}
	var got []alert.Finding
	for len(d.alertCh) > 0 {
		got = append(got, <-d.alertCh)
	}
	return got
}

// A login attack seen only by haproxy is evidence of who connected.
func TestHAProxyJournalReportsLoginBruteForce(t *testing.T) {
	setHAProxyRewrite(t, "")
	for path, check := range map[string]string{
		"/wp-login.php":            "wp_login_bruteforce",
		"/blog/xmlrpc.php?rsd":     "xmlrpc_abuse",
		"/administrator/index.php": "admin_panel_bruteforce",
	} {
		resetAccessLogTrackerState()
		t.Cleanup(resetAccessLogTrackerState)
		cfg := &config.Config{}
		cfg.Thresholds.XMLRPCThreshold = accessLogWPLoginThreshold
		line := haproxyEntry("haproxy.service", "0", "syslog", "203.0.113.5", "POST "+path)
		limit := accessLogWPLoginThreshold
		if check == "admin_panel_bruteforce" {
			limit = accessLogAdminPanelThreshold
		}
		if got := haproxyFindings(t, cfg, line, limit-1); len(got) != 0 {
			t.Fatalf("%s: below the threshold: %+v", path, got)
		}
		got := haproxyFindings(t, cfg, line, 2)
		if len(got) != 1 || got[0].Check != check || got[0].SourceIP != "203.0.113.5" ||
			got[0].Observation.Producer != string(checkpolicy.ProducerHAProxyJournal) {
			t.Fatalf("%s: findings %+v, want one %s", path, got, check)
		}
		producer, in, err := checks.AdmissionEvidence(got[0])
		if err != nil || producer != checkpolicy.ProducerHAProxyJournal || in.Attribution != admission.AttributionHTTPPeer {
			t.Fatalf("%s: evidence %s %+v, %v", path, producer, in, err)
		}
	}
}

// Nobody but haproxy can feed the counter: not a user naming the program
// haproxy, not another service, not an inherited output stream.
func TestHAProxyJournalDropsForgedEntries(t *testing.T) {
	probes := setHAProxyRewrite(t, "")
	resetAccessLogTrackerState()
	t.Cleanup(resetAccessLogTrackerState)
	for _, sender := range [][3]string{
		{"session-3.scope", "1000", "syslog"}, {"", "0", "syslog"}, {"cron.service", "0", "syslog"},
		{"haproxy.service", "64999", "syslog"}, {"haproxy.service", "0", "stdout"},
	} {
		line := haproxyEntry(sender[0], sender[1], sender[2], "203.0.113.6", "POST /wp-login.php")
		if got := haproxyFindings(t, &config.Config{}, line, 2*accessLogWPLoginThreshold); len(got) != 0 {
			t.Errorf("%v: %+v", sender, got)
		}
	}
	if *probes != 0 || accessLogTrackerCount.Load() != 0 {
		t.Fatalf("forged entries caused %d probes and %d trackers", *probes, accessLogTrackerCount.Load())
	}
}

// haproxy in front of the host's own web server logs a request the web
// server logs too. It must not count twice.
func TestHAProxyAndAccessLogCountApart(t *testing.T) {
	setHAProxyRewrite(t, "")
	resetAccessLogTrackerState()
	t.Cleanup(resetAccessLogTrackerState)
	cfg := &config.Config{}
	for range accessLogWPLoginThreshold - 1 {
		if got := parseAccessLogBruteForce(makeAccessLogLine("203.0.113.7", "POST", "/wp-login.php"), cfg); len(got) != 0 {
			t.Fatalf("access log: %+v", got)
		}
	}
	line := haproxyEntry("haproxy.service", "0", "syslog", "203.0.113.7", "POST /wp-login.php")
	if got := haproxyFindings(t, cfg, line, accessLogWPLoginThreshold-1); len(got) != 0 {
		t.Fatalf("requests counted twice: %+v", got)
	}
}

// While haproxy takes the client address from someone else, an attack is
// reported and nothing is blocked, and that alert does not hide a later one
// about an address that did connect.
func TestHAProxyRewrittenAddressOnlyAlerts(t *testing.T) {
	resetAccessLogTrackerState()
	t.Cleanup(resetAccessLogTrackerState)
	line := haproxyEntry("haproxy.service", "0", "syslog", "203.0.113.8", "POST /wp-login.php")
	setHAProxyRewrite(t, "accept-proxy in /etc/haproxy/haproxy.cfg:12")
	rewritten := haproxyFindings(t, &config.Config{}, line, accessLogWPLoginThreshold)
	if len(rewritten) != 1 || rewritten[0].Observation.Producer != string(checkpolicy.ProducerHAProxyRewritten) ||
		!strings.Contains(rewritten[0].Details, "accept-proxy in /etc/haproxy/haproxy.cfg:12") {
		t.Fatalf("rewritten: %+v", rewritten)
	}
	if _, _, err := checks.AdmissionEvidence(rewritten[0]); admission.CauseOf(err) != admission.CauseWritableLog {
		t.Fatalf("a rewritten address is evidence: %v", err)
	}
	// Requests counted under a replaced address do not add to a real one.
	setHAProxyRewrite(t, "")
	if got := haproxyFindings(t, &config.Config{}, line, accessLogWPLoginThreshold-1); len(got) != 0 {
		t.Fatalf("rewritten requests counted for a real peer: %+v", got)
	}
	direct := haproxyFindings(t, &config.Config{}, line, 1)
	if len(direct) != 1 || direct[0].Key() == rewritten[0].Key() || len(alert.Deduplicate(append(rewritten, direct...))) != 2 {
		t.Fatalf("direct: %+v", direct)
	}
}

func TestHAProxyJournalSkipsProtectedAddresses(t *testing.T) {
	setHAProxyRewrite(t, "")
	cfg := &config.Config{InfraIPs: []string{"198.51.100.0/24"}}
	cfg.WebServer.TrustedProxies = []string{"192.0.2.0/24"}
	for _, client := range []string{"198.51.100.4", "192.0.2.4", "127.0.0.1", "::1"} {
		resetAccessLogTrackerState()
		line := haproxyEntry("haproxy.service", "0", "syslog", client, "POST /wp-login.php")
		if got := haproxyFindings(t, cfg, line, 2*accessLogWPLoginThreshold); len(got) != 0 {
			t.Errorf("%s: %+v", client, got)
		}
	}
	resetAccessLogTrackerState()
}

// A load balancer logs every request. Only a POST may cost a look at
// haproxy's configuration.
func TestHAProxyJournalIgnoresOtherRequestsCheaply(t *testing.T) {
	probes := setHAProxyRewrite(t, "")
	resetAccessLogTrackerState()
	t.Cleanup(resetAccessLogTrackerState)
	line := haproxyEntry("haproxy.service", "0", "syslog", "203.0.113.9", "GET /wp-login.php?word=POST")
	if got := haproxyFindings(t, &config.Config{}, line, 50); len(got) != 0 || *probes != 0 {
		t.Fatalf("%d findings and %d configuration reads for GET requests", len(got), *probes)
	}
}

func TestHAProxyRewriteIsReread(t *testing.T) {
	now := time.Now()
	reads := 0
	rewrite := newHAProxyRewrite(func() checks.HAProxyHost {
		reads++
		return checks.HAProxyHost{Running: true, Rewrite: fmt.Sprint("read ", reads)}
	}, func() time.Time { return now })
	for range 2 {
		if got := rewrite(maillog.Line{}); got != "read 1" {
			t.Fatalf("within the interval: %s", got)
		}
	}
	now = now.Add(haproxyRewriteEvery)
	if got := rewrite(maillog.Line{}); got != "read 2" {
		t.Fatalf("after the interval: %s", got)
	}
	// The entry came from haproxy, so a probe that finds none failed.
	gone := newHAProxyRewrite(func() checks.HAProxyHost { return checks.HAProxyHost{} }, time.Now)
	if gone(maillog.Line{}) == "" {
		t.Fatal("trusted the address of a haproxy that was not found")
	}
}
