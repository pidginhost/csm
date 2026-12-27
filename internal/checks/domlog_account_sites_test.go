package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// accountLogs writes logs any account can write and scans them.
type accountLogs struct {
	t    *testing.T
	root string
	now  time.Time
	cfg  *config.Config
}

func newAccountLogs(t *testing.T) *accountLogs {
	t.Helper()
	l := &accountLogs{t: t, root: t.TempDir(), now: time.Now(), cfg: &config.Config{}}
	platform.ResetForTest()
	platform.SetOverrides(platform.Overrides{AccessLogPaths: []string{filepath.Join(l.root, "none")}, DomlogGlobs: []string{filepath.Join(l.root, "*_log")}})
	t.Cleanup(platform.ResetForTest)
	return l
}

func (l *accountLogs) requests(ip, request string, n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf(`%s - - [%s] "%s HTTP/1.1" 200 1 "-" "Mozilla/5.0"`,
			ip, l.now.Add(time.Duration(i%60-60)*time.Second).Format("02/Jan/2006:15:04:05 -0700"), request))
	}
	return out
}

func (l *accountLogs) write(name string, mode os.FileMode, lines ...string) string {
	l.t.Helper()
	path := filepath.Join(l.root, name)
	writeAccessLogLines(l.t, path, l.now, lines...)
	if err := os.Chmod(path, mode); err != nil {
		l.t.Fatal(err)
	}
	return path
}

// check returns the findings of one check by domain, and rejects any that
// could lead to a block.
func accountAlerts(t *testing.T, findings []alert.Finding, check string) map[string]alert.Finding {
	t.Helper()
	out := map[string]alert.Finding{}
	keys := map[string]bool{}
	for _, f := range findings {
		if f.Check != check {
			continue
		}
		if f.SourceIP != "" || len(f.CIDRs) != 0 || len(f.SprayConstituents) != 0 || f.TenantID != "" || len(f.Claims) != 0 {
			t.Errorf("alert from an account's log carries attribution: %+v", f)
		}
		if _, _, err := AdmissionEvidence(f); err == nil {
			t.Errorf("alert from an account's log carries block evidence: %+v", f)
		}
		if _, dup := out[f.Domain]; dup || keys[f.Key()] {
			t.Errorf("second %s alert for %q or key %q", check, f.Domain, f.Key())
		}
		out[f.Domain], keys[f.Key()] = f, true
	}
	return out
}

// A forged log must not stand in for the attacks on other sites.
func TestAccountLogsAlertPerSite(t *testing.T) {
	for check, request := range map[string]string{
		"wp_login_bruteforce": "POST /wp-login.php",
		"xmlrpc_abuse":        "POST /xmlrpc.php",
		"wp_user_enumeration": "GET /?author=1",
	} {
		t.Run(check, func(t *testing.T) {
			l := newAccountLogs(t)
			l.cfg.Thresholds.XMLRPCThreshold = 20
			l.write("evil.example.com_log", 0o666, append(l.requests("198.51.100.77", request, 20), l.requests("198.51.100.78", request, 20)...)...)
			l.write("a.example.net_log", 0o666, l.requests("203.0.113.9", request, 25)...)
			path := l.write("b.example.org_log", 0o666, l.requests("203.0.113.10", request, 30)...)
			got := accountAlerts(t, CheckWPBruteForce(context.Background(), l.cfg, nil), check)
			for domain, count := range map[string]string{"evil.example.com": "20", "a.example.net": "25", "b.example.org": "30"} {
				f, ok := got[domain]
				if !ok || !strings.Contains(f.Message, " "+count+" ") || !strings.Contains(f.Message, domain) {
					t.Errorf("%s: alert %+v, want its own count %s", domain, f, count)
				}
			}
			if len(got) != 3 {
				t.Errorf("got %d alerts, want 3", len(got))
			}
			if d := got["b.example.org"].Details; !strings.Contains(d, path) {
				t.Errorf("details %q do not name the log %s", d, path)
			}
		})
	}
}

// Attempts spread over sites to stay below the limit of each still count. A
// log that shows the same client over the limit must not hide them, add to
// their number or turn a few attempts into an attack.
func TestAccountLogsAlertOnSpreadAttack(t *testing.T) {
	const login = "POST /wp-login.php"
	for _, tc := range []struct{ each, forged, want int }{{12, 0, 1}, {12, 20, 1}, {1, 20, 0}} {
		l := newAccountLogs(t)
		l.write("a.example.net_log", 0o666, l.requests("203.0.113.9", login, tc.each)...)
		l.write("b.example.org_log", 0o666, l.requests("203.0.113.9", login, tc.each)...)
		l.write("c.example.com_log", 0o666, l.requests("203.0.113.9", "GET /", 12)...)
		if tc.forged > 0 {
			l.write("evil.example.com_log", 0o666, l.requests("203.0.113.9", login, tc.forged)...)
		}
		got := accountAlerts(t, CheckWPBruteForce(context.Background(), l.cfg, nil), "wp_login_bruteforce")
		f, ok := got[""]
		if len(got) != tc.want+tc.forged/20 || ok != (tc.want == 1) {
			t.Errorf("%+v: alerts = %+v", tc, got)
		}
		if ok && (!strings.Contains(f.Message, " 24 attempts (over 2 access logs)") || !strings.Contains(f.Details, "Sites: a.example.net, b.example.org\n") || strings.Contains(f.Message+f.Details, "203.0.113.")) {
			t.Errorf("%+v: alert = %+v, want one that names the two attacked sites and their attempts", tc, f)
		}
	}
}

// Every kind of attack counts over several logs, also in the time before the
// current window. Requests in a log that shows no attack cannot dilute it.
func TestAccountLogsSpreadKinds(t *testing.T) {
	probe := func(l *accountLogs, site string, age time.Duration) (lines []string) {
		for i := range 15 {
			lines = append(lines, fmt.Sprintf(`203.0.113.9 - - [%s] "GET /%s%d.zip HTTP/1.1" 404 1 "-" "Mozilla/5.0"`,
				l.now.Add(-age).Format("02/Jan/2006:15:04:05 -0700"), site, i))
		}
		return lines
	}
	agent := func(l *accountLogs, ua string, n int) (lines []string) {
		for _, line := range l.requests("203.0.113.9", "GET /feed", n) {
			lines = append(lines, strings.Replace(line, "Mozilla/5.0", ua, 1))
		}
		return lines
	}
	for _, tc := range []struct {
		name, check, count string
		lines              func(l *accountLogs, site string) []string
	}{
		{"xmlrpc", "xmlrpc_abuse", ": 40 ", func(l *accountLogs, _ string) []string { return l.requests("203.0.113.9", "POST /xmlrpc.php", 20) }},
		{"users", "wp_user_enumeration", ": 6 ", func(l *accountLogs, _ string) []string { return l.requests("203.0.113.9", "GET /?author=1", 3) }},
		{"comments", "wp_comment_flood", ": 12 posts across 2 sites", func(l *accountLogs, _ string) []string {
			return l.requests("203.0.113.9", "POST /wp-comments-post.php", 6)
		}},
		{"flood", "http_request_flood", ": 120 requests across 2 vhosts", func(l *accountLogs, _ string) []string { return l.requests("203.0.113.9", "GET /", 60) }},
		{"user agent", "http_ua_spoof", "across 2 vhosts", func(l *accountLogs, _ string) []string { return agent(l, "python-requests/2.31", 20) }},
		{"claimed bot", "http_claimed_bot_unverified", " (120 requests", func(l *accountLogs, _ string) []string { return agent(l, "Googlebot/2.1", 60) }},
		{"scanner", "http_scanner_profile", " 30 of 30 ", func(l *accountLogs, site string) []string { return probe(l, site, time.Minute) }},
		{"earlier scanner", "http_scanner_profile", " 30 of 30 ", func(l *accountLogs, site string) []string { return probe(l, site, 7*time.Minute) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newAccountLogs(t)
			l.cfg.Thresholds.XMLRPCThreshold = 30
			l.cfg.Thresholds.HTTPFloodThreshold = 100
			l.cfg.Thresholds.HTTPUAScriptingEnabled = true
			l.cfg.Thresholds.HTTPScannerMinRequests = 20
			s := newDomlogStatsAt(l.now)
			s.previous.at = l.now.Add(-20 * time.Minute)
			var paths []string
			for _, site := range []string{"a.example.net", "b.example.org"} {
				paths = append(paths, l.write(site+"_log", 0o666, tc.lines(l, site)...))
			}
			if tc.name == "scanner" {
				paths = append(paths, l.write("evil.example.com_log", 0o666, l.requests("203.0.113.9", "GET /", 60)...))
			}
			tailDomlogsInto(context.Background(), paths, l.cfg, s, pendingVerifyClassifier{}, 500, nil)
			got := accountAlerts(t, s.emit(l.cfg), tc.check)
			if f := got[""]; len(got) != 1 || !strings.Contains(f.Message, tc.count) || !strings.Contains(f.Details, "Sites: a.example.net, b.example.org\n") {
				t.Errorf("alerts = %+v, want one with %q", got, tc.count)
			}
		})
	}
}

// Invented clients spread over an account's own logs cannot crowd out a real
// attack on many owners.
func TestAccountLogSpreadAlertsAreBounded(t *testing.T) {
	l := newAccountLogs(t)
	s := newDomlogStatsAt(l.now)
	feed := func(writer, domain, ip string, n int) {
		for _, line := range l.requests(ip, "POST /wp-login.php", n) {
			rec, _ := parseAccessLogRecord(line)
			rec.Domain, rec.writer, rec.path = domain, writer, "/logs/"+domain
			rec.ref = syslogRecord{text: line, stream: "test"}
			s.scan(rec, l.cfg, nil)
		}
	}
	for i := range 50 {
		// One account alone, then two that work together.
		feed("uid:1001", "e1.example.com", fmt.Sprintf("198.51.100.%d", i), 12)
		feed("uid:1001", "e2.example.com", fmt.Sprintf("198.51.100.%d", i), 12)
		feed("uid:1001", "e1.example.com", fmt.Sprintf("192.0.2.%d", i), 12)
		feed("uid:1002", "e3.example.com", fmt.Sprintf("192.0.2.%d", i), 12)
	}
	for i := range 4 {
		feed(fmt.Sprintf("uid:%d", 2000+i), fmt.Sprintf("v%d.example.net", i), "203.0.113.9", 6)
	}
	alerts, victims := 0, 0
	keys := map[string]bool{}
	for _, f := range s.emit(l.cfg) {
		alerts++
		keys[f.Key()] = true
		if strings.Contains(f.Details, "v0.example.net, v1.example.net, v2.example.net, v3.example.net") {
			victims++
		}
	}
	if alerts != accountLogAlertSites || victims != 1 || len(keys) != alerts {
		t.Errorf("%d alerts with %d keys, %d for the real attack; want %d and 1", alerts, len(keys), victims, accountLogAlertSites)
	}
}

// Clients an owner invents, with one request sent to each of other sites, must
// not push a real attack out of the alerts. Two owners that work together can,
// but the alert of what was left out names the attacked sites.
func TestAccountLogSpreadAlertsNameEverySite(t *testing.T) {
	const login = "POST /wp-login.php"
	for _, tc := range []struct {
		decoys, helpers int
		alerts          int
		own             bool // the attack has an alert of its own
	}{{0, 0, 1, true}, {9, 0, 10, true}, {30, 0, 10, true}, {9, 1, 10, true}, {30, 1, 10, false}} {
		l := newAccountLogs(t)
		var evil, helper, one []string
		for i := range tc.decoys {
			ip := fmt.Sprintf("198.51.100.%d", i+1)
			evil = append(evil, l.requests(ip, login, 19)...)
			if tc.helpers > 0 {
				helper = append(helper, l.requests(ip, login, 19)...)
			}
			one = append(one, l.requests(ip, login, 1)...)
		}
		paths := []string{
			l.write("evil.example.com_log", 0o666, evil...), l.write("helper.example.com_log", 0o666, helper...),
			l.write("c.example.com_log", 0o666, one...), l.write("d.example.com_log", 0o666, one...),
			l.write("a.example.net_log", 0o666, l.requests("203.0.113.9", login, 12)...),
			l.write("b.example.org_log", 0o666, l.requests("203.0.113.9", login, 12)...),
		}
		s := newDomlogStatsAt(l.now)
		tailDomlogsInto(context.Background(), paths, l.cfg, s, nil, 5000, nil)
		own, rest := false, alert.Finding{}
		keys := map[string]bool{}
		for _, f := range s.emit(l.cfg) {
			keys[f.Key()] = true
			own = own || strings.Contains(f.Details, "Sites: a.example.net, b.example.org\n") && strings.Contains(f.Message, " 24 attempts ")
			if strings.Contains(f.Message, "more attacks") {
				rest = f
			}
			if f.SourceIP != "" || strings.Contains(f.Message+f.Details, "198.51.100.") {
				t.Errorf("%+v: alert names an address: %+v", tc, f)
			}
		}
		if len(keys) != tc.alerts || own != tc.own {
			t.Errorf("%+v: %d alerts, own alert %v", tc, len(keys), own)
		}
		if left := tc.decoys + 1 - (accountLogAlertSites - 1); left > 1 {
			if !strings.HasPrefix(rest.Message, itoa(left)+" more attacks") || rest.Check != "wp_login_bruteforce" {
				t.Errorf("%+v: alert %+v, want one for %d left out", tc, rest, left)
			}
			if !own && !strings.Contains(rest.Details, "Sites: a.example.net, b.example.org\n") {
				t.Errorf("%+v: details %q do not name the attacked sites", tc, rest.Details)
			}
		} else if rest.Message != "" {
			t.Errorf("%+v: nothing was left out, but got %+v", tc, rest)
		}
	}
}

// A forged loopback claim must not share the alert of a real one.
func TestAccountLogLoopbackKeepsItsOwnAlert(t *testing.T) {
	l := newAccountLogs(t)
	withHTTPRewrite(t, HTTPRewrite{State: RewriteActive})
	const login = "POST /wp-login.php"
	l.write("evil.example.com_log", 0o666, l.requests("127.0.0.1", login, 20)...)
	l.write("real.example.net_log", 0o644, l.requests("127.0.0.1", login, 33)...)
	keys := map[string]string{}
	for _, f := range CheckWPBruteForce(context.Background(), l.cfg, nil) {
		if f.Check == "wp_login_bruteforce" {
			keys[f.Key()] = f.Message
		}
	}
	if len(keys) != 2 || !strings.Contains(fmt.Sprint(keys), " 33 ") {
		t.Errorf("alerts = %v, want one of each log with its own count", keys)
	}
}

// An account can create logs without end, which must not flood the operator
// or use up another account's alerts.
func TestAccountLogAlertsPerOwnerAreBounded(t *testing.T) {
	l := newAccountLogs(t)
	s := newDomlogStatsAt(l.now)
	feed := func(writer, domain string) {
		for _, line := range l.requests("198.51.100.77", "POST /wp-login.php", 20) {
			rec, _ := parseAccessLogRecord(line)
			rec.Domain, rec.writer, rec.path = domain, writer, "/logs/"+domain
			rec.ref = syslogRecord{text: line, stream: "test"}
			s.scan(rec, l.cfg, nil)
		}
	}
	for i := range 30 {
		feed("uid:1001", fmt.Sprintf("s%d.example.com", i))
	}
	feed("uid:1002", "z.example.net")
	got := accountAlerts(t, s.emit(l.cfg), "wp_login_bruteforce")
	if len(got) != accountLogAlertSites+1 || got["z.example.net"].Check == "" {
		t.Errorf("got %d alerts, other account alerted %v; want %d and its alert", len(got), got["z.example.net"].Check != "", accountLogAlertSites+1)
	}
}

// A log an account can write still shows floods, spoofed user agents and
// distributed attacks.
func TestAccountLogsKeepVolumeAlerts(t *testing.T) {
	l := newAccountLogs(t)
	l.cfg.Thresholds.HTTPFloodThreshold = 100
	l.cfg.Thresholds.HTTPUAScriptingEnabled = true
	l.cfg.Thresholds.HTTPDistributedMinIPs = 3
	var lines []string
	for i := range 3 {
		lines = append(lines, l.requests(fmt.Sprintf("203.0.113.%d", 10+i), "GET /", 120)...)
	}
	for _, line := range l.requests("203.0.113.20", "GET /feed", 40) {
		lines = append(lines, strings.Replace(line, "Mozilla/5.0", "python-requests/2.31", 1))
	}
	l.write("a.example.net_log", 0o666, lines...)
	findings := CheckWPBruteForce(context.Background(), l.cfg, nil)
	for _, check := range []string{"http_request_flood", "http_ua_spoof", "http_distributed_flood"} {
		got := accountAlerts(t, findings, check)
		if len(got) != 1 || strings.Contains(got["a.example.net"].Message+got["a.example.net"].Details, "203.0.113.") {
			t.Errorf("%s alerts = %+v, want one for a.example.net without an address", check, got)
		}
	}
}

// The host's own cron and health checks use loopback, in any log.
func TestAccountLogsIgnoreLoopbackVolume(t *testing.T) {
	l := newAccountLogs(t)
	withHTTPRewrite(t, HTTPRewrite{State: RewriteActive})
	l.cfg.Thresholds.HTTPFloodThreshold = 100
	l.cfg.Thresholds.HTTPUAScriptingEnabled = true
	var lines []string
	for _, line := range l.requests("127.0.0.1", "GET /wp-cron.php", 200) {
		lines = append(lines, strings.Replace(line, "Mozilla/5.0", "curl/8.0", 1))
	}
	l.write("a.example.net_log", 0o666, lines...)
	if got := CheckWPBruteForce(context.Background(), l.cfg, nil); len(got) != 0 {
		t.Errorf("own requests raised %+v", got)
	}
}

// Callers of a flagged file still alert, and invented ones cannot pass it off
// as a public page.
func TestAccountLogsKeepWebshellCallers(t *testing.T) {
	for _, clients := range []int{1, 30} {
		l := newAccountLogs(t)
		var lines []string
		for i := range clients {
			lines = append(lines, l.requests(fmt.Sprintf("203.0.113.%d", 10+i), "POST /x/shell.php", 1)...)
		}
		path := l.write("alice.example_log", 0o666, lines...)
		s := newDomlogStatsAt(l.now)
		s.callers = &webshellCallers{docroots: map[string]string{"alice.example": callerDocroot}, flagged: map[string]bool{callerShell: false}}
		tailDomlogsInto(context.Background(), []string{path}, l.cfg, s, nil, 500, nil)
		findings := s.emit(l.cfg)
		got := accountAlerts(t, findings, "webshell_caller")
		if len(findings) != 1 || !strings.Contains(got["alice.example"].Details, callerShell) || strings.Contains(got["alice.example"].Message, "203.0.113.") {
			t.Errorf("%d clients: findings = %+v, want one webshell_caller alert without an address", clients, findings)
		}
	}
}

func TestAccountLogsKeepASNCrawl(t *testing.T) {
	l := newAccountLogs(t)
	prev := CurrentASNLookup()
	t.Cleanup(func() { SetASNLookup(prev) })
	SetASNLookup(func(string) (uint, string) { return 64496, "DocNet" })
	l.cfg.Thresholds.HTTPASNCrawlMinIPs = 5
	l.cfg.Thresholds.HTTPASNCrawlMinExpensive = 10
	var lines []string
	for i := range 20 {
		lines = append(lines, l.requests(fmt.Sprintf("203.0.113.%d", 10+i), "GET /shop/?filter=x&page="+itoa(i), 1)...)
	}
	l.write("a.example.net_log", 0o666, lines...)
	got := accountAlerts(t, CheckWPBruteForce(context.Background(), l.cfg, nil), "http_asn_crawl")
	if len(got) != 1 || strings.Contains(got["a.example.net"].Details, "203.0.113.") {
		t.Errorf("alerts = %+v, want one for a.example.net without a subnet", got)
	}
}
