package checks

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// A server and a writable log can hold different views of the same requests.
// Keep the independent counts for each, and count copies once across both.
func TestSpreadLogCopies(t *testing.T) {
	for _, tc := range []struct {
		check, request, agent string
		n                     int
		central               bool
	}{
		{"wp_login_bruteforce", "POST /wp-login.php", "Mozilla/5.0", 12, true},
		{"xmlrpc_abuse", "POST /xmlrpc.php", "Mozilla/5.0", 12, true},
		{"wp_user_enumeration", "GET /?author=1", "Mozilla/5.0", 3, true},
		{"wp_comment_flood", "POST /wp-comments-post.php", "Mozilla/5.0", 6, true},
		{"http_request_flood", "GET /index.html", "Mozilla/5.0", 12, false},
		{"http_ua_spoof", "GET /index.html", "curl/8.0", 16, false},
		{"http_scanner_profile", "GET /old-%d.zip", "Mozilla/5.0", 12, false},
	} {
		for _, mode := range []string{"central", "server origin", "server proxy", "two writers"} {
			if mode == "central" && !tc.central {
				continue
			}
			t.Run(tc.check+"/"+mode, func(t *testing.T) {
				l := newAccountLogs(t)
				l.cfg.Thresholds.XMLRPCThreshold = 20
				l.cfg.Thresholds.HTTPUAScriptingEnabled = true
				if tc.check == "http_request_flood" {
					l.cfg.Thresholds.HTTPFloodThreshold = 20
				}
				lines := l.requests("203.0.113.9", tc.request, tc.n)
				for i, line := range lines {
					line = strings.Replace(line, "Mozilla/5.0", tc.agent, 1)
					if tc.check == "http_scanner_profile" {
						line = strings.Replace(line, "%d", fmt.Sprint(i), 1)
						line = strings.Replace(line, " 200 ", " 404 ", 1)
					}
					lines[i] = line
				}
				scan := func(extra bool) {
					t.Helper()
					var paths []string
					if extra {
						paths = append(paths, l.write("b.example.org_log", 0o666, lines...))
					}
					var got []alert.Finding
					if mode == "central" {
						l.write("a.example.net_log", 0o666, lines...)
						l.write("none", 0o644, lines...)
						got = CheckWPBruteForce(context.Background(), l.cfg, nil)
					} else {
						for _, side := range []string{"origin", "proxy"} {
							perm := os.FileMode(0o666)
							if mode == "server "+side {
								perm = 0o644
							}
							name := "access_ssl_log"
							if side == "proxy" {
								name = "proxy_" + name
							}
							paths = append(paths, l.write("a.example.net/logs/"+name, perm, lines...))
						}
						got = l.spread(paths...)
					}
					if !extra {
						if len(got) != 0 {
							t.Errorf("copies alone raised %+v", got)
						}
						return
					}
					wantCount := " " + itoa(2*tc.n) + " "
					if tc.check == "http_ua_spoof" {
						wantCount = "Hits: " + itoa(2*tc.n) + ","
					}
					if len(got) != 1 || got[0].Check != tc.check || got[0].SourceIP != "" || !strings.Contains(got[0].Message+got[0].Details, wantCount) {
						t.Errorf("want one alert with %q, got %+v", wantCount, got)
					}
				}
				scan(false)
				scan(true)
			})
		}
	}
}

func TestWritableCentralLog(t *testing.T) {
	l := newAccountLogs(t)
	l.write("none", 0o666, l.requests("203.0.113.9", "POST /wp-login.php", 20)...)
	got := accountAlerts(t, CheckWPBruteForce(context.Background(), l.cfg, nil), "wp_login_bruteforce")
	if len(got) != 1 || !strings.Contains(got[""].Message, " 20 attempts") {
		t.Fatalf("want one unnamed alert, got %+v", got)
	}
}

func TestSpreadRepeatsOneEditorLookup(t *testing.T) {
	l := newAccountLogs(t)
	var paths []string
	for i, name := range []string{"access_log", "access_ssl_log"} {
		var lines []string
		for id := range 3 {
			lines = append(lines, l.requests("203.0.113.9", fmt.Sprintf("GET /wp-json/wp/v2/users/%d?page=%d", id+1, i), 1)...)
		}
		paths = append(paths, l.write("a.example.net/logs/"+name, 0o666, lines...))
	}
	if got := l.spread(paths...); len(got) != 0 {
		t.Errorf("repeated lookups raised %+v", got)
	}
}

func TestSpreadScannerCountsOnlyTheReportedWindow(t *testing.T) {
	l := newAccountLogs(t)
	var paths []string
	for i, site := range []string{"a.example.net", "b.example.org", "c.example.com", "d.example.com"} {
		age := time.Minute
		if i >= 2 {
			age = 7 * time.Minute
		}
		paths = append(paths, l.write(site+"_log", 0o666, l.lines(site, "Mozilla/5.0", 404, 12, age)...))
	}
	got := l.spread(paths...)
	if len(got) != 1 || !strings.Contains(got[0].Message, "24 of 24") || strings.Contains(got[0].Details, "c.example.com") {
		t.Errorf("wrong window: %+v", got)
	}
}

func TestSpreadScannerIgnoresUnrelatedServerWindow(t *testing.T) {
	l := newAccountLogs(t)
	got := l.spread(
		l.write("a.example.net_log", 0o666, l.lines("a", "Mozilla/5.0", 404, 12, time.Minute)...),
		l.write("b.example.org_log", 0o644, l.lines("b", "Mozilla/5.0", 404, 12, time.Minute)...),
		l.write("c.example.com_log", 0o644, l.lines("c", "Mozilla/5.0", 404, 2, 7*time.Minute)...))
	if len(got) != 1 || !strings.Contains(got[0].Message, "24 of 24") || strings.Contains(got[0].Details, "c.example.com") {
		t.Errorf("wrong window: %+v", got)
	}
}

func TestSpreadScannerSeparateSoloWindow(t *testing.T) {
	l := newAccountLogs(t)
	a := append(l.lines("a", "Mozilla/5.0", 404, 12, time.Minute), l.lines("older", "Mozilla/5.0", 404, 30, 7*time.Minute)...)
	got := l.spread(l.write("a.example.net_log", 0o666, a...), l.write("b.example.org_log", 0o666, l.lines("b", "Mozilla/5.0", 404, 12, time.Minute)...))
	if len(got) != 2 || len(alertsOn(t, got)) != 1 || !strings.Contains(alertsOn(t, got)[0].Message, "24 of 24") {
		t.Errorf("want the earlier scan and the spread scan, got %+v", got)
	}
}

func TestSpreadScannerCountsAbortedProbes(t *testing.T) {
	for _, originMode := range []os.FileMode{0o644, 0o666} {
		l := newAccountLogs(t)
		got := l.spread(
			l.write("a.example.net/logs/access_ssl_log", originMode, l.lines("a", "Mozilla/5.0", 404, 12, time.Minute)...),
			l.write("a.example.net/logs/proxy_access_ssl_log", 0o666, l.lines("a", "Mozilla/5.0", 499, 12, time.Minute)...),
			l.write("b.example.org_log", 0o666, l.lines("b", "Mozilla/5.0", 404, 12, time.Minute)...))
		if len(got) != 1 || !strings.Contains(got[0].Message, " 24 of 24 ") || len(alertsOn(t, got)) != 1 {
			t.Errorf("want 24 probes, got %v", got)
		}
	}
}

type countingPassList struct {
	passedIPList
	reads int
}

func (l *countingPassList) Passes() (map[string]time.Time, time.Time) {
	l.reads++
	return l.passedIPList.Passes()
}

func TestAccountLogsShareOnePassSnapshot(t *testing.T) {
	l := newAccountLogs(t)
	prev := challengeIPList
	t.Cleanup(func() { SetChallengeIPList(prev) })
	passes := &countingPassList{}
	passes.passes = map[string]time.Time{"203.0.113.9": l.now}
	SetChallengeIPList(passes)
	lines := l.requests("203.0.113.9", "POST /wp-login.php", 20)
	got := l.spread(l.write("a.example.net_log", 0o666, lines...), l.write("b.example.org_log", 0o666, lines...), l.write("c.example.com_log", 0o644, lines...))
	if len(got) != 0 || passes.reads != 1 {
		t.Fatalf("got %v with %d copies of the challenge history, want no alerts and one copy", got, passes.reads)
	}
}

func TestSpreadTrafficNamesOnlyContributingLogs(t *testing.T) {
	l := newAccountLogs(t)
	l.cfg.Thresholds.HTTPFloodThreshold = 20
	lines := l.requests("203.0.113.9", "GET /", 12)
	got := l.spread(l.write("a.example.net/logs/access_ssl_log", 0o644, lines...), l.write("a.example.net/logs/proxy_access_ssl_log", 0o666, lines...), l.write("b.example.org_log", 0o666, lines...))
	if len(got) != 1 || !strings.Contains(got[0].Message, " 24 requests across 2 vhosts (over 2 access logs)") {
		t.Errorf("want two contributing logs, got %v", got)
	}
}

// A proxy can log an aborted response as 499. Excluding its unrelated
// successes must not also discard the denominator of the origin's errors.
func TestSpreadScannerKeepsOriginRequests(t *testing.T) {
	l := newAccountLogs(t)
	proxy := append(l.lines("a", "Mozilla/5.0", 499, 12, time.Minute), l.lines("other", "Mozilla/5.0", 200, 80, time.Minute)...)
	got := l.spread(
		l.write("a.example.net/logs/access_ssl_log", 0o666, l.lines("a", "Mozilla/5.0", 404, 12, time.Minute)...),
		l.write("a.example.net/logs/proxy_access_ssl_log", 0o666, proxy...),
		l.write("b.example.org_log", 0o666, l.lines("b", "Mozilla/5.0", 404, 12, time.Minute)...))
	if len(got) != 1 || !strings.Contains(got[0].Message, " 24 of 24 ") || len(alertsOn(t, got)) != 1 {
		t.Errorf("want 24 origin probes, got %v", got)
	}
}
