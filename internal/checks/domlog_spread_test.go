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
)

const spreadCrawler = "Googlebot/2.1"

// lines returns n requests of 203.0.113.9 for different files of one site.
func (l *accountLogs) lines(site, agent string, status, n int, age time.Duration) (out []string) {
	for i := range n {
		out = append(out, fmt.Sprintf(`203.0.113.9 - - [%s] "GET /%s%d.zip HTTP/1.1" %d 1 "-" "%s"`,
			l.now.Add(-age).Format("02/Jan/2006:15:04:05 -0700"), site, i, status, agent))
	}
	return out
}

func (l *accountLogs) spread(paths ...string) []alert.Finding {
	l.cfg.Thresholds.HTTPScannerMinRequests = 20
	s := newDomlogStatsAt(l.now)
	s.previous.at = l.now.Add(-20 * time.Minute)
	tailDomlogsInto(context.Background(), paths, l.cfg, s, pendingVerifyClassifier{}, 500, nil)
	return s.emit(l.cfg)
}

// alertsOn returns the findings that name both attacked sites, and fails on
// one that names an address.
func alertsOn(t *testing.T, findings []alert.Finding) (out []alert.Finding) {
	t.Helper()
	for _, f := range findings {
		if f.SourceIP != "" || strings.Contains(f.Message+f.Details, "203.0.113.") {
			t.Errorf("alert names an address: %+v", f)
		}
		if strings.Contains(f.Details, "a.example.net") && strings.Contains(f.Details, "b.example.org") {
			out = append(out, f)
		}
	}
	return out
}

// Successful requests an owner invents must not lower the error rate of a
// scan that other logs show, whatever else its log holds.
func TestForgedLogCannotDiluteSpreadScan(t *testing.T) {
	const browser = "Mozilla/5.0"
	for _, age := range []time.Duration{time.Minute, 7 * time.Minute} {
		for name, tc := range map[string]struct {
			found  [2]int // successes in the two logs of the attacked sites
			errors int    // in each forged log
			forged int
			want   string
		}{
			"no forged log":         {want: " 30 of 30 "},
			"successes only":        {forged: 1, want: " 30 of 30 "},
			"one error":             {forged: 1, errors: 1, want: " 30 of 30 "},
			"several logs":          {forged: 2, errors: 40, want: " 30 of 30 "},
			"a site with hits":      {found: [2]int{0, 3}, want: " 30 of 33 "},
			"a site of mostly hits": {found: [2]int{0, 60}},
			"a crawler":             {forged: 5, errors: 1},
		} {
			t.Run(name+age.String(), func(t *testing.T) {
				l := newAccountLogs(t)
				var paths []string
				for i, site := range []string{"a.example.net", "b.example.org"} {
					paths = append(paths, l.write(site+"_log", 0o666,
						append(l.lines(site, browser, 404, 15, age), l.lines("found", browser, 200, tc.found[i], age)...)...))
				}
				for i := range tc.forged {
					paths = append(paths, l.write(fmt.Sprintf("evil%d.example.com_log", i), 0o666,
						append(l.lines("a.example.net", browser, 404, tc.errors, age), l.lines("x", browser, 200, 90, age)...)...))
				}
				got := alertsOn(t, l.spread(paths...))
				if tc.want == "" {
					if len(got) != 0 {
						t.Errorf("ordinary client reported: %+v", got)
					}
					return
				}
				if len(got) != 1 || got[0].Check != "http_scanner_profile" || !strings.Contains(got[0].Message, tc.want) ||
					!strings.Contains(got[0].Details, "Sites: a.example.net, b.example.org\n") {
					t.Errorf("alerts = %+v, want one scan with%q", got, tc.want)
				}
			})
		}
	}
}

// What the logs of some owners show, no other owner can take away: not with a
// log just below the limit, and not with one that shows an ordinary visitor.
func TestOwnerCannotHideSpreadScanOfOthers(t *testing.T) {
	type site struct {
		name              string
		errors, paths, ok int
	}
	attacked := []site{{"a.example.net", 12, 6, 0}, {"b.example.org", 17, 17, 3}}
	var below, mixed []site
	for i := range 2 {
		below = append(below, site{fmt.Sprintf("evil%d.example.com", i), 89, 1, 11})
	}
	for i := range 10 {
		mixed = append(mixed, site{fmt.Sprintf("gone%d.example.com", i), 1, 1, 0}, site{fmt.Sprintf("moved%d.example.com", i), 1, 1, 1})
	}
	visited := []site{{"c.example.com", 0, 0, 40}, {"d.example.com", 0, 0, 40}}
	for _, tc := range []struct {
		name  string
		sites []site
		want  int
	}{
		{"scan", attacked, 1},
		{"one log below the limit", append(below[:1:1], attacked...), 1},
		{"two logs below the limit", append(below, attacked...), 1},
		{"logs below the limit alone", below, 0},
		{"two sites visited", append(visited, attacked...), 1},
		{"two sites visited, one log added", append([]site{{"evil.example.com", 0, 0, 40}}, append(visited, attacked...)...), 1},
		{"four sites visited", append([]site{{"e.example.com", 0, 0, 40}, {"f.example.com", 0, 0, 40}}, append(visited, attacked...)...), 0},
		{"a visitor of many sites with dead links", mixed, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newAccountLogs(t)
			var paths []string
			for _, s := range tc.sites {
				lines := l.lines("found", "Mozilla/5.0", 200, s.ok, time.Minute)
				for i := range s.errors {
					lines = append(lines, l.lines(fmt.Sprintf("%s-%d-", s.name, i%s.paths), "Mozilla/5.0", 404, 1, time.Minute)...)
				}
				paths = append(paths, l.write(s.name+"_log", 0o666, lines...))
			}
			got := l.spread(paths...)
			if len(got) != tc.want {
				t.Fatalf("alerts = %+v, want %d", got, tc.want)
			}
			if tc.want == 1 && (len(alertsOn(t, got)) != 1 || got[0].Check != "http_scanner_profile") {
				t.Errorf("alert = %+v, want the scan of both attacked sites", got[0])
			}
		})
	}
}

// Whether a client claims to be a crawler decides only the name of a flood or
// a scan. Lines an owner invents can change the name, not hide the attack.
func TestForgedAgentsCannotHideSpreadAttack(t *testing.T) {
	const browser = "Mozilla/5.0"
	for _, tc := range []struct {
		name, agent       string
		status, n         int
		crawler, browsers int // forged
		want              string
	}{
		{"flood", browser, 200, 60, 0, 0, "http_request_flood"},
		{"flood of a tool", "python-requests/2.31", 200, 60, 0, 0, "http_request_flood"},
		{"flood, crawler log over the limit", browser, 200, 60, 130, 0, "http_request_flood"},
		{"flood, crawler log below the limit", browser, 200, 30, 90, 0, "http_claimed_bot_unverified"},
		{"crawler flood", spreadCrawler, 200, 60, 0, 0, "http_claimed_bot_unverified"},
		{"crawler flood, browser log over the limit", spreadCrawler, 200, 60, 1, 200, "http_claimed_bot_unverified"},
		{"crawler flood, browser log below the limit", spreadCrawler, 200, 40, 1, 95, "http_request_flood"},
		{"scan, crawler log", browser, 404, 15, 60, 0, "http_scanner_profile"},
		{"crawler scan, browser log", spreadCrawler, 404, 15, 1, 60, "http_claimed_bot_unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newAccountLogs(t)
			l.cfg.Thresholds.HTTPFloodThreshold = 100
			var paths []string
			for _, site := range []string{"a.example.net", "b.example.org"} {
				paths = append(paths, l.write(site+"_log", 0o666, l.lines(site, tc.agent, tc.status, tc.n, time.Minute)...))
			}
			paths = append(paths, l.write("evil.example.com_log", 0o666,
				append(l.lines("x", spreadCrawler, 200, tc.crawler, time.Minute), l.lines("x", browser, 200, tc.browsers, time.Minute)...)...))
			got := alertsOn(t, l.spread(paths...))
			if len(got) != 1 || got[0].Check != tc.want {
				t.Errorf("alerts = %+v, want one %s", got, tc.want)
			}
		})
	}
}

// Plesk logs one HTTPS request at its proxy and at its origin.
func TestSpreadCommentsCountCopiesOnce(t *testing.T) {
	for _, tc := range []struct {
		modes [2]os.FileMode
		names [2]string
		want  int
	}{
		{[2]os.FileMode{0o666, 0o666}, [2]string{"access_ssl_log", "proxy_access_ssl_log"}, 0},
		{[2]os.FileMode{0o644, 0o666}, [2]string{"access_ssl_log", "proxy_access_ssl_log"}, 0},
		{[2]os.FileMode{0o666, 0o644}, [2]string{"access_ssl_log", "proxy_access_ssl_log"}, 0},
		// Plain HTTP requests are not copies of HTTPS ones.
		{[2]os.FileMode{0o666, 0o666}, [2]string{"access_log", "access_ssl_log"}, 1},
	} {
		l := newAccountLogs(t)
		var paths []string
		for i, name := range tc.names {
			if err := os.MkdirAll(filepath.Join(l.root, "a.example.net/logs"), 0o755); err != nil {
				t.Fatal(err)
			}
			paths = append(paths, l.write("a.example.net/logs/"+name, tc.modes[i], l.requests("203.0.113.9", "POST /wp-comments-post.php", 6)...))
		}
		got := l.spread(paths...)
		if len(got) != tc.want {
			t.Errorf("%v %v: alerts = %+v, want %d", tc.names, tc.modes, got, tc.want)
		}
		for _, f := range got {
			if !strings.Contains(f.Message, " 12 posts") || strings.Count(f.Details, "Sites:") != 1 {
				t.Errorf("alert = %+v, want 12 posts and the site once", f)
			}
		}
	}
}

// Several attacks on the sites of one owner give one alert, for the largest,
// and the others are counted and their sites named.
func TestSpreadAttacksOnOneOwner(t *testing.T) {
	l := newAccountLogs(t)
	s := newDomlogStatsAt(l.now)
	feed := func(domain, ip string, n int) {
		for _, line := range l.requests(ip, "POST /wp-login.php", n) {
			rec, _ := parseAccessLogRecord(line)
			rec.Domain, rec.writer, rec.path = domain, "uid:1001", "/logs/"+domain
			rec.ref = syslogRecord{text: line, stream: "test"}
			s.scan(rec, l.cfg, nil)
		}
	}
	key := func() (string, []alert.Finding) {
		out := s.emit(l.cfg)
		if len(out) == 0 {
			t.Fatal("no alert")
		}
		return out[0].Key(), out
	}
	feed("a.example.net", "198.51.100.7", 10)
	feed("b.example.net", "198.51.100.7", 10)
	small, _ := key()
	for i := range 6 {
		feed(fmt.Sprintf("shop%d.example.org", i), "203.0.113.9", 19)
	}
	large, got := key()
	if len(got) != 2 {
		t.Fatalf("alerts = %+v, want the largest attack and the rest", got)
	}
	if !strings.Contains(got[0].Message, " 114 attempts (over 6 access logs)") || !strings.Contains(got[0].Details, "shop0.example.org") {
		t.Errorf("alert = %+v, want the largest attack", got[0])
	}
	if !strings.HasPrefix(got[1].Message, "1 more attack spread") || !strings.Contains(got[1].Details, "Sites: a.example.net, b.example.net\n") {
		t.Errorf("alert = %+v, want the other attack and its sites", got[1])
	}
	if small == large {
		t.Errorf("a larger attack on other sites repeats the alert %q", small)
	}
}

// An attack can hit sites whose logs the server owns and sites whose logs an
// account can write. The mixed count names no address.
func TestSpreadOverServerAndAccountLogs(t *testing.T) {
	const login = "POST /wp-login.php"
	for _, tc := range []struct {
		name            string
		server, account []string
		want            string // check of the unnamed alert
		count           string
		named           bool // the server's own log is enough
	}{
		{"login", []string{login, "19"}, []string{login, "19"}, "wp_login_bruteforce", " 38 attempts (over 2 access logs)", false},
		{"few", []string{login, "9"}, []string{login, "9"}, "", "", false},
		{"server log alone", []string{login, "25"}, []string{login, "19"}, "", "", true},
		{"flood", []string{"GET /", "60"}, []string{"GET /", "60"}, "http_request_flood", " 120 requests across 2 vhosts (over 2 access logs)", false},
		{"comments", []string{"POST /wp-comments-post.php", "6"}, []string{"POST /wp-comments-post.php", "6"}, "wp_comment_flood", " 12 posts", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newAccountLogs(t)
			l.cfg.Thresholds.HTTPFloodThreshold = 100
			got := l.spread(
				l.write("a.example.net_log", 0o644, l.requests("203.0.113.9", tc.server[0], atoiSafe(tc.server[1]))...),
				l.write("b.example.org_log", 0o666, l.requests("203.0.113.9", tc.account[0], atoiSafe(tc.account[1]))...))
			var unnamed []alert.Finding
			named := false
			for _, f := range got {
				if f.SourceIP != "" {
					named = true
				} else {
					unnamed = append(unnamed, f)
				}
			}
			if named != tc.named {
				t.Errorf("findings = %+v, address named %v", got, named)
			}
			unnamed = alertsOn(t, unnamed)
			if tc.want == "" {
				if len(unnamed) != 0 {
					t.Errorf("alerts = %+v, want none", unnamed)
				}
				return
			}
			if len(unnamed) != 1 || unnamed[0].Check != tc.want || !strings.Contains(unnamed[0].Message, tc.count) {
				t.Errorf("alerts = %+v, want one %s with%q", unnamed, tc.want, tc.count)
			}
		})
	}

	// A central log can hold copies of a site's posts.
	posts := newAccountLogs(t)
	const comment = "POST /wp-comments-post.php"
	posts.write("b.example.org_log", 0o666, posts.requests("203.0.113.9", comment, 6)...)
	central := posts.write("none", 0o644, posts.requests("203.0.113.9", comment, 6)...)
	if got := CheckWPBruteForce(context.Background(), posts.cfg, nil); len(got) != 0 {
		t.Errorf("copies in the central log raised %+v", got)
	}
	writeAccessLogLines(t, central, posts.now, posts.requests("203.0.113.9", "POST /shop/wp-comments-post.php", 6)...)
	if got := CheckWPBruteForce(context.Background(), posts.cfg, nil); len(got) != 1 || !strings.Contains(got[0].Message, " 12 posts") {
		t.Errorf("alerts = %+v, want one for 12 posts", got)
	}

	// Loopback claims through a proxy.
	proxied := newAccountLogs(t)
	withHTTPRewrite(t, HTTPRewrite{State: RewriteActive})
	if got := alertsOn(t, proxied.spread(
		proxied.write("a.example.net_log", 0o644, proxied.requests("127.0.0.1", login, 19)...),
		proxied.write("b.example.org_log", 0o666, proxied.requests("127.0.0.1", login, 19)...))); len(got) != 1 || !strings.Contains(got[0].Message, " 38 attempts") {
		t.Errorf("alerts = %+v, want one for the proxied client", got)
	}

	// Successful requests in the server's log are real, those in others may not be.
	for hits, want := range map[int]int{0: 1, 60: 0} {
		l := newAccountLogs(t)
		var paths []string
		for site, mode := range map[string]os.FileMode{"a.example.net": 0o644, "b.example.org": 0o666, "c.example.com": 0o666} {
			lines := l.lines(site, "Mozilla/5.0", 404, 15, time.Minute)
			if mode == 0o644 {
				lines = append(lines, l.lines("found", "Mozilla/5.0", 200, hits, time.Minute)...)
			}
			paths = append(paths, l.write(site+"_log", mode, lines...))
		}
		if got := l.spread(paths...); len(got) != want {
			t.Errorf("%d successful requests: alerts = %+v, want %d", hits, got, want)
		}
	}

	// The scan and older logins, which no current request dates to a site.
	l := newAccountLogs(t)
	a := l.lines("a.example.net", "Mozilla/5.0", 404, 15, time.Minute)
	old := l.now.Add(-20 * time.Minute).Format("02/Jan/2006:15:04:05 -0700")
	b := l.lines("b.example.org", "Mozilla/5.0", 404, 15, time.Minute)
	for i := range 20 {
		line := fmt.Sprintf(`203.0.113.9 - - [%s] "POST /wp-login.php HTTP/1.1" 200 1 "-" "Mozilla/5.0"`, old)
		if i < 15 {
			a = append(a, line)
		} else {
			b = append(b, line)
		}
	}
	got := alertsOn(t, l.spread(
		l.write("a.example.net_log", 0o644, a...),
		l.write("b.example.org_log", 0o666, b...)))
	checks := map[string]string{}
	for _, f := range got {
		checks[f.Check] = f.Message
	}
	if len(got) != 2 || !strings.Contains(checks["wp_login_bruteforce"], " 20 attempts") || !strings.Contains(checks["http_scanner_profile"], " 30 of 30 ") {
		t.Errorf("alerts = %+v, want the logins and the scan", got)
	}
}
