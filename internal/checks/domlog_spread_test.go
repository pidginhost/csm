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
