package checks

import (
	"context"
	"fmt"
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
