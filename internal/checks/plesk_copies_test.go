package checks

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// Plesk logs one HTTPS request at its nginx proxy and at Apache. It is one
// attempt; requests only the origin saw (its own port) still count.
func TestPleskProxyCopiesCountOnce(t *testing.T) {
	for check, tc := range map[string]struct {
		request, agent string
		status, limit  int
		cfg            func(*config.Config)
	}{
		"wp_login_bruteforce": {"POST /wp-login.php", "Mozilla/5.0", 200, wpLoginThreshold, nil},
		"xmlrpc_abuse":        {"POST /xmlrpc.php", "Mozilla/5.0", 200, 20, func(c *config.Config) { c.Thresholds.XMLRPCThreshold = 20 }},
		"wp_user_enumeration": {"GET /?author=1", "Mozilla/5.0", 200, 5, nil},
		"wp_comment_flood":    {"POST /wp-comments-post.php", "Mozilla/5.0", 302, wpCommentFloodThreshold, nil},
		"http_request_flood":  {"GET /", "Mozilla/5.0", 200, 20, func(c *config.Config) { c.Thresholds.HTTPFloodThreshold = 20 }},
		"http_ua_spoof":       {"GET /", "curl/8.0", 200, 30, func(c *config.Config) { c.Thresholds.HTTPUAScriptingEnabled = true }},
		"http_scanner_profile": {"GET /old-%d.zip", "Mozilla/5.0", 404, 20, func(c *config.Config) {
			c.Thresholds.HTTPScannerMinRequests, c.Thresholds.HTTPScannerMinDistinctPaths = 20, 5
		}},
	} {
		for _, n := range []struct {
			origin, proxy int
			want          bool
		}{{tc.limit - 1, tc.limit - 1, false}, {tc.limit, tc.limit / 2, true}, {tc.limit / 2, tc.limit, true}} {
			root, now := t.TempDir(), time.Now()
			for name, count := range map[string]int{"access_ssl_log": n.origin, "proxy_access_ssl_log": n.proxy} {
				var lines []string
				for i := range count {
					request := tc.request
					if check == "http_scanner_profile" {
						request = fmt.Sprintf(request, i)
					}
					lines = append(lines, fmt.Sprintf(`203.0.113.45 - - [%s] "%s HTTP/1.1" %d 1 "-" "%s"`,
						now.Add(time.Duration(i-120)*time.Second).Format("02/Jan/2006:15:04:05 -0700"), request, tc.status, tc.agent))
				}
				writeAccessLogLines(t, filepath.Join(root, "example.com/logs", name), now, lines...)
			}
			platform.ResetForTest()
			panel := platform.PanelPlesk
			platform.SetOverrides(platform.Overrides{Panel: &panel, AccessLogPaths: []string{filepath.Join(root, "none")},
				DomlogGlobs: []string{filepath.Join(root, "*/logs/*_log")}})
			t.Cleanup(platform.ResetForTest)
			resetScannerScans(t)
			cfg := &config.Config{}
			if tc.cfg != nil {
				tc.cfg(cfg)
			}
			got := false
			for _, f := range CheckWPBruteForce(context.Background(), cfg, nil) {
				if f.Check != check {
					t.Errorf("%s: unexpected finding %+v", check, f)
				}
				got = true
			}
			if got != n.want {
				t.Errorf("%s: origin %d proxy %d: found %v, want %v", check, n.origin, n.proxy, got, n.want)
			}
		}
	}
}

func pleskRecord(kind commentLogKind, target string, status int, at time.Time) accessLogRecord {
	return accessLogRecord{RemoteIP: "203.0.113.45", Domain: "example.com", Time: at, Method: "GET", URI: target,
		Status: status, UserAgent: "Mozilla/5.0", commentLog: kind}
}

// A client that hangs up early is logged as 499 by the proxy. The probe still
// counts as the error its origin answered with.
func TestPleskAbortedProbesKeepTheirError(t *testing.T) {
	cfg := &config.Config{}
	cfg.Thresholds.HTTPScannerMinRequests, cfg.Thresholds.HTTPScannerMinDistinctPaths = 20, 5
	for _, kinds := range [][]commentLogKind{{commentProxyTLS, commentSiteTLS}, {commentSiteTLS, commentProxyTLS}} {
		stats := newDomlogStatsAt(commentFloodNow)
		for _, kind := range kinds {
			status := 404
			if kind == commentProxyTLS {
				status = 499
			}
			for i := range 20 {
				stats.scan(pleskRecord(kind, fmt.Sprintf("/old-%d.zip", i), status, commentFloodNow.Add(-time.Minute)), cfg, nopBotClassifier{})
			}
		}
		if reqs, errs := stats.scannerReqs["203.0.113.45"], stats.scannerErr["203.0.113.45"]; reqs != 20 || errs != 20 {
			t.Errorf("order %v: %d errors of %d requests, want 20 of 20", kinds, errs, reqs)
		}
	}
}

// Old requests the proxy logged cannot stand in for new ones sent straight
// to the origin's own port.
func TestPleskCopiesMatchInsideOneWindow(t *testing.T) {
	cfg := &config.Config{}
	stats := newDomlogStatsAt(commentFloodNow)
	for range 20 {
		stats.scan(pleskRecord(commentProxyTLS, "/", 200, commentFloodNow.Add(-8*time.Minute)), cfg, nopBotClassifier{})
	}
	for range 20 {
		stats.scan(pleskRecord(commentSiteTLS, "/", 200, commentFloodNow.Add(-time.Minute)), cfg, nopBotClassifier{})
	}
	if got := stats.httpReqs["203.0.113.45"]; got != 20 {
		t.Errorf("counted %d recent requests, want 20", got)
	}
}

func TestPleskCopiesDoNotDoubleACrawl(t *testing.T) {
	prev := CurrentASNLookup()
	SetASNLookup(func(string) (uint, string) { return 64500, "Example" })
	t.Cleanup(func() { SetASNLookup(prev) })
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlMinIPs = 1
	stats := newDomlogStatsAt(commentFloodNow)
	for _, kind := range []commentLogKind{commentSiteTLS, commentProxyTLS} {
		for i := range 4 {
			stats.scan(pleskRecord(kind, fmt.Sprintf("/?s=%d", i), 200, commentFloodNow.Add(-time.Minute)), cfg, nopBotClassifier{})
		}
	}
	scope := stats.asnCrawl["domain:example.com"]
	if scope == nil || scope.scopeExpensive != 4 || scope.byASN[64500].expensive != 4 || scope.byASN[64500].total != 4 || scope.byASN[64500].amplified != 4 {
		t.Errorf("crawl scope %+v, want each request once", scope)
	}
}

// The traffic pairs of a site are dropped once both of its logs are read.
func TestPleskCopyStateIsDropped(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	var paths []string
	for _, name := range []string{"access_ssl_log", "proxy_access_ssl_log"} {
		p := filepath.Join(dir, "example.com/logs", name)
		writeAccessLogLines(t, p, now, `203.0.113.45 - - [`+now.Format("02/Jan/2006:15:04:05 -0700")+`] "GET / HTTP/1.1" 200 1 "-" "Mozilla/5.0"`)
		paths = append(paths, p)
	}
	stats := newDomlogStats()
	tailDomlogsInto(context.Background(), paths[:1], &config.Config{}, stats, nopBotClassifier{}, 10, nil)
	if len(stats.siteCopies) != 1 {
		t.Fatalf("one log left %d sites waiting for their second, want 1", len(stats.siteCopies))
	}
	stats = newDomlogStats()
	tailDomlogsInto(context.Background(), paths, &config.Config{}, stats, nopBotClassifier{}, 10, nil)
	if len(stats.siteCopies) != 0 || stats.httpReqs["203.0.113.45"] != 1 {
		t.Errorf("after both logs: %d sites kept, %d requests, want 0 and 1", len(stats.siteCopies), stats.httpReqs["203.0.113.45"])
	}
}

// A proxy can answer one request itself, while the origin serves another
// on its own port. Different methods cannot be copies.
func TestPleskDistinctMethods(t *testing.T) {
	stats := newDomlogStatsAt(commentFloodNow)
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodThreshold = 2
	cfg.Thresholds.HTTPScannerMinRequests = 2
	stats.commentCopies.site = make(map[commentRequest]int)
	rec := pleskRecord(commentSiteTLS, "/?author=1", 404, commentFloodNow)
	stats.scan(rec, cfg, nopBotClassifier{})
	rec.Method, rec.commentLog = "HEAD", commentProxyTLS
	stats.scan(rec, cfg, nopBotClassifier{})
	rec.commentLog = commentCentral
	rec.Domain = ""
	stats.scan(rec, cfg, nopBotClassifier{})
	rec.Method = "POST"
	stats.scan(rec, cfg, nopBotClassifier{})
	for name, got := range map[string]int{
		"requests": stats.httpReqs[rec.RemoteIP],
		"scanner":  stats.scannerReqs[rec.RemoteIP],
		"errors":   stats.scannerErr[rec.RemoteIP],
		"lookups":  stats.userEnum[rec.RemoteIP],
	} {
		want := 4
		if name == "lookups" {
			want = 3 // only HEAD has a central copy
		}
		if got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}
}

// A scanner request visible in just one tail must still count, regardless
// of how many browser requests reached the same URL in the other tail.
func TestPleskCountsAgentsIndependently(t *testing.T) {
	for _, kinds := range [][]commentLogKind{{commentSiteTLS, commentProxyTLS}, {commentProxyTLS, commentSiteTLS}} {
		stats := newDomlogStatsAt(commentFloodNow)
		cfg := &config.Config{}
		for _, kind := range kinds {
			rec := pleskRecord(kind, "/", 200, commentFloodNow)
			if kind == commentProxyTLS {
				rec.UserAgent = "sqlmap/1.7"
			}
			stats.scan(rec, cfg, nopBotClassifier{})
		}
		if got := stats.emit(cfg); len(got) != 1 || got[0].Check != "http_ua_spoof" {
			t.Errorf("order %v: want scanner alert, got %+v", kinds, got)
		}
	}
}

// A proxy may log a disconnect while the origin records an archive
// redirect. Either order must preserve the repeated archive probes.
func TestPleskArchiveProbeCopies(t *testing.T) {
	for _, kinds := range [][]commentLogKind{{commentSiteTLS, commentProxyTLS}, {commentProxyTLS, commentSiteTLS}} {
		stats := newDomlogStatsAt(commentFloodNow)
		for _, kind := range kinds {
			status := 301
			if kind == commentProxyTLS {
				status = 499
			}
			for range 5 {
				stats.scan(pleskRecord(kind, "/blog/?author=1", status, commentFloodNow), &config.Config{}, nopBotClassifier{})
			}
		}
		if got := stats.userEnum["203.0.113.45"]; got != 5 {
			t.Errorf("order %v: got %d archive probes, want 5", kinds, got)
		}
	}
}
