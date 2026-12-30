package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/attackdb"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/reporting"
)

var commentFloodNow = time.Date(2026, 5, 20, 18, 30, 0, 0, time.FixedZone("EEST", 3*3600))

// feedCommentLine scans one access-log line for ip on domain. stamp is the
// bracketed time field, so a test can pass one that does not parse.
func feedCommentLine(t *testing.T, stats *domlogStats, ip, stamp, request, domain string, status int) {
	t.Helper()
	rec, ok := parseAccessLogRecord(ip + ` - - [` + stamp + `] "` + request + ` HTTP/1.1" ` + itoa(status) + ` 0 "-" "Mozilla/5.0"`)
	if !ok {
		t.Fatalf("fixture line rejected: %s %s", stamp, request)
	}
	rec.Domain = domain
	stats.scan(rec, &config.Config{}, nopBotClassifier{})
}

func commentFloodFindings(stats *domlogStats) []alert.Finding {
	var out []alert.Finding
	for _, f := range stats.emit(&config.Config{}) {
		if f.Check == "wp_comment_flood" {
			out = append(out, f)
		}
	}
	return out
}

func TestWPCommentFloodAtThreshold(t *testing.T) {
	const ip = "203.0.113.40"
	statuses := []int{302, 409, 429}
	run := func(domainFor func(i int) string) alert.Finding {
		t.Helper()
		stats := newDomlogStatsAt(commentFloodNow)
		for i := 0; i < 10; i++ {
			clock := time.Date(2026, 5, 20, 18, 5+i*2, 0, 0, commentFloodNow.Location())
			feedCommentLine(t, stats, ip, clock.Format("02/Jan/2006:15:04:05 -0700"), "POST /wp-comments-post.php", domainFor(i), statuses[i%3])
		}
		got := commentFloodFindings(stats)
		if len(got) != 1 {
			t.Fatalf("want one wp_comment_flood, got %+v", got)
		}
		f := got[0]
		if f.SourceIP != ip || f.Severity != alert.Critical || !strings.Contains(f.Message, "10") {
			t.Fatalf("unexpected finding %+v", f)
		}
		return f
	}

	f := run(func(i int) string {
		if i < 6 {
			return "example.com"
		}
		return "shop.example.com"
	})
	if f.Domain != "" {
		t.Fatalf("a flood across two sites names no single site, got %q", f.Domain)
	}
	if !strings.Contains(f.Details, "example.com, shop.example.com") {
		t.Fatalf("details must list both sites sorted: %q", f.Details)
	}
	if !strings.Contains(f.Message, "across 2 sites") {
		t.Fatalf("message must give the site spread: %q", f.Message)
	}

	f = run(func(int) string { return "example.com" })
	if f.Domain != "example.com" {
		t.Fatalf("single-site flood must name the site, got %q", f.Domain)
	}
}

func TestWPCommentFloodBelowThreshold(t *testing.T) {
	const ip = "203.0.113.41"
	stats := newDomlogStatsAt(commentFloodNow)
	for i := 0; i < 9; i++ {
		feedCommentLine(t, stats, ip, "20/May/2026:18:20:00 +0300", "POST /wp-comments-post.php", "example.com", 302)
	}
	if got := commentFloodFindings(stats); len(got) != 0 {
		t.Fatalf("nine posts must not flag: %+v", got)
	}
}

// A site's last log lines can be hours old, and a malformed line has no
// time: neither may count toward a flood on every pass.
func TestWPCommentFloodIgnoresOldAndUndatedLines(t *testing.T) {
	const ip = "203.0.113.42"
	stats := newDomlogStatsAt(commentFloodNow)
	for i := 0; i < 6; i++ {
		feedCommentLine(t, stats, ip, "20/May/2026:17:55:00 +0300", "POST /wp-comments-post.php", "example.com", 302)
	}
	for i := 0; i < 4; i++ {
		feedCommentLine(t, stats, ip, "20/May/2026:18:20:00 +0300", "POST /wp-comments-post.php", "example.com", 302)
	}
	for i := 0; i < 3; i++ {
		feedCommentLine(t, stats, ip, "not a time", "POST /wp-comments-post.php", "example.com", 302)
	}
	if stats.commentPosts[ip] != 4 {
		t.Fatalf("only in-window dated posts count: got %d, want 4", stats.commentPosts[ip])
	}
	if got := commentFloodFindings(stats); len(got) != 0 {
		t.Fatalf("old and undated posts flagged: %+v", got)
	}
}

func TestWPCommentFloodCountsOnlyCommentPosts(t *testing.T) {
	const ip = "203.0.113.43"
	stats := newDomlogStatsAt(commentFloodNow)
	for _, request := range []string{
		"POST /wp-comments-post.php",
		"POST /blog/wp-comments-post.php?x=1",
		"POST /wp-comments-post.php/x",
		"GET /wp-comments-post.php",
		"HEAD /wp-comments-post.php",
		"POST /my-wp-comments-post.php",
		"POST /wp-comments-post.php.bak",
		"POST /wp-login.php",
	} {
		feedCommentLine(t, stats, ip, "20/May/2026:18:20:00 +0300", request, "example.com", 302)
	}
	if stats.commentPosts[ip] != 3 {
		t.Fatalf("comment posts counted = %d, want 3", stats.commentPosts[ip])
	}
}

func TestWPCommentFloodSkipsLinesAnsweredByChallenge(t *testing.T) {
	prev := challengeIPList
	t.Cleanup(func() { SetChallengeIPList(prev) })
	const ip = "203.0.113.44"
	passedAt := time.Date(2026, 5, 20, 18, 20, 30, 0, commentFloodNow.Location())
	SetChallengeIPList(&passedIPList{mockIPList: mockIPList{ips: map[string]bool{}}, passes: map[string]time.Time{ip: passedAt}})
	stats := newDomlogStatsAt(commentFloodNow)
	for i := 0; i < 12; i++ {
		feedCommentLine(t, stats, ip, "20/May/2026:18:20:00 +0300", "POST /wp-comments-post.php", "example.com", 302)
	}
	if stats.commentPosts[ip] != 0 {
		t.Fatalf("posts up to the pass still counted: %d", stats.commentPosts[ip])
	}
	for i := 0; i < 3; i++ {
		feedCommentLine(t, stats, ip, "20/May/2026:18:21:00 +0300", "POST /wp-comments-post.php", "example.com", 302)
	}
	if stats.commentPosts[ip] != 3 {
		t.Fatalf("posts after the pass counted = %d, want 3", stats.commentPosts[ip])
	}
}

func TestWPCommentFloodResponsePolicy(t *testing.T) {
	flood, ok := checkpolicy.LookupCheck("wp_comment_flood")
	if !ok {
		t.Fatal("wp_comment_flood is not registered")
	}
	login, _ := checkpolicy.LookupCheck("wp_login_bruteforce")
	if flood.Response != login.Response {
		t.Fatalf("response policy = %+v, want the login brute-force policy %+v", flood.Response, login.Response)
	}
	if _, ok := reporting.Classify("wp_comment_flood"); ok {
		t.Fatal("comment floods must not be reported to the central abuse database")
	}
	// Spam counts are dropped on load as text-derived, so a flood records as
	// per-address HTTP abuse like a request flood.
	if got, ok := attackdb.AttackTypeFor("wp_comment_flood"); !ok || got != attackdb.AttackRecon {
		t.Fatalf("attack type = %q (mapped %v), want recon", got, ok)
	}
}

func TestWPCommentFloodWindowEdges(t *testing.T) {
	for _, tc := range []struct {
		offset time.Duration
		want   int
	}{
		{-wpCommentFloodWindow - time.Second, 0}, {-wpCommentFloodWindow, 1},
		{0, 1}, {time.Second, 0},
	} {
		stats := newDomlogStatsAt(commentFloodNow)
		at := commentFloodNow.Add(tc.offset).Format("02/Jan/2006:15:04:05 -0700")
		feedCommentLine(t, stats, "192.0.2.1", at, "POST /wp-comments-post.php", "example.com", 302)
		if got := stats.commentPosts["192.0.2.1"]; got != tc.want {
			t.Errorf("offset %v counted %d, want %d", tc.offset, got, tc.want)
		}
	}
}

func TestWPCommentFloodDistributedSitesUseRollupWindow(t *testing.T) {
	stats := newDomlogStatsAt(commentFloodNow)
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		for range wpCommentFloodThreshold {
			feedCommentLine(t, stats, ip, "20/May/2026:18:10:00 +0300", "POST /wp-comments-post.php", "old.example.com", 302)
		}
		feedCommentLine(t, stats, ip, "20/May/2026:18:29:00 +0300", "POST /wp-comments-post.php", "new.example.com", 302)
	}
	cfg := &config.Config{}
	cfg.Thresholds.HTTPDistributedMinIPs = 2
	var domains []string
	for _, f := range stats.emit(cfg) {
		switch f.Check {
		case "http_distributed_flood":
			domains = append(domains, f.Domain)
		case "wp_comment_flood":
			if f.Domain != "" || !strings.Contains(f.Details, "new.example.com, old.example.com") {
				t.Fatalf("comment finding lost its own site window: %+v", f)
			}
		}
	}
	if len(domains) != 1 || domains[0] != "new.example.com" {
		t.Errorf("distributed flood domains = %v, want only new.example.com", domains)
	}
}

func TestWPCommentFloodRequestTarget(t *testing.T) {
	const handler = "/wp-comments-post.php"
	long := "/" + strings.Repeat("./", accessLogURILimit/2)
	boundary := "/" + strings.Repeat("a", accessLogURILimit-1-len(handler)) + handler
	for _, tc := range []struct {
		name, target string
		want         int
	}{
		{"escaped filename", "/blog/wp-comments%2Dpost.php", 1},
		{"absolute target", "https://example.com" + handler, 1},
		{"dot segments", handler + "/../submit.php", 0},
		{"missing authority", "https://" + handler, 0},
		{"fragment", "https://example.com/submit#" + handler, 0},
		{"query", "/submit?next=" + handler, 0},
		{"invalid encoding", "/%zz" + handler, 0},
		{"long directory", long + handler, 1},
		{"truncated suffix", boundary + ".bak", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line := domlogTestLine("192.0.2.1", 1, "POST", tc.target, 302, "Mozilla")
			rec, ok := parseDomlogScanRecord(line)
			if !ok {
				t.Fatal("access log record rejected")
			}
			stats := newDomlogStatsAt(domlogScanTime)
			stats.scan(rec, &config.Config{}, nopBotClassifier{})
			if got := stats.commentPosts["192.0.2.1"]; got != tc.want {
				t.Errorf("posts counted = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestWPCommentFloodOverlappingLogs(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "example.com", "logs")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	line := func(ip, query string, status int) string {
		return ip + " - - [" + now.Format("02/Jan/2006:15:04:05 -0700") + `] "POST /wp-comments-post.php` + query + ` HTTP/1.1" ` + itoa(status) + ` 0 "-" "Mozilla"`
	}
	const repeated = "192.0.2.1"
	const mixed = "192.0.2.2"
	const centralOnly = "192.0.2.3"
	const sitesOnly = "192.0.2.4"
	const distinctResponses = "192.0.2.5"
	var site, central []string
	for range wpCommentFloodThreshold - 1 {
		site = append(site, line(repeated, "", 302), line(mixed, "", 302))
		central = append(central, line(repeated, "", 302), line(mixed, "", 302))
	}
	for range wpCommentFloodThreshold {
		central = append(central, line(centralOnly, "", 302))
		site = append(site, line(sitesOnly, "", 302))
	}
	for range wpCommentFloodThreshold / 2 {
		site = append(site, line(distinctResponses, "", 302))
		central = append(central, line(distinctResponses, "", 409))
	}
	central = append(central, line(mixed, "?review=1", 302), forwardedVia(line(sitesOnly, "", 302), sitesOnly))
	for _, name := range []string{"access_ssl_log", "proxy_access_ssl_log"} {
		writeAccessLogLines(t, filepath.Join(dir, name), now, site...)
	}
	centralPath := filepath.Join(root, "central.log")
	writeAccessLogLines(t, centralPath, now, central...)
	platform.ResetForTest()
	panel := platform.PanelPlesk
	platform.SetOverrides(platform.Overrides{Panel: &panel, AccessLogPaths: []string{centralPath}, DomlogGlobs: []string{filepath.Join(dir, "*_log")}})
	t.Cleanup(platform.ResetForTest)
	withMockOS(t, &mockOS{glob: filepath.Glob, stat: os.Stat, open: os.Open})
	found := map[string]alert.Finding{}
	cfg := &config.Config{}
	cfg.WebServer.TrustedProxies = []string{domlogProxy}
	for _, f := range CheckWPBruteForce(context.Background(), cfg, nil) {
		if f.Check == "wp_comment_flood" {
			if _, exists := found[f.SourceIP]; exists {
				t.Fatalf("duplicate finding for %s", f.SourceIP)
			}
			found[f.SourceIP] = f
		}
	}
	if len(found) != 4 {
		t.Errorf("got %d comment flood sources, want 4", len(found))
	}
	if _, ok := found[repeated]; ok {
		t.Error("log copies triggered a comment flood")
	}
	for ip, domain := range map[string]string{mixed: "", centralOnly: "", sitesOnly: "example.com", distinctResponses: ""} {
		f := found[ip]
		if f.Domain != domain || f.Message != formatLegacyMessage("WordPress comment flood", ip, wpCommentFloodThreshold, "posts") {
			t.Errorf("unexpected count or domain for %s: %+v", ip, f)
		}
	}
	wantChainRefused(t, found[sitesOnly])
}

// Plesk logs an HTTPS request at its nginx proxy when the response ends and
// at its Apache origin when the request arrives, so the two copies of a slow
// comment post carry different seconds. Each post still counts once, and a
// shorter tail in one log never lowers the count below the other's.
func TestWPCommentFloodPleskCopiesWithDifferentStamps(t *testing.T) {
	const ip = "203.0.113.45"
	feed := func(stats *domlogStats, kind commentLogKind, second, status int) {
		t.Helper()
		stamp := time.Date(2026, 5, 20, 18, 20, second, 0, commentFloodNow.Location()).Format("02/Jan/2006:15:04:05 -0700")
		rec, ok := parseAccessLogRecord(ip + ` - - [` + stamp + `] "POST /wp-comments-post.php HTTP/1.1" ` + itoa(status) + ` 0 "-" "Mozilla/5.0"`)
		if !ok {
			t.Fatal("fixture line rejected")
		}
		rec.Domain = "example.com"
		rec.commentLog = kind
		stats.scan(rec, &config.Config{}, nopBotClassifier{})
	}
	for _, tc := range []struct {
		name          string
		origin, proxy int
		proxyFirst    bool
		want          int
	}{
		{"origin first", 6, 6, false, 6},
		{"proxy first", 6, 6, true, 6},
		{"shorter proxy tail", 6, 4, false, 6},
		{"shorter origin tail", 4, 6, true, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stats := newDomlogStatsAt(commentFloodNow)
			origin := func() {
				for i := range tc.origin {
					feed(stats, commentSiteTLS, i*2, 302)
				}
			}
			proxy := func() {
				for i := range tc.proxy {
					feed(stats, commentProxyTLS, i*2+1, 409)
				}
			}
			if tc.proxyFirst {
				proxy()
				origin()
			} else {
				origin()
				proxy()
			}
			if got := stats.commentPosts[ip]; got != tc.want {
				t.Fatalf("comment posts = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestWPCommentFloodPleskCentralCopies(t *testing.T) {
	const ip = "192.0.2.1"
	const domain = "example.com"
	const shop = "shop.example.com"
	type post struct {
		domain string
		age    int // seconds before this scan
		status int
	}
	type centralPost struct {
		age, status, wantTotal int
	}
	for _, tc := range []struct {
		name          string
		origin, proxy []post
		wantSiteTotal int
		central       []centralPost
	}{
		{
			"shifted stamps and statuses",
			[]post{{domain, 10, 302}},
			[]post{{domain, 9, 409}, {domain, 5, 200}}, 2,
			[]centralPost{{10, 302, 2}, {5, 200, 2}, {9, 409, 3}, {10, 302, 4}},
		},
		{
			"shorter origin tail",
			[]post{{domain, 1, 302}},
			[]post{{domain, 2, 302}, {domain, 1, 302}}, 2,
			[]centralPost{{2, 302, 2}, {1, 302, 2}},
		},
		{
			"separate sites",
			[]post{{domain, 2, 302}},
			[]post{{shop, 1, 302}}, 2,
			[]centralPost{{2, 302, 2}, {1, 302, 2}},
		},
		{
			// Either site can supply the first central row. Only example.com
			// can supply the second. Both sites then have an origin copy left.
			"central signature shared by sites",
			[]post{{domain, 5, 302}, {shop, 5, 302}},
			[]post{{domain, 3, 302}, {domain, 2, 302}, {shop, 3, 302}, {shop, 1, 302}}, 4,
			[]centralPost{{3, 302, 4}, {2, 302, 4}, {1, 302, 5}, {5, 302, 5}, {5, 302, 5}, {5, 302, 6}},
		},
	} {
		for _, order := range []struct {
			name  string
			kinds []commentLogKind
		}{
			{"origin first", []commentLogKind{commentSiteTLS, commentProxyTLS}},
			{"proxy first", []commentLogKind{commentProxyTLS, commentSiteTLS}},
		} {
			t.Run(tc.name+"/"+order.name, func(t *testing.T) {
				stats := newDomlogStatsAt(commentFloodNow)
				stats.commentCopies.site = make(map[commentRequest]int)
				scan := func(kind commentLogKind, p post) {
					stats.scan(accessLogRecord{
						RemoteIP: ip, Time: commentFloodNow.Add(-time.Duration(p.age) * time.Second),
						Method: "POST", URI: "/wp-comments-post.php", Status: p.status,
						Domain: p.domain, commentLog: kind,
					}, &config.Config{}, nopBotClassifier{})
				}
				for _, kind := range order.kinds {
					rows := tc.origin
					if kind == commentProxyTLS {
						rows = tc.proxy
					}
					for _, row := range rows {
						scan(kind, row)
					}
				}
				if got := stats.commentPosts[ip]; got != tc.wantSiteTotal {
					t.Fatalf("site logs counted %d posts, want %d", got, tc.wantSiteTotal)
				}
				for i, row := range tc.central {
					scan(commentCentral, post{"", row.age, row.status})
					if got := stats.commentPosts[ip]; got != row.wantTotal {
						t.Fatalf("central row %d: counted %d posts, want %d", i, got, row.wantTotal)
					}
					if _, unknown := stats.commentSites[ip][""]; unknown != (row.wantTotal > tc.wantSiteTotal) {
						t.Fatalf("central row %d: incorrect site attribution %v", i, stats.commentSites[ip])
					}
				}
			})
		}
	}
}

func TestWPCommentFloodPleskCopiesAcrossRollupBoundary(t *testing.T) {
	const ip = "192.0.2.1"
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodWindowMin = 5
	for _, first := range []commentLogKind{commentSiteTLS, commentProxyTLS} {
		stats := newDomlogStatsAt(commentFloodNow)
		scan := func(kind commentLogKind) {
			at := commentFloodNow.Add(-5 * time.Minute)
			if kind == commentSiteTLS {
				at = at.Add(-time.Second)
			}
			stats.scan(accessLogRecord{
				RemoteIP: ip, Domain: "example.com", Time: at, Method: "POST",
				URI: "/wp-comments-post.php", Status: 302, commentLog: kind,
			}, cfg, nopBotClassifier{})
		}
		scan(first)
		if first == commentSiteTLS {
			scan(commentProxyTLS)
		} else {
			scan(commentSiteTLS)
		}
		if got := stats.commentPosts[ip]; got != 1 {
			t.Errorf("first log %d: counted %d posts, want 1", first, got)
		}
		if _, ok := stats.abuseDomains["wp_comment_flood"][ip]["example.com"]; !ok {
			t.Errorf("first log %d: recent site missing from distributed rollup", first)
		}
	}
}
