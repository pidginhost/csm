package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/attackdb"
	"github.com/pidginhost/csm/internal/config"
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
	flood, ok := LookupCheck("wp_comment_flood")
	if !ok {
		t.Fatal("wp_comment_flood is not registered")
	}
	login, _ := LookupCheck("wp_login_bruteforce")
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
