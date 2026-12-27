package checks

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/clientaddr"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/incident"
	"github.com/pidginhost/csm/internal/netutil"
)

// TestRefactorParity feeds a fixed set of access-log lines through the
// current countBruteForce / aggregator path and asserts that the same
// three legacy findings come out with the same operator-facing messages
// and severities.
func TestRefactorParity(t *testing.T) {
	lines := []string{
		// 20 wp-login POSTs from one IP (at wpLoginThreshold=20)
		`192.0.2.10 - - [20/May/2026:18:00:00 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:01 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:02 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:03 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:04 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:05 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:06 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:07 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:08 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:09 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:10 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:11 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:12 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:13 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:14 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:15 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:16 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:17 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:18 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		`192.0.2.10 - - [20/May/2026:18:00:19 +0300] "POST /wp-login.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`,
		// 32 xmlrpc POSTs from another IP (above xmlrpcThreshold=30)
	}
	for i := 0; i < 32; i++ {
		lines = append(lines,
			`198.51.100.20 - - [20/May/2026:18:00:00 +0300] "POST /xmlrpc.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`)
	}
	// 6 ?author= GETs from a third IP (above userEnumThreshold=5)
	for i := 0; i < 6; i++ {
		lines = append(lines,
			`203.0.113.30 - - [20/May/2026:18:00:00 +0300] "GET /?author=1 HTTP/1.1" 200 0 "-" "Mozilla/5.0"`)
	}

	stats := newDomlogStats()
	for _, ln := range lines {
		rec, ok := parseAccessLogRecord(ln)
		if !ok {
			t.Fatalf("parseAccessLogRecord rejected fixture line: %q", ln)
		}
		stats.scan(rec, nil, nopBotClassifier{})
	}

	cfg := &config.Config{}
	cfg.Thresholds.XMLRPCThreshold = 30 // match the 32-request fixture above
	got := stats.emitLegacy(cfg)
	sort.Slice(got, func(i, j int) bool { return got[i].Check < got[j].Check })

	want := []struct {
		Check    string
		Severity alert.Severity
		Message  string
		SourceIP string
	}{
		{"wp_login_bruteforce", alert.Critical, "WordPress login brute force from 192.0.2.10: 20 attempts", "192.0.2.10"},
		{"wp_user_enumeration", alert.High, "WordPress user enumeration from 203.0.113.30: 6 requests", "203.0.113.30"},
		{"xmlrpc_abuse", alert.Critical, "XML-RPC abuse from 198.51.100.20: 32 requests", "198.51.100.20"},
	}
	if len(got) != len(want) {
		t.Fatalf("findings=%d, want %d (%+v)", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].Check != w.Check {
			t.Errorf("[%d] check=%q want %q", i, got[i].Check, w.Check)
		}
		if got[i].Severity != w.Severity {
			t.Errorf("[%d] severity=%v want %v", i, got[i].Severity, w.Severity)
		}
		if got[i].Message != w.Message {
			t.Errorf("[%d] message=%q want %q", i, got[i].Message, w.Message)
		}
		if got[i].SourceIP != w.SourceIP {
			t.Errorf("[%d] SourceIP=%q want %q", i, got[i].SourceIP, w.SourceIP)
		}
		if key := incident.KeyFor(got[i]); key.RemoteIP != w.SourceIP {
			t.Errorf("[%d] incident RemoteIP=%q want %q", i, key.RemoteIP, w.SourceIP)
		}
	}
}

func TestHTTPAbuseRejectsMalformedClientIP(t *testing.T) {
	stats := newDomlogStats()
	rec := accessLogRecord{RemoteIP: "client.example", Method: "POST", URI: "/wp-login.php"}
	for i := 0; i < wpLoginThreshold; i++ {
		stats.scan(rec, nil, nopBotClassifier{})
	}

	if got := stats.emitLegacy(nil); len(got) != 0 {
		t.Fatalf("malformed client IP emitted structured finding: %+v", got)
	}
}

func TestHTTPAbuseNormalizesStructuredSourceIP(t *testing.T) {
	stats := newDomlogStats()
	rec := accessLogRecord{
		RemoteIP: "2001:0db8:0000:0000:0000:0000:0000:0001",
		Method:   "POST",
		URI:      "/wp-login.php",
	}
	for i := 0; i < wpLoginThreshold; i++ {
		stats.scan(rec, nil, nopBotClassifier{})
	}

	got := stats.emitLegacy(nil)
	if len(got) != 1 {
		t.Fatalf("findings=%d, want 1: %+v", len(got), got)
	}
	if got[0].SourceIP != "2001:db8::1" {
		t.Fatalf("SourceIP=%q want canonical IPv6", got[0].SourceIP)
	}
	if key := incident.KeyFor(got[0]); key.RemoteIP != "2001:db8::1" {
		t.Fatalf("incident RemoteIP=%q want canonical IPv6", key.RemoteIP)
	}
}

func TestHTTPRequestFlood_Disabled(t *testing.T) {
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodThreshold = 0 // disabled
	cfg.Thresholds.HTTPFloodWindowMin = 5

	stats := newDomlogStats()
	for i := 0; i < 500; i++ {
		stats.httpReqs["192.0.2.50"]++
	}
	got := stats.emit(cfg)
	for _, f := range got {
		if f.Check == "http_request_flood" {
			t.Fatalf("flood emitted despite threshold=0: %+v", f)
		}
	}
}

func TestHTTPRequestFlood_AboveThreshold(t *testing.T) {
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodThreshold = 100
	cfg.Thresholds.HTTPFloodWindowMin = 5

	stats := newDomlogStats()
	stats.samples["192.0.2.50"] = httpSample{Method: "GET", URI: "/", UA: "curl/8"}
	stats.httpReqs["192.0.2.50"] = 196 // motivating attack volume

	got := stats.emit(cfg)
	found := false
	for _, f := range got {
		if f.Check == "http_request_flood" {
			found = true
			if f.Severity != alert.High {
				t.Errorf("severity=%v want High", f.Severity)
			}
			if f.SourceIP != "192.0.2.50" {
				t.Errorf("sourceIP=%q want 192.0.2.50", f.SourceIP)
			}
		}
	}
	if !found {
		t.Errorf("http_request_flood not emitted, got=%+v", got)
	}
}

func TestHTTPRequestFlood_RecordCountedThroughScan(t *testing.T) {
	now := time.Date(2026, 5, 20, 18, 5, 0, 0, time.FixedZone("EEST", 3*3600))
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodThreshold = 50
	cfg.Thresholds.HTTPFloodWindowMin = 5

	stats := newDomlogStatsAt(now)
	line := `192.0.2.60 - - [20/May/2026:18:00:00 +0300] "GET /index.html HTTP/1.1" 200 100 "-" "Mozilla/5.0"`
	rec, ok := parseAccessLogRecord(line)
	if !ok {
		t.Fatal("parse failed")
	}
	for i := 0; i < 75; i++ {
		stats.scan(rec, cfg, nopBotClassifier{})
	}
	got := stats.emit(cfg)
	if len(got) != 1 || got[0].Check != "http_request_flood" {
		t.Fatalf("emit=%+v", got)
	}
}

func TestHTTPRequestFlood_StampsSingleVhost(t *testing.T) {
	now := time.Date(2026, 5, 20, 18, 5, 0, 0, time.FixedZone("EEST", 3*3600))
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodThreshold = 50
	cfg.Thresholds.HTTPFloodWindowMin = 5

	stats := newDomlogStatsAt(now)
	rec, _ := parseAccessLogRecord(`192.0.2.60 - - [20/May/2026:18:00:00 +0300] "GET /a HTTP/1.1" 200 100 "-" "Mozilla/5.0"`)
	rec.Domain = "example.com"
	for i := 0; i < 75; i++ {
		stats.scan(rec, cfg, nopBotClassifier{})
	}
	got := stats.emit(cfg)
	if len(got) != 1 || got[0].Check != "http_request_flood" {
		t.Fatalf("emit=%+v", got)
	}
	if got[0].Domain != "example.com" {
		t.Errorf("Domain = %q, want example.com", got[0].Domain)
	}
	if strings.Contains(got[0].Message, "across") {
		t.Errorf("single-vhost message should not claim cross-vhost spread: %q", got[0].Message)
	}
}

func TestHTTPRequestFlood_ReportsCrossVhostSpread(t *testing.T) {
	now := time.Date(2026, 5, 20, 18, 5, 0, 0, time.FixedZone("EEST", 3*3600))
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodThreshold = 50
	cfg.Thresholds.HTTPFloodWindowMin = 5

	stats := newDomlogStatsAt(now)
	// One IP spread across three vhosts: aggregate trips, and the finding
	// reports the cross-site spread with no single attributable domain.
	for _, dom := range []string{"a.example", "b.example", "c.example"} {
		rec, _ := parseAccessLogRecord(`192.0.2.70 - - [20/May/2026:18:00:00 +0300] "GET /x HTTP/1.1" 200 100 "-" "Mozilla/5.0"`)
		rec.Domain = dom
		for i := 0; i < 30; i++ {
			stats.scan(rec, cfg, nopBotClassifier{})
		}
	}
	got := stats.emit(cfg)
	if len(got) != 1 || got[0].Check != "http_request_flood" {
		t.Fatalf("emit=%+v", got)
	}
	if got[0].Domain != "" {
		t.Errorf("Domain = %q, want empty for multi-vhost flood", got[0].Domain)
	}
	if !strings.Contains(got[0].Message, "across 3 vhosts") {
		t.Errorf("message should report cross-vhost spread: %q", got[0].Message)
	}
}

func TestHTTPRequestFlood_VhostSpreadIgnoresRecordsOutsideWindow(t *testing.T) {
	now := time.Date(2026, 5, 20, 18, 5, 0, 0, time.FixedZone("EEST", 3*3600))
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodThreshold = 3
	cfg.Thresholds.HTTPFloodWindowMin = 5

	stats := newDomlogStatsAt(now)
	old, _ := parseAccessLogRecord(`192.0.2.80 - - [20/May/2026:17:00:00 +0300] "GET /old HTTP/1.1" 200 100 "-" "Mozilla/5.0"`)
	old.Domain = "stale.example"
	stats.scan(old, cfg, nopBotClassifier{})

	for _, dom := range []string{"a.example", "b.example"} {
		rec, _ := parseAccessLogRecord(`192.0.2.80 - - [20/May/2026:18:04:00 +0300] "GET /new HTTP/1.1" 200 100 "-" "Mozilla/5.0"`)
		rec.Domain = dom
		for i := 0; i < 2; i++ {
			stats.scan(rec, cfg, nopBotClassifier{})
		}
	}
	got := stats.emit(cfg)
	if len(got) != 1 || got[0].Check != "http_request_flood" {
		t.Fatalf("emit=%+v", got)
	}
	if got[0].Domain != "" {
		t.Errorf("Domain = %q, want empty for multi-vhost flood", got[0].Domain)
	}
	if !strings.Contains(got[0].Message, "across 2 vhosts") {
		t.Errorf("message should count only in-window vhosts: %q", got[0].Message)
	}
	if strings.Contains(got[0].Details, "/old") {
		t.Errorf("sample should come from an in-window request: %q", got[0].Details)
	}
}

func TestHTTPRequestFlood_CentralRecordsDoNotInheritStaleVhost(t *testing.T) {
	now := time.Date(2026, 5, 20, 18, 5, 0, 0, time.FixedZone("EEST", 3*3600))
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodThreshold = 3
	cfg.Thresholds.HTTPFloodWindowMin = 5

	stats := newDomlogStatsAt(now)
	old, _ := parseAccessLogRecord(`192.0.2.81 - - [20/May/2026:17:00:00 +0300] "GET /old HTTP/1.1" 200 100 "-" "Mozilla/5.0"`)
	old.Domain = "stale.example"
	stats.scan(old, cfg, nopBotClassifier{})

	current, _ := parseAccessLogRecord(`192.0.2.81 - - [20/May/2026:18:04:00 +0300] "GET /central HTTP/1.1" 200 100 "-" "Mozilla/5.0"`)
	for i := 0; i < 3; i++ {
		stats.scan(current, cfg, nopBotClassifier{})
	}
	got := stats.emit(cfg)
	if len(got) != 1 || got[0].Check != "http_request_flood" {
		t.Fatalf("emit=%+v", got)
	}
	if got[0].Domain != "" {
		t.Errorf("central-log flood Domain = %q, want empty", got[0].Domain)
	}
	if strings.Contains(got[0].Message, "across") {
		t.Errorf("central-log flood should not claim vhost spread: %q", got[0].Message)
	}
}

func TestDomainFromDomlogPath(t *testing.T) {
	cases := map[string]string{
		"/usr/local/apache/domlogs/example.com":              "example.com",
		"/home/u/access-logs/example.com-ssl_log":            "example.com",
		"/home/u/access-logs/example.com_log":                "example.com",
		"/var/log/apache2/sub.example.co.uk_log":             "sub.example.co.uk",
		"/usr/local/apache/domlogs/Example.COM":              "example.com",
		"/var/log/apache2/www.example.com-access.log":        "www.example.com",
		"/var/log/apache2/www.example.com_access.log":        "www.example.com",
		"/var/log/httpd/www.example.com-access_log":          "www.example.com",
		"/var/log/httpd/www.example.com_access_log":          "www.example.com",
		"/var/log/nginx/www.example.com.access.log":          "www.example.com",
		"/var/log/nginx/www.example.com-access.log":          "www.example.com",
		"/var/log/httpd/domains/www.example.com.log":         "www.example.com",
		"/var/www/vhosts/Example.COM/logs/access_log":        "example.com",
		"/var/www/vhosts/example.net/logs/access_ssl_log":    "example.net",
		"/var/www/vhosts/system/example.org/logs/access_log": "example.org",
		"/var/log/httpd/access_log":                          "", // central, not a domain
		"/var/log/apache2/access.log":                        "", // central, not a domain
		"/var/log/apache2/other_vhosts_access.log":           "", // central, not a domain
		"/some/path/ftpxferlog":                              "", // no dot
		"/var/log/httpd/domains/192.0.2.10.log":              "", // IP-literal vhost
		"/var/log/httpd/domains/bad_name.example.log":        "", // invalid label
	}
	for in, want := range cases {
		if got := domainFromDomlogPath(in); got != want {
			t.Errorf("domainFromDomlogPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// seedAbusiveIPsToDomain drives `count` distinct IPs, each making enough
// in-window xmlrpc POSTs to cross xmlrpcThreshold, against one vhost.
func seedAbusiveIPsToDomain(t *testing.T, stats *domlogStats, domain string, count int, ts time.Time) {
	t.Helper()
	for i := 0; i < count; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		seedAbusiveIPToDomains(t, stats, ip, []string{domain}, ts)
	}
}

func seedAbusiveIPToDomains(t *testing.T, stats *domlogStats, ip string, domains []string, ts time.Time) {
	t.Helper()
	line := `IP - - [20/May/2026:18:00:00 +0300] "POST /xmlrpc.php HTTP/1.1" 200 0 "-" "Mozilla/5.0"`
	for _, domain := range domains {
		rec, ok := parseAccessLogRecord(line)
		if !ok {
			t.Fatal("parse")
		}
		rec.RemoteIP = ip
		rec.Time = ts
		rec.Domain = domain
		for j := 0; j < xmlrpcThreshold; j++ {
			stats.scan(rec, &config.Config{}, nopBotClassifier{})
		}
	}
}

func TestHTTPDistributedFlood_FiresOnManyAbusiveIPsOneVhost(t *testing.T) {
	now := time.Date(2026, 5, 20, 18, 5, 0, 0, time.FixedZone("EEST", 3*3600))
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodWindowMin = 60
	cfg.Thresholds.HTTPDistributedMinIPs = 10
	cfg.Thresholds.XMLRPCThreshold = xmlrpcThreshold // seeded IPs each cross it

	stats := newDomlogStatsAt(now)
	seedAbusiveIPsToDomain(t, stats, "victim.example", 12, now)

	got := stats.emit(cfg)
	var dist *alert.Finding
	for i := range got {
		if got[i].Check == "http_distributed_flood" {
			dist = &got[i]
		}
	}
	if dist == nil {
		t.Fatalf("expected http_distributed_flood, got %+v", got)
	}
	if dist.Domain != "victim.example" {
		t.Errorf("Domain = %q, want victim.example", dist.Domain)
	}
	if !strings.Contains(dist.Message, "12 distinct abusive source IPs") {
		t.Errorf("message = %q", dist.Message)
	}
}

func TestHTTPDistributedFlood_DoesNotUseNormalCurrentHitsForStaleAbuse(t *testing.T) {
	now := time.Date(2026, 5, 20, 18, 5, 0, 0, time.FixedZone("EEST", 3*3600))
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodWindowMin = 60
	cfg.Thresholds.HTTPDistributedMinIPs = 10
	cfg.Thresholds.XMLRPCThreshold = xmlrpcThreshold

	stats := newDomlogStatsAt(now)
	seedAbusiveIPsToDomain(t, stats, "attacked.example", 12, now.Add(-2*time.Hour))

	normal, ok := parseAccessLogRecord(`IP - - [20/May/2026:18:04:00 +0300] "GET / HTTP/1.1" 200 0 "-" "Mozilla/5.0"`)
	if !ok {
		t.Fatal("parse")
	}
	normal.Time = now
	normal.Domain = "popular.example"
	for i := 0; i < 12; i++ {
		normal.RemoteIP = fmt.Sprintf("203.0.113.%d", i+1)
		stats.scan(normal, cfg, nopBotClassifier{})
	}

	for _, f := range stats.emit(cfg) {
		if f.Check == "http_distributed_flood" {
			t.Fatalf("old XML-RPC abuse plus current normal hits must not roll up to popular.example: %+v", f)
		}
	}
}

func TestHTTPDistributedFlood_AbusiveIPContributesToEachAbusedVhost(t *testing.T) {
	now := time.Date(2026, 5, 20, 18, 5, 0, 0, time.FixedZone("EEST", 3*3600))
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodWindowMin = 60
	cfg.Thresholds.HTTPDistributedMinIPs = 2
	cfg.Thresholds.XMLRPCThreshold = xmlrpcThreshold // seeded IPs each cross it

	stats := newDomlogStatsAt(now)
	for _, ip := range []string{"203.0.113.10", "203.0.113.11"} {
		seedAbusiveIPToDomains(t, stats, ip, []string{"a.example", "b.example"}, now)
	}

	got := stats.emit(cfg)
	found := map[string]bool{}
	for _, f := range got {
		if f.Check == "http_distributed_flood" {
			found[f.Domain] = true
		}
	}
	for _, dom := range []string{"a.example", "b.example"} {
		if !found[dom] {
			t.Fatalf("distributed flood missing for %s: %+v", dom, got)
		}
	}
}

func TestHTTPDistributedFlood_IgnoresNormalVisitorSpread(t *testing.T) {
	now := time.Date(2026, 5, 20, 18, 5, 0, 0, time.FixedZone("EEST", 3*3600))
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodWindowMin = 60
	cfg.Thresholds.HTTPDistributedMinIPs = 10

	stats := newDomlogStatsAt(now)
	line := `IP - - [20/May/2026:18:04:00 +0300] "GET / HTTP/1.1" 200 0 "-" "Mozilla/5.0"`
	for i := 0; i < 25; i++ {
		rec, ok := parseAccessLogRecord(line)
		if !ok {
			t.Fatal("parse")
		}
		rec.RemoteIP = fmt.Sprintf("203.0.113.%d", i+1)
		rec.Time = now
		rec.Domain = "popular.example"
		stats.scan(rec, cfg, nopBotClassifier{})
	}

	for _, f := range stats.emit(cfg) {
		if f.Check == "http_distributed_flood" {
			t.Fatalf("normal visitor spread must not emit distributed flood: %+v", f)
		}
	}
}

func TestHTTPDistributedFlood_BelowThresholdAndDisabled(t *testing.T) {
	now := time.Date(2026, 5, 20, 18, 5, 0, 0, time.FixedZone("EEST", 3*3600))
	stats := newDomlogStatsAt(now)
	seedAbusiveIPsToDomain(t, stats, "victim.example", 6, now)

	// Below the min-IP threshold: no distributed finding.
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodWindowMin = 60
	cfg.Thresholds.HTTPDistributedMinIPs = 10
	cfg.Thresholds.XMLRPCThreshold = xmlrpcThreshold
	for _, f := range stats.emit(cfg) {
		if f.Check == "http_distributed_flood" {
			t.Fatalf("6 IPs must not trip a min-10 distributed flood: %+v", f)
		}
	}

	// Threshold 0 disables the rollup even with many abusive IPs.
	stats2 := newDomlogStatsAt(now)
	seedAbusiveIPsToDomain(t, stats2, "victim.example", 20, now)
	cfg0 := &config.Config{}
	cfg0.Thresholds.HTTPFloodWindowMin = 60
	cfg0.Thresholds.HTTPDistributedMinIPs = 0
	cfg0.Thresholds.XMLRPCThreshold = xmlrpcThreshold
	for _, f := range stats2.emit(cfg0) {
		if f.Check == "http_distributed_flood" {
			t.Fatalf("threshold 0 must disable distributed flood: %+v", f)
		}
	}
}

func TestHTTPRequestFlood_IgnoresRecordsOutsideWindow(t *testing.T) {
	now := time.Date(2026, 5, 20, 18, 30, 0, 0, time.FixedZone("EEST", 3*3600))
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodThreshold = 1
	cfg.Thresholds.HTTPFloodWindowMin = 5

	stats := newDomlogStatsAt(now)
	line := `192.0.2.61 - - [20/May/2026:18:00:00 +0300] "GET /index.html HTTP/1.1" 200 100 "-" "Mozilla/5.0"`
	rec, ok := parseAccessLogRecord(line)
	if !ok {
		t.Fatal("parse failed")
	}
	stats.scan(rec, cfg, nopBotClassifier{})
	if got := stats.emit(cfg); len(got) != 0 {
		t.Fatalf("old request emitted findings: %+v", got)
	}
}

// resolvedClient is recordClient against cfg's trusted proxies, as the
// domlog scan reads it.
func resolvedClient(rec accessLogRecord, cfg *config.Config) (string, bool, error) {
	res, err := recordClient(rec, config.TrustedProxies(cfg))
	if err != nil {
		return "", false, err
	}
	return res.Client.String(), res.Chained, nil
}

func TestRecordClient_RequiresTrustedProxy(t *testing.T) {
	// A trusted proxy appends the real client as the rightmost XFF entry.
	rec := accessLogRecord{
		RemoteIP: "198.51.100.10",
		XFF:      "192.0.2.50, 203.0.113.10",
	}

	if got, chained, err := resolvedClient(rec, &config.Config{}); got != "198.51.100.10" || chained || err != nil {
		t.Fatalf("untrusted proxy used XFF: got %q (chained %v, %v)", got, chained, err)
	}

	cfg := &config.Config{}
	cfg.WebServer.TrustedProxies = []string{"198.51.100.0/24"}
	if got, chained, err := resolvedClient(rec, cfg); got != "203.0.113.10" || !chained || err != nil {
		t.Fatalf("trusted proxy client IP=%q (chained %v, %v), want 203.0.113.10 from the header", got, chained, err)
	}
}

// A catch-all entry trusted every peer's header in earlier releases. A daemon that
// upgrades with one keeps running: the entry is never trusted, a forwarded
// record counts against nobody rather than a proxy in front, and a direct
// record still counts against its peer.
func TestRecordClient_CatchAllEntryCountsForwardedRecordsAgainstNobody(t *testing.T) {
	cfg := &config.Config{}
	cfg.WebServer.TrustedProxies = []string{"0.0.0.0/0"}
	forwarded := accessLogRecord{RemoteIP: "198.51.100.10", XFF: "203.0.113.99"}
	if got, _, err := resolvedClient(forwarded, cfg); err == nil {
		t.Fatalf("forwarded record under a catch-all counted against %q", got)
	}
	direct := accessLogRecord{RemoteIP: "198.51.100.10"}
	if got, chained, err := resolvedClient(direct, cfg); got != "198.51.100.10" || chained || err != nil {
		t.Fatalf("direct record: got %q (chained %v, %v), want its peer", got, chained, err)
	}
}

func TestRecordClient_RefusedCatchAllKeepsAmbiguousPeersUnattributed(t *testing.T) {
	cfg := &config.Config{}
	cfg.Challenge.TrustedProxies = []string{"::ffff:192.0.2.10/0"}
	for _, rec := range []accessLogRecord{
		{RemoteIP: "2001:db8::10", XFF: "203.0.113.99"},
		{RemoteIP: "198.51.100.10", XFFPartial: true},
		{RemoteIP: "198.51.100.10", XFF: " \t", XFFPartial: true},
	} {
		if got, _, err := resolvedClient(rec, cfg); err == nil || got != "" {
			t.Errorf("ambiguous record %+v counted against %q: %v", rec, got, err)
		}
	}
}

// A client must not be able to forge an attribution by injecting a victim IP
// into the leftmost X-Forwarded-For position. The proxy-appended rightmost
// entry is authoritative; the leftmost is attacker-controlled. Taking the
// leftmost let an attacker auto-block any chosen victim.
func TestRecordClient_RejectsSpoofedLeftmost(t *testing.T) {
	cfg := &config.Config{}
	cfg.WebServer.TrustedProxies = []string{"198.51.100.0/24"}
	rec := accessLogRecord{
		RemoteIP: "198.51.100.10",
		XFF:      "203.0.113.99, 203.0.113.10", // attacker put victim 203.0.113.99 leftmost
	}
	if got, chained, err := resolvedClient(rec, cfg); got != "203.0.113.10" || !chained || err != nil {
		t.Fatalf("spoofed leftmost XFF honoured: got %q (chained %v, %v), want 203.0.113.10 from the header", got, chained, err)
	}
}

// An appended entry inside a trusted range is a trusted proxy's hop, and the
// entry left of it is the client that proxy saw: the walk removes configured
// trusted hops and stops at the first other address.
func TestRecordClient_WalksPastAnAppendedTrustedHop(t *testing.T) {
	cfg := &config.Config{}
	cfg.WebServer.TrustedProxies = []string{"198.51.100.0/24"}
	rec := accessLogRecord{
		RemoteIP: "198.51.100.10",
		XFF:      "203.0.113.99, 198.51.100.20",
	}
	if got, chained, err := resolvedClient(rec, cfg); got != "203.0.113.99" || !chained || err != nil {
		t.Fatalf("trusted-range appended hop: got %q (chained %v, %v), want 203.0.113.99 left of it", got, chained, err)
	}
}

func TestRecordClient_TrimsTrustedProxyEntries(t *testing.T) {
	rec := accessLogRecord{RemoteIP: "198.51.100.10", XFF: "203.0.113.10"}
	cfg := &config.Config{}
	cfg.WebServer.TrustedProxies = []string{" 198.51.100.10 "}

	if got, chained, err := resolvedClient(rec, cfg); got != "203.0.113.10" || !chained || err != nil {
		t.Fatalf("trusted proxy client IP=%q (chained %v, %v), want 203.0.113.10 from the header", got, chained, err)
	}
}

// A trusted proxy whose header is missing, unreadable or names only trusted
// proxies resolves to nobody: its own address identifies a shared transport,
// never the client (L6).
func TestRecordClient_RefusesWhatTheHeaderCannotResolve(t *testing.T) {
	cfg := &config.Config{}
	cfg.WebServer.TrustedProxies = []string{"198.51.100.10"}
	for _, tc := range []struct {
		xff     string
		partial bool
		want    error
	}{
		{"", false, clientaddr.ErrNoChain},
		{"not-an-address", false, clientaddr.ErrMalformed},
		{"198.51.100.10", false, clientaddr.ErrAllTrusted},
		{"198.51.100.10", true, clientaddr.ErrTruncated},
	} {
		got, chained, err := resolvedClient(accessLogRecord{RemoteIP: "198.51.100.10", XFF: tc.xff, XFFPartial: tc.partial}, cfg)
		if !errors.Is(err, tc.want) || got != "" || chained {
			t.Errorf("XFF %q partial %v: got %q (chained %v, %v), want %v", tc.xff, tc.partial, got, chained, err, tc.want)
		}
	}
}

func TestParseAccessLogRecordReportsACutForwardedHeader(t *testing.T) {
	base := `192.0.2.10 - - [09/Nov/2026:12:01:00 +0000] "GET / HTTP/1.1" 200 100 "-" "Mozilla/5.0" `
	for _, tc := range []struct {
		field, xff string
		partial    bool
	}{
		{`"203.0.113.9"`, "203.0.113.9", false},
		{`"bogus, 203.0.113.9"`, "203.0.113.9", true},
		{`"` + strings.Repeat("198.51.100.1, ", 30) + `203.0.113.9"`, "203.0.113.9", true},
	} {
		rec, ok := parseAccessLogRecord(base + tc.field)
		if !ok || !strings.HasSuffix(rec.XFF, tc.xff) || rec.XFFPartial != tc.partial {
			t.Errorf("field %s: XFF %q partial %v, want suffix %q partial %v", tc.field, rec.XFF, rec.XFFPartial, tc.xff, tc.partial)
		}
	}
}

func TestParseAccessLogRecord_CPanelVhostNotXFF(t *testing.T) {
	line := `192.0.2.60 - - [20/May/2026:18:00:00 +0300] "GET /index.html HTTP/1.1" 200 100 "-" "Mozilla/5.0" "example.com:443"`

	rec, ok := parseAccessLogRecord(line)
	if !ok {
		t.Fatal("parse failed")
	}
	if rec.XFF != "" {
		t.Fatalf("cPanel vhost extension parsed as XFF: %q", rec.XFF)
	}
}

func TestClassifyUA(t *testing.T) {
	cases := []struct {
		ua     string
		method string
		want   uaKind
	}{
		{"", "GET", uaKindEmpty},
		{"-", "GET", uaKindEmpty},
		{"Mozilla/5.0 nikto/2.5", "GET", uaKindKnownScanner},
		{"sqlmap/1.7", "POST", uaKindKnownScanner},
		{"WordPress/6.9.4; https://example.com", "GET", uaKindScriptingLang},
		{"WordPress/6.9.4; https://example.com", "POST", uaKindBrowser}, // pingback
		{"Googlebot/2.1 (+http://www.google.com/bot.html)", "GET", uaKindClaimedBot},
		{"Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)", "GET", uaKindClaimedBot},
		{"Claude-User/1.0", "GET", uaKindClaimedBot},
		{"python-requests/2.31.0", "GET", uaKindScriptingLang},
		{"curl/8.4.0", "POST", uaKindScriptingLang},
		{"HeadlessChrome/120.0", "GET", uaKindHeadless},
		{"Mozilla/5.0 (Windows NT 10.0)", "GET", uaKindBrowser},
	}
	for _, c := range cases {
		got := classifyUA(c.ua, c.method)
		if got != c.want {
			t.Errorf("classifyUA(%q,%q)=%v want %v", c.ua, c.method, got, c.want)
		}
	}
}

func TestHTTPUASpoof_KnownScannerImmediate(t *testing.T) {
	cfg := &config.Config{}
	cfg.Thresholds.HTTPUASpoofThreshold = 30 // not used for scanner

	stats := newDomlogStats()
	stats.samples["192.0.2.70"] = httpSample{Method: "GET", URI: "/wp-admin/", UA: "nikto/2.5"}
	stats.uaCat["192.0.2.70"] = map[uaKind]int{uaKindKnownScanner: 1}

	got := stats.emit(cfg)
	found := false
	for _, f := range got {
		if f.Check == "http_ua_spoof" {
			found = true
			if f.Severity != alert.Critical {
				t.Errorf("severity=%v want Critical", f.Severity)
			}
		}
	}
	if !found {
		t.Errorf("scanner UA did not emit http_ua_spoof: %+v", got)
	}
}

func TestHTTPUASpoof_StampsSingleVhost(t *testing.T) {
	now := time.Date(2026, 5, 20, 18, 5, 0, 0, time.FixedZone("EEST", 3*3600))
	cfg := &config.Config{}
	cfg.Thresholds.HTTPUASpoofThreshold = 30
	cfg.Thresholds.HTTPFloodWindowMin = 5

	stats := newDomlogStatsAt(now)
	rec, ok := parseAccessLogRecord(`192.0.2.82 - - [20/May/2026:18:04:00 +0300] "GET /wp-admin/ HTTP/1.1" 404 100 "-" "nikto/2.5"`)
	if !ok {
		t.Fatal("parse failed")
	}
	rec.Domain = "example.com"
	stats.scan(rec, cfg, nopBotClassifier{})

	got := stats.emit(cfg)
	for _, f := range got {
		if f.Check != "http_ua_spoof" {
			continue
		}
		if f.Domain != "example.com" {
			t.Fatalf("Domain = %q, want example.com", f.Domain)
		}
		if strings.Contains(f.Message, "across") {
			t.Fatalf("single-vhost message should not claim spread: %q", f.Message)
		}
		return
	}
	t.Fatalf("http_ua_spoof not emitted: %+v", got)
}

func TestHTTPUASpoof_ScriptingBelowThreshold(t *testing.T) {
	cfg := &config.Config{}
	cfg.Thresholds.HTTPUAScriptingEnabled = true
	cfg.Thresholds.HTTPUASpoofThreshold = 30
	stats := newDomlogStats()
	stats.uaCat["192.0.2.71"] = map[uaKind]int{uaKindScriptingLang: 29}
	got := stats.emit(cfg)
	for _, f := range got {
		if f.Check == "http_ua_spoof" {
			t.Fatalf("emitted below threshold: %+v", f)
		}
	}
}

func TestHTTPUASpoof_ScriptingAtThreshold(t *testing.T) {
	cfg := &config.Config{}
	cfg.Thresholds.HTTPUAScriptingEnabled = true
	cfg.Thresholds.HTTPUASpoofThreshold = 30
	stats := newDomlogStats()
	stats.samples["192.0.2.72"] = httpSample{
		Method: "GET", URI: "/wp-content/plugins/x.js?ver=1",
		UA: "WordPress/6.9.4; https://victim.example",
	}
	stats.uaCat["192.0.2.72"] = map[uaKind]int{uaKindScriptingLang: 30}
	got := stats.emit(cfg)
	found := false
	for _, f := range got {
		if f.Check == "http_ua_spoof" && f.SourceIP == "192.0.2.72" {
			found = true
		}
	}
	if !found {
		t.Errorf("scripting agent at threshold did not emit: %+v", got)
	}
}

func TestClaimedBot_StaticAllowlistSkips(t *testing.T) {
	// IP inside a known Googlebot range -> verified by static list ->
	// stats.scan should NOT count this request into httpReqs or uaCat.
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodThreshold = 50

	bot := &staticAllowlistClassifier{}
	stats := newDomlogStatsAt(time.Date(2026, 5, 20, 18, 5, 0, 0, time.FixedZone("EEST", 3*3600)))
	line := `66.249.66.1 - - [20/May/2026:18:00:00 +0300] "GET /robots.txt HTTP/1.1" 200 100 "-" ` +
		`"Googlebot/2.1 (+http://www.google.com/bot.html)"`
	rec, ok := parseAccessLogRecord(line)
	if !ok {
		t.Fatal("parse failed")
	}
	for i := 0; i < 200; i++ {
		stats.scan(rec, cfg, bot)
	}
	if stats.httpReqs["66.249.66.1"] != 0 {
		t.Errorf("verified Googlebot got counted: %d", stats.httpReqs["66.249.66.1"])
	}
	if len(stats.uaCat["66.249.66.1"]) != 0 {
		t.Errorf("verified Googlebot UA categories got counted: %v", stats.uaCat["66.249.66.1"])
	}
}

func TestClaimedBot_OutsideStaticRangeDoesNotEmitYet(t *testing.T) {
	cfg := &config.Config{}
	cfg.Thresholds.HTTPUASpoofThreshold = 1

	stats := newDomlogStatsAt(time.Date(2026, 5, 20, 18, 5, 0, 0, time.FixedZone("EEST", 3*3600)))
	line := `203.0.113.77 - - [20/May/2026:18:05:00 +0300] "GET /robots.txt HTTP/1.1" 200 100 "-" ` +
		`"Googlebot/2.1 fake"`
	rec, ok := parseAccessLogRecord(line)
	if !ok {
		t.Fatal("parse failed")
	}
	stats.scan(rec, cfg, staticAllowlistClassifier{})
	for _, f := range stats.emit(cfg) {
		if f.Check == "http_ua_spoof" {
			t.Fatalf("claimed bot must fail open until rDNS confirms negative: %+v", f)
		}
	}
}

// pendingVerifyClassifier simulates a verifyingClassifier whose cache is
// empty -- the async job has been enqueued but has not completed yet.
type pendingVerifyClassifier struct{}

func (pendingVerifyClassifier) IsVerifiedBot(string, string) bool { return false }
func (pendingVerifyClassifier) VerificationPending(string, string) bool {
	return true
}

// The pending-claimed-bot flood disposition is covered by
// TestClaimedBot_PendingFloodRoutesToUnverified: such an IP is routed to the
// reversible http_claimed_bot_unverified check rather than hard-blocked.

// negativeVerifyClassifier simulates a cache-confirmed negative: the IP
// sent a claimed-bot UA but PTR+forward-A verification failed.
type negativeVerifyClassifier struct{}

func (negativeVerifyClassifier) IsVerifiedBot(string, string) bool     { return false }
func (negativeVerifyClassifier) ConfirmedNegative(string, string) bool { return true }

func TestClaimedBot_ConfirmedNegativeEmitsUASpoof(t *testing.T) {
	cfg := &config.Config{}
	cfg.Thresholds.HTTPFloodThreshold = 0
	cfg.Thresholds.HTTPUASpoofThreshold = 1 // one confirmed-negative hit suffices at threshold 1

	stats := newDomlogStatsAt(time.Date(2026, 5, 20, 18, 5, 0, 0, time.FixedZone("EEST", 3*3600)))
	line := `203.0.113.100 - - [20/May/2026:18:05:00 +0300] "GET /robots.txt HTTP/1.1" 200 100 "-" "Googlebot/2.1 fake"`
	rec, ok := parseAccessLogRecord(line)
	if !ok {
		t.Fatal("parse failed")
	}
	stats.scan(rec, cfg, negativeVerifyClassifier{})
	got := stats.emit(cfg)
	for _, f := range got {
		if f.Check == "http_ua_spoof" {
			return
		}
	}
	t.Fatalf("confirmed negative claimed bot did not emit ua spoof: %+v", got)
}

// Loopback and unspecified addresses are never counted, whether the log or a
// trusted proxy chain names them: no response can act on them.
func TestDomlogScanIgnoresLoopbackClients(t *testing.T) {
	cfg := &config.Config{}
	cfg.WebServer.TrustedProxies = []string{"192.0.2.10"}
	stats := newDomlogStats()
	for _, rec := range []accessLogRecord{
		{RemoteIP: "127.0.0.1", Method: "POST", URI: "/wp-login.php"},
		{RemoteIP: "::", Method: "POST", URI: "/wp-login.php"},
		{RemoteIP: "192.0.2.10", XFF: "127.0.0.2", Method: "POST", URI: "/wp-login.php"},
		{RemoteIP: "192.0.2.10", XFF: "::ffff:127.0.0.3", Method: "POST", URI: "/wp-login.php"},
	} {
		stats.scan(rec, cfg, nopBotClassifier{})
	}
	if len(stats.wpLogin) != 0 || len(stats.httpReqs) != 0 {
		t.Fatalf("counted logins=%v requests=%v, want nothing", stats.wpLogin, stats.httpReqs)
	}
}

// A listed address is never a client, even where its header is not trusted:
// an address of this host, any listed address while the interface set cannot
// be read, and a listed local hop in a remote proxy's chain. The scan never
// skips past it to client text on its left. An unlisted peer still counts.
func TestDomlogScanNeverCountsAListedAddress(t *testing.T) {
	line := func(peer, xff string) accessLogRecord {
		rec, ok := parseAccessLogRecord(peer + ` - - [09/Nov/2026:12:01:00 +0000] "POST /wp-login.php HTTP/1.1" 200 100 "-" "Mozilla/5.0" "` + xff + `"`)
		if !ok {
			t.Fatalf("fixture for %s did not parse", peer)
		}
		return rec
	}
	for _, tc := range []struct {
		name  string
		host  func() ([]net.IP, error)
		trust func(*config.Config)
		recs  []accessLogRecord
	}{
		{"listed address of this host",
			func() ([]net.IP, error) { return []net.IP{net.ParseIP("192.0.2.10")}, nil },
			func(c *config.Config) { c.WebServer.TrustedProxies = []string{"192.0.2.0/24"} },
			[]accessLogRecord{line("192.0.2.10", "203.0.113.66"), line("::ffff:192.0.2.10", "203.0.113.66")}},
		{"unread interface set",
			func() ([]net.IP, error) { return nil, errors.New("no interface list") },
			func(c *config.Config) { c.Challenge.TrustedProxies = []string{"192.0.2.10"} },
			[]accessLogRecord{line("192.0.2.10", "203.0.113.66"), line("192.0.2.10", "")}},
		{"listed local hop",
			func() ([]net.IP, error) { return []net.IP{net.ParseIP("192.0.2.11")}, nil },
			func(c *config.Config) { c.WebServer.TrustedProxies = []string{"192.0.2.0/24"} },
			[]accessLogRecord{line("192.0.2.10", "203.0.113.66, 192.0.2.11")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(netutil.SetHostAddressLookup(tc.host))
			cfg := &config.Config{}
			tc.trust(cfg)
			stats := newDomlogStats()
			for _, rec := range tc.recs {
				stats.scan(rec, cfg, nopBotClassifier{})
			}
			stats.scan(line("198.51.100.7", "192.0.2.10"), cfg, nopBotClassifier{})
			if len(stats.wpLogin) != 1 || stats.wpLogin["198.51.100.7"] != 1 {
				t.Fatalf("counted %v, want only the unlisted direct peer", stats.wpLogin)
			}
		})
	}
}

// A client behind a trusted proxy cannot pad its own forwarded header to go
// uncounted: the log keeps the right end the proxies appended, and that end
// names the client however long the client-written part grows.
func TestDomlogScanCountsAClientThatPadsItsHeader(t *testing.T) {
	cfg := &config.Config{}
	cfg.WebServer.TrustedProxies = []string{"192.0.2.0/24"}
	for name, pad := range map[string]string{
		"33 hops":   strings.Repeat("198.51.100.7,", clientaddr.MaxHops),
		"over 4KiB": strings.Repeat(" ", clientaddr.MaxChainBytes),
		"junk":      "not-an-address, ,",
	} {
		stats := newDomlogStats()
		for i := 0; i < wpLoginThreshold; i++ {
			rec, ok := parseAccessLogRecord(fmt.Sprintf(`192.0.2.10 - - [09/Nov/2026:12:01:%02d +0000] "POST /wp-login.php HTTP/1.1" 200 100 "-" "Mozilla/5.0" "%s203.0.113.9, 192.0.2.11"`, i, pad))
			if !ok {
				t.Fatalf("%s: fixture did not parse", name)
			}
			stats.scan(rec, cfg, nopBotClassifier{})
		}
		if len(stats.wpLogin) != 1 || stats.wpLogin["203.0.113.9"] != wpLoginThreshold {
			t.Errorf("%s: counted %v, want every request against 203.0.113.9", name, stats.wpLogin)
		}
	}
}

// Two-byte hops fit many to the kept end; padding with them must not make a
// client behind a trusted proxy go uncounted either.
func TestDomlogScanCountsAClientThatPadsItsHeaderWithShortHops(t *testing.T) {
	cfg := &config.Config{}
	cfg.WebServer.TrustedProxies = []string{"192.0.2.0/24"}
	stats := newDomlogStats()
	for i := 0; i < wpLoginThreshold; i++ {
		rec, ok := parseAccessLogRecord(fmt.Sprintf(`192.0.2.10 - - [09/Nov/2026:12:01:%02d +0000] "POST /wp-login.php HTTP/1.1" 200 100 "-" "Mozilla/5.0" "%s203.0.113.9, 192.0.2.11"`, i, strings.Repeat("::,", 90)))
		if !ok {
			t.Fatal("fixture did not parse")
		}
		stats.scan(rec, cfg, nopBotClassifier{})
	}
	if len(stats.wpLogin) != 1 || stats.wpLogin["203.0.113.9"] != wpLoginThreshold {
		t.Fatalf("counted %v, want every request against 203.0.113.9", stats.wpLogin)
	}
}
