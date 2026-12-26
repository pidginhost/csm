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

const gapIP = "203.0.113.70"

// scannerStatsAfter is a scan at scannerTestNow whose previous run began ago
// earlier.
func scannerStatsAfter(ago time.Duration) *domlogStats {
	stats := newDomlogStatsAt(scannerTestNow)
	stats.previous.at = scannerTestNow.Add(-ago)
	return stats
}

// scanProbes feeds n distinct missing paths, one a second, ending ago before
// the scan.
func scanProbes(stats *domlogStats, cfg *config.Config, bot botClassifier, n int, ago time.Duration, ua string) {
	for i := 0; i < n; i++ {
		rec := scannerRec(gapIP, fmt.Sprintf("/probe-%s-%d", ago, i), 404)
		rec.Time = scannerTestNow.Add(-ago - time.Duration(n-1-i)*time.Second)
		rec.UserAgent = ua
		stats.scan(rec, cfg, bot)
	}
}

func scanPages(stats *domlogStats, cfg *config.Config, n int, ago time.Duration) {
	for i := 0; i < n; i++ {
		rec := scannerRec(gapIP, "/", 200)
		rec.Time = scannerTestNow.Add(-ago)
		stats.scan(rec, cfg, nopBotClassifier{})
	}
}

// Runs are further apart than the rate window. A burst that starts and ends
// between two windows is still a scanner.
func TestScannerProfile_BurstBetweenRuns(t *testing.T) {
	cfg := scannerCfg(30, 90, 10, nil)
	stats := scannerStatsAfter(10 * time.Minute)
	scanProbes(stats, cfg, nopBotClassifier{}, 40, 7*time.Minute, "Mozilla/5.0")
	got := findScannerFindings(stats.emit(cfg))
	if len(got) != 1 || got[0].SourceIP != gapIP {
		t.Fatalf("burst between runs: %+v, want one finding", got)
	}
	if !strings.Contains(got[0].Message, "40 of 40") || !strings.Contains(got[0].Details, "/probe-7m0s-0") {
		t.Errorf("finding does not describe the burst: %q / %q", got[0].Message, got[0].Details)
	}
}

// Ordinary requests in one window must not hide a scanner in the other, and
// two half-sized counts must not add up to one.
func TestScannerProfile_WindowsAreJudgedApart(t *testing.T) {
	for name, tc := range map[string]struct {
		probesAgo, pagesAgo time.Duration
	}{
		"recent scanner, earlier pages": {time.Minute, 7 * time.Minute},
		"earlier scanner, recent pages": {7 * time.Minute, time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := scannerCfg(30, 90, 10, nil)
			stats := scannerStatsAfter(10 * time.Minute)
			scanProbes(stats, cfg, nopBotClassifier{}, 40, tc.probesAgo, "Mozilla/5.0")
			scanPages(stats, cfg, 40, tc.pagesAgo)
			if got := findScannerFindings(stats.emit(cfg)); len(got) != 1 {
				t.Fatalf("findings=%d, want 1: %+v", len(got), got)
			}
		})
	}
	for name, ago := range map[string][2]time.Duration{
		"two halves":                   {time.Minute, 8 * time.Minute},
		"two halves before a late run": {7 * time.Minute, 12 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := scannerCfg(30, 90, 10, nil)
			stats := scannerStatsAfter(20 * time.Minute)
			scanProbes(stats, cfg, nopBotClassifier{}, 20, ago[0], "Mozilla/5.0")
			scanProbes(stats, cfg, nopBotClassifier{}, 20, ago[1], "Mozilla/5.0")
			if got := findScannerFindings(stats.emit(cfg)); len(got) != 0 {
				t.Fatalf("20 requests per window crossed a gate of 30: %+v", got)
			}
		})
	}
}

// A scanner active in both windows gets one finding.
func TestScannerProfile_OneFindingPerAddress(t *testing.T) {
	cfg := scannerCfg(30, 90, 10, nil)
	stats := scannerStatsAfter(10 * time.Minute)
	scanProbes(stats, cfg, nopBotClassifier{}, 40, time.Minute, "Mozilla/5.0")
	scanProbes(stats, cfg, nopBotClassifier{}, 40, 7*time.Minute, "Mozilla/5.0")
	if got := findScannerFindings(stats.emit(cfg)); len(got) != 1 {
		t.Fatalf("findings=%d, want 1: %+v", len(got), got)
	}
}

// Lines the previous run read, and lines no run is known to have missed, are
// not judged again.
func TestScannerProfile_EarlierLinesStayOut(t *testing.T) {
	for name, tc := range map[string]struct {
		previous time.Duration
		reported time.Duration
		ago      time.Duration
	}{
		"first run":                 {ago: 7 * time.Minute},
		"before the previous run":   {previous: 6 * time.Minute, ago: 7 * time.Minute},
		"reported by previous run":  {previous: 10 * time.Minute, reported: 7 * time.Minute, ago: 7 * time.Minute},
		"far older than a late run": {previous: 3 * time.Hour, ago: scannerMaxLookback + time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := scannerCfg(30, 90, 10, nil)
			stats := newDomlogStatsAt(scannerTestNow)
			if tc.previous != 0 {
				stats = scannerStatsAfter(tc.previous)
			}
			if tc.reported != 0 {
				stats.previous.reported = map[string]time.Time{gapIP: scannerTestNow.Add(-tc.reported)}
			}
			scanProbes(stats, cfg, nopBotClassifier{}, 40, tc.ago, "Mozilla/5.0")
			if got := findScannerFindings(stats.emit(cfg)); len(got) != 0 {
				t.Fatalf("judged again: %+v", got)
			}
		})
	}
}

// Only the scanner profile looks further back. The checks that share the
// rate window keep it.
func TestScannerProfile_OtherChecksKeepTheirWindow(t *testing.T) {
	cfg := scannerCfg(30, 90, 10, nil)
	cfg.Thresholds.HTTPFloodThreshold = 30
	stats := scannerStatsAfter(10 * time.Minute)
	scanProbes(stats, cfg, nopBotClassifier{}, 40, 7*time.Minute, "sqlmap/1.7")
	for _, f := range stats.emit(cfg) {
		if f.Check != "http_scanner_profile" {
			t.Errorf("unexpected %s: %s", f.Check, f.Message)
		}
	}
}

// A crawler still being verified keeps the reversible response.
func TestScannerProfile_EarlierPendingBotStaysReversible(t *testing.T) {
	cfg := scannerCfg(30, 90, 10, nil)
	cfg.Thresholds.HTTPFloodThreshold = 30
	stats := scannerStatsAfter(10 * time.Minute)
	scanProbes(stats, cfg, pendingVerifyClassifier{}, 40, 7*time.Minute, "ClaudeBot/1.0 fake")
	got := stats.emit(cfg)
	if len(got) != 1 || got[0].Check != "http_claimed_bot_unverified" || !strings.Contains(got[0].Message, "scanner-profile crawl") {
		t.Fatalf("findings=%+v, want one scanner-profile http_claimed_bot_unverified", got)
	}

	// The request flood keeps its own window, for crawlers too.
	stats = scannerStatsAfter(10 * time.Minute)
	for i := 0; i < 40; i++ {
		rec := scannerRec(gapIP, "/", 200)
		rec.Time = scannerTestNow.Add(-7 * time.Minute)
		rec.UserAgent = "ClaudeBot/1.0 fake"
		stats.scan(rec, cfg, pendingVerifyClassifier{})
	}
	if got := stats.emit(cfg); len(got) != 0 {
		t.Fatalf("earlier crawl of real pages: %+v", got)
	}
}

// An address that also connects itself is no proxied client, whichever
// window its own request fell in.
func TestScannerProfile_EarlierProxiedClient(t *testing.T) {
	for name, direct := range map[string]bool{"only through the proxy": false, "also direct": true} {
		t.Run(name, func(t *testing.T) {
			cfg := scannerCfg(30, 90, 10, nil)
			cfg.WebServer.TrustedProxies = []string{domlogProxy}
			stats := scannerStatsAfter(10 * time.Minute)
			for i := 0; i < 40; i++ {
				rec := scannerRec(domlogProxy, fmt.Sprintf("/probe-%d", i), 404)
				rec.XFF = gapIP
				rec.Time = scannerTestNow.Add(-7 * time.Minute)
				stats.scan(rec, cfg, nopBotClassifier{})
			}
			if direct {
				scanPages(stats, cfg, 1, time.Minute)
			}
			got := findScannerFindings(stats.emit(cfg))
			if len(got) != 1 || got[0].SourceIP != gapIP || got[0].ProxiedClient == direct {
				t.Fatalf("findings=%+v, want one for %s with ProxiedClient=%t", got, gapIP, !direct)
			}
		})
	}
}

// Requests from before a visitor passed the challenge are what it answered.
func TestScannerProfile_EarlierLinesAnsweredByAPass(t *testing.T) {
	cfg := scannerCfg(30, 90, 10, nil)
	stats := scannerStatsAfter(10 * time.Minute)
	stats.passesSet = true
	stats.passes = map[string]time.Time{gapIP: scannerTestNow.Add(-6 * time.Minute)}
	scanProbes(stats, cfg, nopBotClassifier{}, 40, 7*time.Minute, "Mozilla/5.0")
	if got := findScannerFindings(stats.emit(cfg)); len(got) != 0 {
		t.Fatalf("answered requests counted: %+v", got)
	}
}

// A scanner found between runs counts toward the distributed rollup.
func TestScannerProfile_EarlierWindowFeedsRollup(t *testing.T) {
	cfg := scannerCfg(30, 90, 10, nil)
	cfg.Thresholds.HTTPDistributedMinIPs = 2
	stats := scannerStatsAfter(10 * time.Minute)
	for _, ip := range []string{"192.0.2.11", "192.0.2.12"} {
		for i := 0; i < 40; i++ {
			rec := scannerRec(ip, fmt.Sprintf("/probe-%d", i), 404)
			rec.Time = scannerTestNow.Add(-7 * time.Minute)
			rec.Domain = "shop.example.com"
			stats.scan(rec, cfg, nopBotClassifier{})
		}
	}
	var rollups int
	for _, f := range stats.emit(cfg) {
		if f.Check == "http_distributed_flood" && f.Domain == "shop.example.com" {
			rollups++
		}
		if f.Check == "http_scanner_profile" && f.Domain != "shop.example.com" {
			t.Errorf("scanner finding names %q", f.Domain)
		}
	}
	if rollups != 1 {
		t.Fatalf("rollups=%d, want 1", rollups)
	}
}

// Live runs take over from each other: each burst is reported once, and a
// diagnostic run does not use up the report.
func TestCheckWPBruteForce_ScannerBurstReportedOnce(t *testing.T) {
	resetScannerScans(t)
	platform.ResetForTest()
	platform.SetOverrides(platform.Overrides{DomlogGlobs: []string{"/home/*/access-logs/*-ssl_log"}})
	t.Cleanup(platform.ResetForTest)

	log := filepath.Join(t.TempDir(), "shop.example.com-ssl_log")
	write := func(ago time.Duration, ip string) {
		t.Helper()
		var b strings.Builder
		at := time.Now().Add(-ago).UTC().Format("02/Jan/2006:15:04:05 -0700")
		for i := 0; i < 40; i++ {
			fmt.Fprintf(&b, "%s - - [%s] \"GET /probe-%d HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"\n", ip, at, i)
		}
		if err := os.WriteFile(log, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	withMockOS(t, &mockOS{
		glob: func(string) ([]string, error) { return []string{log}, nil },
		stat: os.Stat,
		open: func(name string) (*os.File, error) {
			if name != log {
				return nil, os.ErrNotExist
			}
			return os.Open(name)
		},
	})
	cfg := scannerCfg(30, 90, 10, nil)
	run := func(dry bool) []alert.Finding {
		return findScannerFindings(CheckWPBruteForce(context.WithValue(context.Background(), scanDryRunKey{}, dry), cfg, nil))
	}

	write(7*time.Minute, gapIP)
	if got := run(false); len(got) != 0 {
		t.Fatalf("first run judged lines from before it: %+v", got)
	}
	scannerScans.last.at = time.Now().Add(-10 * time.Minute)
	if got := run(true); len(got) != 1 {
		t.Fatalf("diagnostic run: findings=%d, want 1", len(got))
	}
	if got := run(false); len(got) != 1 {
		t.Fatalf("live run after a diagnostic run: findings=%d, want 1", len(got))
	}
	if got := run(false); len(got) != 0 {
		t.Fatalf("burst reported twice: %+v", got)
	}

	// A burst the run's own window reported is not found again by the next
	// run, even when its lines are newer than that run's start.
	write(time.Minute, "192.0.2.20")
	if got := run(false); len(got) != 1 {
		t.Fatalf("recent burst: findings=%d, want 1", len(got))
	}
	scannerScans.last.at = time.Now().Add(-10 * time.Minute)
	write(time.Minute+6*time.Minute, "192.0.2.20")
	if got := run(false); len(got) != 0 {
		t.Fatalf("reported burst found again: %+v", got)
	}
}

// A cancelled run's results are dropped, so it must not take over.
func TestCheckWPBruteForce_CancelledRunLeavesTheGap(t *testing.T) {
	resetScannerScans(t)
	want := time.Now().Add(-10 * time.Minute)
	scannerScans.last.at = want
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	withMockOS(t, &mockOS{glob: func(string) ([]string, error) { return nil, nil }})
	CheckWPBruteForce(ctx, scannerCfg(30, 90, 10, nil), nil)
	if !scannerScans.last.at.Equal(want) {
		t.Fatalf("cancelled run moved the previous run to %s", scannerScans.last.at)
	}
}

func resetScannerScans(t *testing.T) {
	t.Helper()
	old := scannerScans.last
	scannerScans.last = scannerScan{}
	t.Cleanup(func() { scannerScans.last = old })
}
