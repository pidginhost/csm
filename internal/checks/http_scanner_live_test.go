package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

func previousScannerScan() scannerScan {
	scannerScans.mu.Lock()
	defer scannerScans.mu.Unlock()
	return scannerScans.last
}

func liveScannerLog(t *testing.T, at time.Time) *config.Config {
	t.Helper()
	resetScannerScans(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	var log strings.Builder
	for i := range 12 {
		fmt.Fprintf(&log, "%s - - [%s] \"GET /%d HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"\n", gapIP, at.UTC().Format("02/Jan/2006:15:04:05 -0700"), i)
	}
	if err := os.WriteFile(path, []byte(log.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	platform.ResetForTest()
	platform.SetOverrides(platform.Overrides{AccessLogPaths: []string{path}, DomlogGlobs: []string{filepath.Join(dir, "*_log")}})
	t.Cleanup(platform.ResetForTest)
	withMockOS(t, &mockOS{glob: filepath.Glob, stat: os.Stat, open: os.Open})
	return scannerCfg(12, 100, 12, nil)
}

func TestScannerLiveOverlappingWindows(t *testing.T) {
	for _, offset := range []time.Duration{-time.Minute, 20 * time.Second} {
		t.Run(offset.String(), func(t *testing.T) {
			cfg := liveScannerLog(t, time.Now().Add(offset))
			cfg.Thresholds.HTTPFloodThreshold = 12
			for i, want := range []int{1, 0, 0} {
				got := CheckWPBruteForce(context.Background(), cfg, nil)
				oneScanFinding(t, got, "http_request_flood")
				if n := len(findScannerFindings(got)); n != want {
					t.Fatalf("scan %d returned %d scanner findings, want %d", i, n, want)
				}
			}
		})
	}
}

// Two live scans that read the same burst report it once between them.
func TestScannerLiveCompetingScans(t *testing.T) {
	now := time.Now()
	cfg := liveScannerLog(t, now.Add(-7*time.Minute).Truncate(time.Second))
	scannerScans.last.at = now.Add(-7 * time.Minute)
	a, b := newDomlogStats(), newDomlogStats()
	for _, s := range []*domlogStats{a, b} {
		s.beginScan(context.Background(), cfg)
		for i := range 12 {
			r := scannerRec(gapIP, fmt.Sprintf("/%d", i), 404)
			r.Time = now.Add(-7 * time.Minute)
			s.scan(r, cfg, nopBotClassifier{})
		}
	}
	first, second := a.finishScan(context.Background(), cfg), b.finishScan(context.Background(), cfg)
	if len(findScannerFindings(first)) != 1 || len(findScannerFindings(second)) != 0 {
		t.Fatalf("competing scans returned %d and %d scanner findings, want 1 and 0", len(findScannerFindings(first)), len(findScannerFindings(second)))
	}
}

func TestScannerLiveNewProbesAfterReport(t *testing.T) {
	cfg := scannerCfg(12, 100, 12, nil)
	for _, n := range []int{1, 12} {
		s := scannerStatsAfter(time.Minute)
		s.previous.reported = map[string]time.Time{gapIP: scannerTestNow.Add(-time.Minute)}
		scanProbes(s, cfg, nopBotClassifier{}, 20, time.Minute, "Mozilla/5.0")
		scanProbes(s, cfg, pendingVerifyClassifier{}, n, time.Second, "ClaudeBot/1.0 fake")
		got := s.emit(cfg)
		if n == 1 && len(got) != 0 {
			t.Errorf("one new probe repeated a report: %+v", got)
		}
		if n == 12 && (len(got) != 1 || got[0].Check != "http_claimed_bot_unverified") {
			t.Errorf("new pending burst inherited earlier votes: %+v", got)
		}
	}
}

func TestScannerDistributedWindows(t *testing.T) {
	cfg := scannerCfg(12, 100, 12, nil)
	cfg.Thresholds.HTTPDistributedMinIPs = 2
	for _, tc := range []struct {
		name            string
		recent, earlier []string
		want            int
	}{
		{"separate", []string{gapIP}, []string{"192.0.2.9"}, 0},
		{"repeat source", []string{gapIP}, []string{gapIP, "192.0.2.9"}, 1},
		{"both windows", []string{gapIP, "192.0.2.8"}, []string{gapIP, "192.0.2.9"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := scannerStatsAfter(10 * time.Minute)
			for ago, ips := range map[time.Duration][]string{time.Minute: tc.recent, 7 * time.Minute: tc.earlier} {
				for _, ip := range ips {
					for i := range 12 {
						r := scannerRec(ip, fmt.Sprintf("/%d", i), 404)
						r.Domain = "site.example"
						r.Time = scannerTestNow.Add(-ago)
						s.scan(r, cfg, nopBotClassifier{})
					}
				}
			}
			var count int
			for _, f := range s.emit(cfg) {
				if f.Check == "http_distributed_flood" {
					count++
					if !strings.Contains(f.Message, "2 distinct") {
						t.Errorf("mixed sources across windows: %s", f.Message)
					}
				}
			}
			if count != tc.want {
				t.Errorf("got %d rollups, want %d", count, tc.want)
			}
		})
	}
}

func TestScannerLiveReadFailureLeavesGap(t *testing.T) {
	cfg := liveScannerLog(t, time.Now().Add(-7*time.Minute))
	scannerScans.last.at = time.Now().Add(-10 * time.Minute)
	t.Run("unreadable", func(t *testing.T) {
		withMockOS(t, &mockOS{glob: filepath.Glob, stat: os.Stat, open: func(string) (*os.File, error) {
			return nil, os.ErrPermission
		}})
		if got := findScannerFindings(CheckWPBruteForce(context.Background(), cfg, nil)); len(got) != 0 {
			t.Fatalf("unreadable log produced %d findings", len(got))
		}
	})
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	checks := []namedCheck{{"wp_bruteforce", CheckWPBruteForce}}
	for i, want := range []int{1, 1, 0} {
		got, _ := runParallel(cfg, st, checks, "test", i == 0)
		if n := len(findScannerFindings(got)); n != want {
			t.Fatalf("scan %d after failed read returned %d scanner findings, want %d", i, n, want)
		}
	}
}

// A pending crawler's observation can be older than the last probe the
// scanner counted, even when both were read after the scan began.
func TestScannerLivePendingObservation(t *testing.T) {
	resetScannerScans(t)
	cfg := scannerCfg(12, 100, 12, nil)
	start := scannerTestNow.Add(time.Second / 2)
	read := start.Add(time.Minute)
	s := newDomlogStatsWithClock(func() time.Time { return read })
	s.scanTime = start
	s.beginScan(context.Background(), cfg)
	for i := range 25 {
		r := scannerRec(gapIP, fmt.Sprintf("/%d", i), 404)
		r.Time = scannerTestNow.Add(time.Second)
		if i < 13 {
			r.UserAgent = "ClaudeBot/1.0 fake"
		} else {
			r.Time = scannerTestNow.Add(2 * time.Second)
		}
		r.ref = syslogRecord{stream: "access", offset: int64(i)}
		s.scan(r, cfg, pendingVerifyClassifier{})
	}
	got := s.finishScan(context.Background(), cfg)
	f := oneScanFinding(t, got, "http_claimed_bot_unverified")
	if !f.Observation.ObservedAt.Equal(scannerTestNow.Add(time.Second)) {
		t.Fatal("pending evidence did not name the newest claimed request")
	}
	next := newDomlogStatsAt(start.Add(8 * time.Minute))
	next.beginScan(context.Background(), cfg)
	for i := range 12 {
		r := scannerRec(gapIP, fmt.Sprintf("/%d", 13+i), 404)
		r.Time = scannerTestNow.Add(2 * time.Second)
		next.scan(r, cfg, nopBotClassifier{})
	}
	if got := next.emit(cfg); len(got) != 0 {
		t.Fatalf("counted the tail of a pending burst twice: %+v", got)
	}
}

func TestScannerLiveDisabledInterval(t *testing.T) {
	cfg := liveScannerLog(t, time.Now().Add(-7*time.Minute))
	scannerScans.last.at = time.Now().Add(-10 * time.Minute)
	disabled := scannerCfg(0, 0, 0, nil)
	CheckWPBruteForce(context.Background(), disabled, nil)
	if got := findScannerFindings(CheckWPBruteForce(context.Background(), cfg, nil)); len(got) != 0 {
		t.Fatal("enabling the scanner replayed an interval before the last live scan")
	}
}

func TestScannerWindowDurationOverflow(t *testing.T) {
	cfg := scannerCfg(12, 100, 12, nil)
	// This minute count wraps to zero as a nanosecond duration on 64-bit hosts.
	minutes := 1
	minutes <<= 53
	cfg.Thresholds.HTTPFloodWindowMin = minutes
	s := scannerStatsAfter(10 * time.Minute)
	if got := s.earlierWindow(scannerTestNow.Add(-7*time.Minute), gapIP, cfg); (got == nil) != (minutes != 0) {
		t.Fatalf("overflow should be rejected and zero should use the default, minutes=%d", minutes)
	}
}

// The runner delivers findings returned within the drain grace period.
// Finding the same burst again must not alert a second time.
func TestScannerLiveDeadlineKeepsFindings(t *testing.T) {
	resetScannerScans(t)
	cfg := scannerCfg(12, 100, 12, nil)
	cfg.Thresholds.HTTPFloodThreshold = 12
	cfg.Thresholds.HTTPDistributedMinIPs = 2
	previous := timeoutForFunc
	t.Cleanup(func() { timeoutForFunc = previous })
	timeoutForFunc = func(string) time.Duration { return 25 * time.Millisecond }
	checks := []namedCheck{{"wp_bruteforce", func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		s := newDomlogStatsAt(scannerTestNow)
		s.beginScan(ctx, cfg)
		for i := range 12 {
			r := scannerRec("192.0.2.9", "/", 200)
			r.Domain = "site.example"
			r.UserAgent = "ClaudeBot/1.0 fake"
			s.scan(r, cfg, pendingVerifyClassifier{})
			r = scannerRec(gapIP, fmt.Sprintf("/%d", i), 404)
			r.Domain = "site.example"
			s.scan(r, cfg, pendingVerifyClassifier{})
		}
		<-ctx.Done()
		return s.finishScan(ctx, cfg)
	}}}
	got, _ := runParallel(cfg, nil, checks, "test", false)
	oneScanFinding(t, got, "check_timeout")
	oneScanFinding(t, got, "http_claimed_bot_unverified")
	oneScanFinding(t, got, "http_scanner_profile")
	oneScanFinding(t, got, "http_distributed_flood")
	if !previousScannerScan().at.Equal(scannerTestNow.Add(-5 * time.Minute)) {
		t.Fatal("timed out check did not leave its window open")
	}
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if n := len(findScannerFindings(st.FilterNew(got))); n != 1 {
		t.Fatalf("first scan alerts on %d scanner findings, want 1", n)
	}
	st.Update(got)
	got, _ = runParallel(cfg, nil, checks, "test", false)
	oneScanFinding(t, got, "http_scanner_profile")
	if n := len(findScannerFindings(st.FilterNew(got))); n != 0 {
		t.Fatalf("second scan alerts again on %d scanner findings", n)
	}
}

// One log that can never be read must not switch the look-back off.
func TestScannerLiveUnreadableLogKeepsLookback(t *testing.T) {
	cfg := liveScannerLog(t, time.Now().Add(-7*time.Minute))
	bad := filepath.Join(t.TempDir(), "bad.example_log")
	if err := os.WriteFile(bad, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	withMockOS(t, &mockOS{
		glob: func(string) ([]string, error) { return []string{bad}, nil },
		stat: os.Stat,
		open: func(name string) (*os.File, error) {
			if name == bad {
				return nil, os.ErrPermission
			}
			return os.Open(name)
		},
	})
	CheckWPBruteForce(context.Background(), cfg, nil)
	if previousScannerScan().at.IsZero() {
		t.Fatal("a scan with one unreadable log left no previous scan")
	}
	scannerScans.last.at = time.Now().Add(-10 * time.Minute)
	for i, want := range []int{1, 0} {
		if n := len(findScannerFindings(CheckWPBruteForce(context.Background(), cfg, nil))); n != want {
			t.Fatalf("scan %d: %d scanner findings, want %d", i, n, want)
		}
	}
}

func retryScannerStats(ctx context.Context, cfg *config.Config, now time.Time, ages ...time.Duration) *domlogStats {
	s := newDomlogStatsAt(now)
	s.beginScan(ctx, cfg)
	for _, age := range ages {
		scanProbes(s, cfg, nopBotClassifier{}, 12, age, "Mozilla/5.0")
	}
	return s
}

// The runner can give up while the check reads logs or builds findings.
func TestScannerLivePastDrainGrace(t *testing.T) {
	t.Run("reading", func(t *testing.T) { testScannerPastDrainGrace(t, false) })
	t.Run("emitting", func(t *testing.T) { testScannerPastDrainGrace(t, true) })
}

func testScannerPastDrainGrace(t *testing.T, duringEmit bool) {
	resetScannerScans(t)
	cfg := scannerCfg(12, 100, 12, nil)
	scannerScans.last.at = scannerTestNow.Add(-10 * time.Minute)
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		checks := []namedCheck{{"wp_bruteforce", func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
			s := retryScannerStats(ctx, cfg, scannerTestNow, 7*time.Minute)
			if duringEmit {
				s.now = func() time.Time {
					<-release
					return scannerTestNow
				}
			} else {
				<-release
			}
			return s.finishScan(ctx, cfg)
		}}}
		got, _ := runParallel(cfg, nil, checks, "test", false)
		close(release)
		synctest.Wait()
		oneScanFinding(t, got, "check_timeout")
		if len(findScannerFindings(got)) != 0 {
			t.Fatal("runner delivered an abandoned check")
		}
	})
	for i, want := range []int{1, 0} {
		s := retryScannerStats(context.Background(), cfg, scannerTestNow, 7*time.Minute)
		if got := findScannerFindings(s.finishScan(context.Background(), cfg)); len(got) != want {
			t.Fatalf("retry %d found %d bursts, want %d", i, len(got), want)
		}
	}
}

// A host whose scans have always timed out still looks back.
func TestScannerLiveTimeoutStartsLookback(t *testing.T) {
	resetScannerScans(t)
	cfg := scannerCfg(12, 100, 12, nil)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	retryScannerStats(ctx, cfg, scannerTestNow).finishScan(ctx, cfg)
	for _, age := range []time.Duration{time.Minute, -2 * time.Minute} {
		s := retryScannerStats(ctx, cfg, scannerTestNow.Add(10*time.Minute), age)
		if got := findScannerFindings(s.finishScan(ctx, cfg)); len(got) != 1 {
			t.Fatalf("burst %s before the first scan: %d findings, want 1", age, len(got))
		}
	}
}

func TestScannerLiveDiagnosticLeavesFirstWindowUnset(t *testing.T) {
	cfg := liveScannerLog(t, time.Now().Add(-7*time.Minute))
	ctx := context.WithValue(context.Background(), scanDryRunKey{}, true)
	CheckWPBruteForce(ctx, cfg, nil)
	if !previousScannerScan().at.IsZero() {
		t.Fatal("diagnostic scan started a live look-back")
	}
}

// The next scan can finish before the first timed-out reader returns.
func TestScannerLiveTimeoutStillReading(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := liveScannerLog(t, time.Now().Add(2*time.Minute))
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		opened, release := make(chan struct{}), make(chan struct{})
		withMockOS(t, &mockOS{glob: filepath.Glob, stat: os.Stat, open: func(path string) (*os.File, error) {
			if filepath.Base(path) == "access.log" && ctx.Err() == nil {
				close(opened)
				<-release
			}
			return os.Open(path)
		}})
		go CheckWPBruteForce(ctx, cfg, nil)
		<-opened
		time.Sleep(10 * time.Minute)
		got := CheckWPBruteForce(context.Background(), cfg, nil)
		close(release)
		synctest.Wait()
		if f := oneScanFinding(t, got, "http_scanner_profile"); f.SourceIP != gapIP {
			t.Fatalf("reported %q, want %q", f.SourceIP, gapIP)
		}
		if !previousScannerScan().at.Equal(time.Now()) {
			t.Fatal("late timeout displaced the completed scan")
		}
	})
}

func TestScannerLiveTimeoutWindowOverflow(t *testing.T) {
	cfg := liveScannerLog(t, time.Now())
	// This minute count wraps to a negative duration.
	cfg.Thresholds.HTTPFloodWindowMin = 1 << 28
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	CheckWPBruteForce(ctx, cfg, nil)
	if previousScannerScan().at.After(time.Now()) {
		t.Fatal("overflow moved the look-back into the future")
	}
}
