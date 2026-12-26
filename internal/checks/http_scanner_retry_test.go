package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

func retryScannerStats(cfg *config.Config, now time.Time, ages ...time.Duration) *domlogStats {
	s := newDomlogStatsAt(now)
	s.previous = previousScannerScan()
	for _, age := range ages {
		scanProbes(s, cfg, nopBotClassifier{}, 12, age, "Mozilla/5.0")
	}
	return s
}

// A check can finish reading a log after the runner has given up on it.
func TestScannerLivePastDrainGrace(t *testing.T) {
	resetScannerScans(t)
	cfg := scannerCfg(12, 100, 12, nil)
	scannerScans.last.at = scannerTestNow.Add(-10 * time.Minute)
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		checks := []namedCheck{{"wp_bruteforce", func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
			s := retryScannerStats(cfg, scannerTestNow, 7*time.Minute)
			<-release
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
		s := retryScannerStats(cfg, scannerTestNow, 7*time.Minute)
		if got := findScannerFindings(s.finishScan(context.Background(), cfg)); len(got) != want {
			t.Fatalf("retry %d found %d bursts, want %d", i, len(got), want)
		}
	}
}

func partialScannerContext(timeout bool) (context.Context, context.CancelFunc) {
	if timeout {
		return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	}
	ctx, _ := withIncompleteCheckCollector(context.Background())
	markCheckIncomplete(ctx, "wp_bruteforce")
	return ctx, func() {}
}

func TestScannerLiveFirstPartialWindow(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		for _, age := range []time.Duration{time.Minute, -2 * time.Minute} {
			t.Run(fmt.Sprintf("timeout=%t/age=%s", timeout, age), func(t *testing.T) {
				resetScannerScans(t)
				cfg := scannerCfg(12, 100, 12, nil)
				ctx, cancel := partialScannerContext(timeout)
				defer cancel()
				retryScannerStats(cfg, scannerTestNow).finishScan(ctx, cfg)
				// The first log was unreadable. On the next pass the burst
				// has left the current window, and another log still fails.
				for i, want := range []int{1, 0} {
					s := retryScannerStats(cfg, scannerTestNow.Add(10*time.Minute), age)
					if got := findScannerFindings(s.finishScan(ctx, cfg)); len(got) != want {
						t.Fatalf("retry %d found %d bursts, want %d", i, len(got), want)
					}
				}
			})
		}
	}
}

// A partial scan can read the newest burst first. A different log holds
// a separate burst by the same address in an earlier rate window.
func TestScannerLivePartialBurstBeforeReport(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		t.Run(fmt.Sprintf("timeout=%t", timeout), func(t *testing.T) {
			resetScannerScans(t)
			cfg := scannerCfg(12, 100, 12, nil)
			scannerScans.last.at = scannerTestNow.Add(-15 * time.Minute)
			ctx, cancel := partialScannerContext(timeout)
			defer cancel()
			for i, ages := range [][]time.Duration{
				{time.Minute},
				{time.Minute, 7 * time.Minute},
				{time.Minute, 7 * time.Minute, 12 * time.Minute},
			} {
				s := retryScannerStats(cfg, scannerTestNow, ages...)
				got := oneScanFinding(t, s.finishScan(ctx, cfg), "http_scanner_profile")
				if !strings.Contains(got.Details, "/probe-"+ages[i].String()+"-0") {
					t.Fatalf("retry %d reported wrong burst: %s", i, got.Details)
				}
			}
			s := retryScannerStats(cfg, scannerTestNow, time.Minute, 7*time.Minute, 12*time.Minute)
			if got := findScannerFindings(s.finishScan(context.Background(), cfg)); len(got) != 0 {
				t.Fatalf("successful retry repeated %d reports", len(got))
			}
		})
	}
}

func TestScannerLiveLeasedLogRetry(t *testing.T) {
	now := time.Now()
	cfg := liveScannerLog(t, now.Add(-time.Hour))
	scannerScans.last.at = now.Add(-10 * time.Minute)
	path := filepath.Join(t.TempDir(), "retry.example_log")
	var log strings.Builder
	for i := range 12 {
		fmt.Fprintf(&log, "%s - - [%s] \"GET /%d HTTP/1.1\" 404 100 \"-\" \"Mozilla/5.0\"\n", gapIP, now.Add(-7*time.Minute).UTC().Format("02/Jan/2006:15:04:05 -0700"), i)
	}
	if err := os.WriteFile(path, []byte(log.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	leased := true
	withMockOS(t, &mockOS{
		glob: func(string) ([]string, error) { return []string{path}, nil },
		stat: os.Stat,
		open: func(name string) (*os.File, error) {
			if leased && name == path {
				return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EAGAIN}
			}
			return os.Open(name)
		},
	})
	for i, want := range []int{0, 1, 0} {
		got := CheckWPBruteForce(context.Background(), cfg, nil)
		if n := len(findScannerFindings(got)); n != want {
			t.Fatalf("scan %d returned %d scanner findings, want %d", i, n, want)
		}
		leased = false
	}
}

// Both scans count the same probes. The slower scan also sees one extra
// request on either side, neither of which qualifies on its own.
func TestScannerLiveCompetingPartialSpan(t *testing.T) {
	resetScannerScans(t)
	cfg := scannerCfg(12, 100, 12, nil)
	partial := retryScannerStats(cfg, scannerTestNow, time.Minute)
	full := retryScannerStats(cfg, scannerTestNow, time.Minute)
	for _, age := range []time.Duration{2 * time.Minute, time.Second} {
		scanProbes(full, cfg, nopBotClassifier{}, 1, age, "Mozilla/5.0")
	}
	ctx, cancel := partialScannerContext(true)
	defer cancel()
	oneScanFinding(t, partial.finishScan(ctx, cfg), "http_scanner_profile")
	if got := findScannerFindings(full.finishScan(context.Background(), cfg)); len(got) != 0 {
		t.Fatalf("competing scan repeated %d bursts", len(got))
	}
}

// An earlier complete scan can return after a later partial one. It
// cannot claim to have checked requests that had not arrived yet.
func TestScannerLivePartialAheadOfCompletedScan(t *testing.T) {
	resetScannerScans(t)
	cfg := scannerCfg(12, 100, 12, nil)
	scannerScans.last.at = scannerTestNow.Add(-20 * time.Minute)
	older := retryScannerStats(cfg, scannerTestNow.Add(-10*time.Minute))
	partial := retryScannerStats(cfg, scannerTestNow, time.Minute)
	ctx, cancel := partialScannerContext(true)
	defer cancel()
	oneScanFinding(t, partial.finishScan(ctx, cfg), "http_scanner_profile")
	older.finishScan(context.Background(), cfg)
	retry := retryScannerStats(cfg, scannerTestNow, time.Minute, 7*time.Minute)
	got := oneScanFinding(t, retry.finishScan(context.Background(), cfg), "http_scanner_profile")
	if !strings.Contains(got.Details, "/probe-7m0s-0") {
		t.Fatalf("retry reported wrong burst: %s", got.Details)
	}
}
