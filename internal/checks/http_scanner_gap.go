package checks

import (
	"context"
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// The scanner profile groups available log lines into rate windows counted
// back from scan start. A longer gap between scans does not change the gates.

// scannerMaxLookback bounds how far back a late scan goes.
const scannerMaxLookback = 30 * time.Minute

// scannerScan is what a live scan leaves for the next one.
type scannerScan struct {
	// at is the start of the last complete read. The first live scan
	// opens the look-back at the start of its rate window.
	at time.Time
	// reported holds the newest request behind each address's finding. The
	// scan can read requests logged after it began.
	reported map[string]time.Time
}

var scannerScans struct {
	mu   sync.Mutex
	last scannerScan
}

func (s *domlogStats) beginScan(ctx context.Context, cfg *config.Config) {
	dry, _ := ctx.Value(scanDryRunKey{}).(bool)
	scannerScans.mu.Lock()
	defer scannerScans.mu.Unlock()
	s.previous = scannerScans.last
	if !dry && s.previous.at.IsZero() {
		// A timed-out reader may still be blocked when the next scan starts.
		scannerScans.last.at = s.scanTime.Add(-scannerRateWindow(cfg))
	}
}

func scannerRateWindow(cfg *config.Config) time.Duration {
	// An overflowing minute count can wrap to zero or move the look-back
	// into the future even after the operator corrects the setting.
	if int64(cfg.Thresholds.HTTPFloodWindowMin) > math.MaxInt64/int64(time.Minute) {
		return 0
	}
	return httpFloodWindow(cfg)
}

// earlierWindow returns counters for a request inside the look-back and
// newer than the last report for this address, or nil if it does not qualify.
func (s *domlogStats) earlierWindow(at time.Time, ip string, cfg *config.Config) *domlogStats {
	if at.IsZero() || s.previous.at.IsZero() {
		return nil
	}
	if _, _, _, enabled := s.scannerThresholds(cfg); !enabled {
		return nil
	}
	window := scannerRateWindow(cfg)
	if window == 0 {
		return nil
	}
	age := s.scanTime.Sub(at)
	// Logs keep whole seconds.
	if age <= window || age > scannerMaxLookback || at.Before(s.previous.at.Truncate(time.Second)) ||
		!at.After(s.previous.reported[ip]) {
		return nil
	}
	return s.scannerWindow(int((age - 1) / window))
}

func (s *domlogStats) scannerWindow(n int) *domlogStats {
	w := s.scannerWindows[n]
	if w == nil {
		w = newDomlogStatsWithClock(s.now)
		w.scannerOnly = true
		if s.scannerWindows == nil {
			s.scannerWindows = make(map[int]*domlogStats)
		}
		s.scannerWindows[n] = w
	}
	return w
}

// The admission observation names one eligible error or pending bot record.
// The burst includes the whole denominator, even lines without a stable
// cursor and lines newer than the observation clock permits.
type scannerSpan struct{ first, last time.Time }

func (s *domlogStats) trackScannerTime(ip string, at time.Time) {
	if s.scannerTimes == nil {
		s.scannerTimes = make(map[string]scannerSpan)
	}
	span := s.scannerTimes[ip]
	if span.first.IsZero() || at.Before(span.first) {
		span.first = at
	}
	if at.After(span.last) {
		span.last = at
	}
	s.scannerTimes[ip] = span
}

type scannerCandidate struct {
	finding alert.Finding
	span    scannerSpan
	domains map[string]struct{}
	flood   bool
}

type scannerResult struct {
	sources    domainSources
	candidates []scannerCandidate
}

// scannerBatch holds each window's candidates and rollup inputs until
// finishScan can check them against other live scans.
type scannerBatch struct {
	windows []scannerResult
}

func (b *scannerBatch) prepare(s *domlogStats, cfg *config.Config, prior []alert.Finding) {
	current := scannerResult{sources: s.distributedSources(cfg, prior)}
	current.collect(s, cfg)
	if fresh := s.scannerWindows[0]; fresh != nil {
		fresh.seenDirect = s.seenDirect
		current.collect(fresh, cfg)
	}
	b.windows = append(b.windows, current)
	for _, n := range slices.Sorted(maps.Keys(s.scannerWindows)) {
		if n == 0 {
			continue
		}
		w := s.scannerWindows[n]
		w.seenDirect = s.seenDirect
		result := scannerResult{sources: w.distributedSources(cfg, nil)}
		result.collect(w, cfg)
		b.windows = append(b.windows, result)
	}
}

func (w *scannerResult) collect(s *domlogStats, cfg *config.Config) {
	w.candidates = append(w.candidates, s.emitScannerProfile(cfg)...)
	w.candidates = append(w.candidates, s.emitClaimedBotUnverified(cfg)...)
}

// Deduplicate the alerts only after counting each window's own sources.
// A repeated address may be decisive for an earlier site's rollup.
func (b *scannerBatch) results(cfg *config.Config, prior, reported map[string]time.Time) []alert.Finding {
	seen := make(map[string]bool)
	sites := make(map[string]bool)
	var out []alert.Finding
	for _, w := range b.windows {
		for _, c := range w.candidates {
			ip := c.finding.SourceIP
			// A competing live scan may have reported this burst while
			// we were reading logs. A flood is independent of that report.
			if c.span.first.After(prior[ip]) {
				if reported != nil && c.span.last.After(reported[ip]) {
					reported[ip] = c.span.last
				}
			} else if !c.flood {
				continue
			}
			if w.sources != nil {
				w.sources.add(ip, c.domains)
			}
			if !seen[ip] {
				seen[ip] = true
				out = append(out, c.finding)
			}
		}
		for _, f := range distributedFindings(cfg, w.sources) {
			if !sites[f.Domain] {
				sites[f.Domain] = true
				out = append(out, f)
			}
		}
	}
	return out
}

// finishScan emits the scan's findings. Diagnostic and timed-out scans do not
// consume requests: the runner may have stopped waiting for a timed-out check.
func (s *domlogStats) finishScan(ctx context.Context, cfg *config.Config) []alert.Finding {
	if dry, _ := ctx.Value(scanDryRunKey{}).(bool); dry {
		return s.emit(cfg)
	}
	var b scannerBatch
	out := s.emitScan(cfg, &b)
	incomplete := checkMarkedIncomplete(ctx, "wp_bruteforce")

	scannerScans.mu.Lock()
	defer scannerScans.mu.Unlock()
	last := scannerScans.last

	// The first read establishes a starting point even with unreadable
	// logs. Later incomplete reads keep that look-back open.
	if s.scanTime.After(last.at) && (!incomplete || s.previous.at.IsZero()) {
		last.at = s.scanTime
	}
	// Other scans may still be reading the old map.
	cutoff := s.scanTime.Add(-max(scannerRateWindow(cfg), scannerMaxLookback))
	reported := make(map[string]time.Time)
	for ip, at := range last.reported {
		if !at.Before(cutoff) {
			reported[ip] = at
		}
	}
	results := b.results(cfg, last.reported, reported)
	setDomlogClaims(results)
	out = append(out, results...)

	// Check this last: building findings can exhaust the budget too.
	if ctx.Err() != nil {
		return out
	}
	next := scannerScan{at: last.at, reported: reported}
	if claims, _ := ctx.Value(checkClaimsKey{}).(*checkClaims); claims != nil {
		// A later cancellation can still discard this whole scan.
		claims.onDelivery = append(claims.onDelivery, func() {
			scannerScans.mu.Lock()
			defer scannerScans.mu.Unlock()
			// Other checks may have finished while the runner waited.
			current := scannerScans.last
			if current.at.After(next.at) {
				next.at = current.at
			}
			for ip, at := range current.reported {
				if !at.Before(cutoff) && at.After(next.reported[ip]) {
					next.reported[ip] = at
				}
			}
			scannerScans.last = next
		})
	} else {
		scannerScans.last = next
	}
	return out
}
