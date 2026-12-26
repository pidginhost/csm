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

// The scanner profile judges all traffic since the previous live scan: one
// rate window at a time, each with the same gates, so a longer gap between
// scans neither loosens the volume gate nor dilutes the error rate.

// scannerMaxLookback bounds how far back a late scan goes.
const scannerMaxLookback = 30 * time.Minute

// scannerScan is what a live scan leaves for the next one.
type scannerScan struct {
	// at is when the scan began.
	at time.Time
	// reported holds the newest request behind each address's finding. The
	// scan can read requests logged after it began.
	reported map[string]time.Time
}

var scannerScans struct {
	mu   sync.Mutex
	last scannerScan
}

func previousScannerScan() scannerScan {
	scannerScans.mu.Lock()
	defer scannerScans.mu.Unlock()
	return scannerScans.last
}

// earlierWindow returns the counters for a request of ip logged at at, before
// the scan's own window and after the previous scan; nil when that scan has
// already judged it.
func (s *domlogStats) earlierWindow(at time.Time, ip string, cfg *config.Config) *domlogStats {
	if at.IsZero() || s.previous.at.IsZero() {
		return nil
	}
	if _, _, _, enabled := s.scannerThresholds(cfg); !enabled {
		return nil
	}
	// A configured minute count can overflow a duration, even to zero.
	if int64(cfg.Thresholds.HTTPFloodWindowMin) > math.MaxInt64/int64(time.Minute) {
		return nil
	}
	age := s.scanTime.Sub(at)
	window := httpFloodWindow(cfg)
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

// scannerBatch holds the qualifying addresses of each window and their rollup
// inputs, until complete has checked them against other live scans.
type scannerBatch struct {
	at         time.Time
	incomplete bool
	windows    []scannerResult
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
			// the tier was running. A flood is independent of that report.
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

// complete returns what no other live scan has reported and makes this scan
// the previous one. A scan that failed to read a log keeps the look-back open
// for it, unless no scan has set one yet: a log that never reads must not
// leave every later scan without a look-back.
func (b *scannerBatch) complete(cfg *config.Config) []alert.Finding {
	scannerScans.mu.Lock()
	defer scannerScans.mu.Unlock()
	last := scannerScans.last

	// A scan can finish behind a newer one. Merge reports without rolling
	// back the scan time or mutating a snapshot still in use by another scan.
	if b.at.After(last.at) && (!b.incomplete || last.at.IsZero()) {
		last.at = b.at
	}
	cutoff := b.at.Add(-max(httpFloodWindow(cfg), scannerMaxLookback))
	reported := make(map[string]time.Time)
	for ip, at := range last.reported {
		if !at.Before(cutoff) {
			reported[ip] = at
		}
	}
	out := b.results(cfg, last.reported, reported)
	setDomlogClaims(out)
	scannerScans.last = scannerScan{at: last.at, reported: reported}
	return out
}

// finishScan emits the scan's findings. A diagnostic scan gets no response, and
// the runner may already have dropped a scan that ran past its deadline, so
// neither uses up the requests it read. The next scan can then find the same
// burst again; alerts are keyed by address, so that does not alert twice.
func (s *domlogStats) finishScan(ctx context.Context, cfg *config.Config) []alert.Finding {
	if dry, _ := ctx.Value(scanDryRunKey{}).(bool); dry || ctx.Err() != nil {
		return s.emit(cfg)
	}
	b := &scannerBatch{at: s.scanTime, incomplete: checkMarkedIncomplete(ctx, "wp_bruteforce")}
	out := s.emitScan(cfg, b)
	return append(out, b.complete(cfg)...)
}
