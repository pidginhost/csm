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
	// at is the start of the last scan that finished within its budget.
	// Until the first complete read, retryFrom includes the first window.
	at        time.Time
	retryFrom time.Time
	// A complete read covers everything through the newest reported request.
	// A partial read can miss an older burst by the very same address.
	reported map[string]time.Time
	partial  map[string][]scannerSpan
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

func (s scannerScan) hasReport(ip string) bool {
	return !s.reported[ip].IsZero() || len(s.partial[ip]) != 0
}

func (s scannerScan) covered(ip string, at time.Time) bool {
	if !at.After(s.reported[ip]) {
		return true
	}
	for _, span := range s.partial[ip] {
		if !at.Before(span.first) && !at.After(span.last) {
			return true
		}
	}
	return false
}

// earlierWindow returns the counters for a request of ip logged at at, before
// the scan's own window and after the previous scan; nil when that scan has
// already judged it.
func (s *domlogStats) earlierWindow(at time.Time, ip string, cfg *config.Config) *domlogStats {
	since := s.previous.at
	if retry := s.previous.retryFrom; since.IsZero() || !retry.IsZero() && retry.Before(since) {
		since = retry
	}
	if at.IsZero() || since.IsZero() {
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
	if age <= window || age > scannerMaxLookback || at.Before(since.Truncate(time.Second)) ||
		s.previous.covered(ip, at) {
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

type scannerBatchKey struct{}

// scannerBatch holds the qualifying addresses of each window and their rollup
// inputs, until complete has checked them against other live scans.
type scannerBatch struct {
	at         time.Time
	incomplete bool
	timedOut   bool
	filtered   map[string][]scannerSpan
	windows    []scannerResult
}

func (b *scannerBatch) prepare(s *domlogStats, cfg *config.Config, prior []alert.Finding) {
	b.filtered = s.previous.partial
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

// Only reports added since the read began can overlap counted requests.
// Older partial spans were already excluded from the counters.
func (b *scannerBatch) overlaps(prior scannerScan, ip string, span scannerSpan) bool {
	if !span.first.After(prior.reported[ip]) {
		return true
	}
	for _, prev := range prior.partial[ip] {
		if !span.last.Before(prev.first) && !span.first.After(prev.last) && !slices.Contains(b.filtered[ip], prev) {
			return true
		}
	}
	return false
}

func (b *scannerBatch) partialRead() bool {
	return b.incomplete || b.timedOut
}

// Deduplicate the alerts only after counting each window's own sources.
// A repeated address may be decisive for an earlier site's rollup.
func (b *scannerBatch) results(cfg *config.Config, prior scannerScan, next *scannerScan) []alert.Finding {
	seen := make(map[string]bool)
	sites := make(map[string]bool)
	var out []alert.Finding
	for _, w := range b.windows {
		for _, c := range w.candidates {
			ip := c.finding.SourceIP
			// A competing live scan may have reported this burst while
			// the tier was running. A flood is independent of that report.
			if b.overlaps(prior, ip, c.span) {
				if !c.flood {
					continue
				}
			} else if next != nil {
				if b.partialRead() {
					next.partial[ip] = append(next.partial[ip], c.span)
				} else if c.span.last.After(next.reported[ip]) {
					next.reported[ip] = c.span.last
				}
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

// complete commits only batches whose findings the caller will deliver.
func (b *scannerBatch) complete(cfg *config.Config) []alert.Finding {
	if b == nil || b.at.IsZero() {
		return nil
	}
	scannerScans.mu.Lock()
	defer scannerScans.mu.Unlock()
	last := scannerScans.last
	next := scannerScan{
		at:        last.at,
		retryFrom: last.retryFrom,
		reported:  make(map[string]time.Time),
		partial:   make(map[string][]scannerSpan),
	}

	// Until a scan succeeds, retry even the part of the first window
	// before startup. Later failures must never move the boundary forward.
	window := httpFloodWindow(cfg)
	if b.partialRead() {
		if last.at.IsZero() || !last.retryFrom.IsZero() {
			if start := b.at.Add(-window); next.retryFrom.IsZero() || start.Before(next.retryFrom) {
				next.retryFrom = start
			}
			if !b.timedOut && next.at.IsZero() {
				next.at = b.at
			}
		}
	} else if b.at.After(last.at) || !last.retryFrom.IsZero() {
		next.at = b.at
		next.retryFrom = time.Time{}
	}

	// A concurrent scan may still be reading either map and its slices.
	cutoff := b.at.Add(-max(window, scannerMaxLookback))
	for ip, at := range last.reported {
		if !at.Before(cutoff) {
			next.reported[ip] = at
		}
	}
	// A complete read can finish behind a newer partial read. Its coverage
	// does not extend through the newer scan's last reported request.
	for ip, spans := range last.partial {
		for _, span := range spans {
			if !span.last.Before(cutoff) && span.last.After(next.reported[ip]) {
				next.partial[ip] = append(next.partial[ip], span)
			}
		}
	}
	out := b.results(cfg, last, &next)
	setDomlogClaims(out)
	scannerScans.last = next
	return out
}

func (s *domlogStats) finishScan(ctx context.Context, cfg *config.Config) []alert.Finding {
	if dry, _ := ctx.Value(scanDryRunKey{}).(bool); dry {
		return s.emit(cfg)
	}
	// The check may outlive the runner's deadline drain. Only the runner
	// knows whether it received the batch, including partial findings.
	pending, _ := ctx.Value(scannerBatchKey{}).(*scannerBatch)
	b := pending
	if b == nil {
		b = &scannerBatch{}
	}
	b.at = s.scanTime
	b.incomplete = s.leasedLog || checkMarkedIncomplete(ctx, "wp_bruteforce")
	out := s.emitScan(cfg, b)
	if pending != nil {
		return out
	}
	b.timedOut = ctx.Err() != nil
	return append(out, b.complete(cfg)...)
}
