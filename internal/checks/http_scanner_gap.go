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

type scannerDeliveryKey struct{}

// Keep only qualifying addresses and their rollup inputs until the runner
// accepts the tier. It can discard the tier after this check returns.
type scannerDelivery struct {
	at         time.Time
	incomplete bool
	windows    []scannerResult
}

func (d *scannerDelivery) prepare(s *domlogStats, cfg *config.Config, prior []alert.Finding) {
	current := scannerResult{sources: s.distributedSources(cfg, prior)}
	current.collect(s, cfg)
	if fresh := s.scannerWindows[0]; fresh != nil {
		fresh.seenDirect = s.seenDirect
		current.collect(fresh, cfg)
	}
	d.windows = append(d.windows, current)
	for _, n := range slices.Sorted(maps.Keys(s.scannerWindows)) {
		if n == 0 {
			continue
		}
		w := s.scannerWindows[n]
		w.seenDirect = s.seenDirect
		result := scannerResult{sources: w.distributedSources(cfg, nil)}
		result.collect(w, cfg)
		d.windows = append(d.windows, result)
	}
}

func (w *scannerResult) collect(s *domlogStats, cfg *config.Config) {
	w.candidates = append(w.candidates, s.emitScannerProfile(cfg)...)
	w.candidates = append(w.candidates, s.emitClaimedBotUnverified(cfg)...)
}

// Deduplicate the alerts only after counting each window's own sources.
// A repeated address may be decisive for an earlier site's rollup.
func (d *scannerDelivery) results(cfg *config.Config, prior, reported map[string]time.Time) []alert.Finding {
	seen := make(map[string]bool)
	sites := make(map[string]bool)
	var out []alert.Finding
	for _, w := range d.windows {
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

// The runner keeps partial findings on a check deadline. Return the
// independent flood results without claiming a scanner window.
func (d *scannerDelivery) partial(cfg *config.Config) []alert.Finding {
	if d == nil || len(d.windows) == 0 {
		return nil
	}
	d.windows = d.windows[:1]
	current := &d.windows[0]
	current.candidates = slices.DeleteFunc(current.candidates, func(c scannerCandidate) bool { return !c.flood })
	out := d.results(cfg, nil, nil)
	setDomlogClaims(out)
	return out
}

func (d *scannerDelivery) complete(cfg *config.Config) []alert.Finding {
	if d == nil || d.at.IsZero() {
		return nil
	}
	scannerScans.mu.Lock()
	defer scannerScans.mu.Unlock()
	last := scannerScans.last

	// A scan can finish behind a newer one. Merge reports without rolling
	// back the scan time or mutating a snapshot still in use by another scan.
	if !d.incomplete && d.at.After(last.at) {
		last.at = d.at
	}
	cutoff := d.at.Add(-max(httpFloodWindow(cfg), scannerMaxLookback))
	reported := make(map[string]time.Time)
	for ip, at := range last.reported {
		if !at.Before(cutoff) {
			reported[ip] = at
		}
	}
	out := d.results(cfg, last.reported, reported)
	setDomlogClaims(out)
	scannerScans.last = scannerScan{at: last.at, reported: reported}
	return out
}

func (s *domlogStats) finishScan(ctx context.Context, cfg *config.Config) []alert.Finding {
	if dry, _ := ctx.Value(scanDryRunKey{}).(bool); dry {
		return s.emit(cfg)
	}
	pending, _ := ctx.Value(scannerDeliveryKey{}).(*scannerDelivery)
	d := pending
	if d == nil {
		d = &scannerDelivery{}
	}
	// Keep the gap open for unread logs, but remember any reports from
	// readable logs so retrying the gap does not repeat those findings.
	d.at = s.scanTime
	d.incomplete = checkMarkedIncomplete(ctx, "wp_bruteforce")
	out := s.emitScan(cfg, d)
	if pending != nil || ctx.Err() != nil {
		return out
	}
	return append(out, d.complete(cfg)...)
}
