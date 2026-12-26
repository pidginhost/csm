package checks

import (
	"context"
	"maps"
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

// rememberScannerScan makes the scan begun at at the previous one. The runner
// drops a cancelled scan's findings and a diagnostic scan gets no response,
// so neither may use up the requests it read.
func rememberScannerScan(ctx context.Context, at time.Time, findings []alert.Finding) {
	if ctx.Err() != nil {
		return
	}
	if dryRun, _ := ctx.Value(scanDryRunKey{}).(bool); dryRun {
		return
	}
	scan := scannerScan{at: at, reported: make(map[string]time.Time)}
	for _, f := range findings {
		if isScannerFinding(f) && f.Observation.ObservedAt.After(scan.reported[f.SourceIP]) {
			scan.reported[f.SourceIP] = f.Observation.ObservedAt
		}
	}
	scannerScans.mu.Lock()
	defer scannerScans.mu.Unlock()
	if at.After(scannerScans.last.at) {
		scannerScans.last = scan
	}
}

func isScannerFinding(f alert.Finding) bool {
	return f.Check == "http_scanner_profile" || f.Check == "http_claimed_bot_unverified"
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
	age := s.scanTime.Sub(at)
	window := httpFloodWindow(cfg)
	// Logs keep whole seconds.
	if age <= window || age > scannerMaxLookback || at.Before(s.previous.at.Truncate(time.Second)) ||
		!at.After(s.previous.reported[ip]) {
		return nil
	}
	n := int((age - 1) / window)
	w := s.earlier[n]
	if w == nil {
		w = newDomlogStatsWithClock(s.now)
		w.scannerOnly = true
		if s.earlier == nil {
			s.earlier = make(map[int]*domlogStats)
		}
		s.earlier[n] = w
	}
	return w
}

// emitEarlierScanners reports the scanners of the earlier windows, newest
// window first, one finding per address across the whole scan.
func (s *domlogStats) emitEarlierScanners(cfg *config.Config, prior []alert.Finding) []alert.Finding {
	reported := make(map[string]bool)
	for _, f := range prior {
		if isScannerFinding(f) {
			reported[f.SourceIP] = true
		}
	}
	var out []alert.Finding
	for _, n := range slices.Sorted(maps.Keys(s.earlier)) {
		w := s.earlier[n]
		w.seenDirect = s.seenDirect
		for _, f := range append(w.emitScannerProfile(cfg), w.emitClaimedBotUnverified(cfg)...) {
			if reported[f.SourceIP] {
				continue
			}
			reported[f.SourceIP] = true
			for domain := range w.abuseDomains[f.Check][f.SourceIP] {
				s.recordAbuseDomain(f.Check, f.SourceIP, domain)
			}
			out = append(out, f)
		}
	}
	return out
}
