package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
)

var escalateRealtimePHP = checks.EscalateRealtimePHP

// Alert deduplication can discard the finding that already acted. A rule
// match on different bytes at the same path still needs its own judgement.
func preserveEscalationResponseProvenance(findings []alert.Finding) {
	type snapshot struct{ path, digest string }
	evaluated := make(map[string]bool)
	rules := make(map[snapshot]bool)
	for _, f := range findings {
		if f.AutoFileResponseEvaluated && f.FilePath != "" {
			path := filepath.Clean(f.FilePath)
			evaluated[path] = true
			if f.Check == "signature_match_realtime" || f.Check == "yara_match_realtime" {
				rules[snapshot{path, f.ContentSHA256}] = true
			}
		}
	}
	for i, f := range findings {
		if f.FilePath == "" || f.AutoFileResponseEvaluated {
			continue
		}
		switch {
		case f.FileResponseIdentity != "":
			findings[i].AutoFileResponseEvaluated = evaluated[filepath.Clean(f.FilePath)]
		case f.Check == "signature_match_realtime" || f.Check == "yara_match_realtime":
			findings[i].AutoFileResponseEvaluated = rules[snapshot{filepath.Clean(f.FilePath), f.ContentSHA256}]
		}
	}
}

// The queue has the same bound as alert intake. A single worker keeps slow
// regular-file reads out of dispatch without spawning unbounded readers.
func (d *Daemon) queuePHPEscalations(findings []alert.Finding) {
	for _, f := range findings {
		select {
		case <-d.stopCh:
			return
		default:
		}
		select {
		case d.phpEscalations <- f:
		default:
			atomic.AddInt64(&d.droppedAlerts, 1)
			fmt.Fprintf(os.Stderr, "[%s] PHP escalation queue full; original alert retained\n", ts())
		}
	}
}

func (d *Daemon) phpEscalationWorker() {
	defer d.wg.Done()
	for {
		select {
		case <-d.stopCh:
			return
		case f := <-d.phpEscalations:
			select {
			case <-d.stopCh:
				return
			default:
			}
			if d.store.IsSuppressed(f, d.store.LoadSuppressions()) {
				continue
			}
			findings := escalateRealtimePHP(d.currentCfg(), []alert.Finding{f})
			// Returning through intake gives results normal timestamps, state
			// deduplication, history, suppression and incident correlation.
			d.enqueueScanAlerts(findings, "PHP escalation")
		}
	}
}
