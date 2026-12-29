package daemon

import (
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// Variables so that tests can stand in for the host.
var (
	respondToPreload  = checks.RespondToPreload
	preloadRemovalDue = checks.PreloadRemovalDue
	finishPreload     = checks.FinishPreloadCheck
	preloadRecheck    = 10 * time.Minute
)

// queuePreloadResponse hands a change of the preload file to its worker. It
// takes repeated findings too, because an entry that comes back is the same
// change again. The worker reads the file as it is by then, so one waiting
// finding stands for all later ones.
func (d *Daemon) queuePreloadResponse(cfg *config.Config, findings []alert.Finding, suppressions []state.SuppressionRule) {
	i := slices.IndexFunc(findings, checks.IsPreloadChange)
	if i < 0 {
		return
	}
	if !checks.PreloadRemovalEnabled(cfg) || d.store.IsSuppressed(findings[i], suppressions) {
		checks.AcceptPreloadEntries(d.store)
		return
	}
	select {
	case d.preloadChanges <- findings[i]:
	default:
	}
}

// preloadResponder starts the root worker outside the dispatcher, which must
// not wait for it.
func (d *Daemon) preloadResponder() {
	defer d.wg.Done()
	// A crash can have left a packaged entry off the list.
	d.finishPreloadCheck()
	recheck := time.NewTicker(preloadRecheck)
	defer recheck.Stop()
	for {
		select {
		case <-d.stopCh:
			return
		case f := <-d.preloadChanges:
			d.answerPreloadChange(f)
		case <-recheck.C:
			d.finishPreloadCheck()
			// An entry can stay after its finding was answered, and a finding
			// that is still open is not raised again.
			due, paused := preloadRemovalDue(d.scanContext(), d.currentCfg(), d.store)
			if paused != nil {
				d.enqueueScanAlerts([]alert.Finding{*paused}, "preload response")
			}
			if due {
				d.answerPreloadChange(checks.PreloadEntryFinding())
			}
		}
	}
}

func (d *Daemon) finishPreloadCheck() {
	d.enqueueScanAlerts(finishPreload(d.scanContext(), d.currentCfg(), d.store), "preload check")
}

func (d *Daemon) answerPreloadChange(f alert.Finding) {
	rules, err := d.store.SuppressionsForResponse()
	cfg := d.currentCfg()
	if err != nil {
		if checks.PreloadRemovalEnabled(cfg) {
			if paused := checks.SuppressionsPause(checks.ResponseConfig(cfg, d.store), err, nil); paused != nil {
				d.enqueueScanAlerts([]alert.Finding{*paused}, "preload response")
			}
		}
		return
	}
	if !checks.PreloadRemovalEnabled(cfg) || d.store.IsSuppressed(f, rules) {
		checks.AcceptPreloadEntries(d.store)
		return
	}
	d.enqueueScanAlerts(respondToPreload(d.scanContext(), cfg, d.store, f), "preload response")
}
