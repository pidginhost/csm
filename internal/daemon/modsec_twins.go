package daemon

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/modsec"
)

// Measured twins sit well under a tenth of a second apart, even under load.
const modsecTwinWindow = 250 * time.Millisecond

// LiteSpeed writes the native notice first, but concurrent requests and
// watcher poll boundaries can separate it from the Apache record. Only the
// watcher goroutine owns these pending notices.
type modsecNativeNotice struct {
	client, rule string
	line         string
	obs          alert.Observation
	received     time.Time
}

// holdModSecTwin holds a native notice or consumes one matching notice for
// an Apache record. The Apache record always goes through the normal handler.
func (w *LogWatcher) holdModSecTwin(line string, start int64, now time.Time, cfg *config.Config) bool {
	if len(w.modsecPending) == 0 && !strings.Contains(line, "[MODSEC]") {
		return false
	}
	msg, liteSpeed := modsec.ErrorLogMessage(line)
	native := isLiteSpeedTrigger(msg, liteSpeed)
	var client string
	switch {
	case native:
		client = modsec.LiteSpeedMatchClient(line)
	case len(w.modsecPending) > 0 && !liteSpeed && strings.HasPrefix(line, "[") &&
		(strings.HasPrefix(msg, "Warning.") || strings.HasPrefix(msg, "Access denied ")):
		client = modsec.ErrorLogClientIP(line)
		// A filtered Apache record cannot replace the original notice.
		if ignoreModSecClient(client, cfg) {
			return false
		}
	default:
		return false
	}
	if client == "" {
		return false
	}
	rule, ok := modsec.ErrorLogRule(line)
	if !ok {
		return false
	}
	if _, err := strconv.ParseUint(rule.ID, 10, 32); err != nil {
		return false
	}
	obs := w.observation(start, line, now)
	if obs.ObservedAt.IsZero() {
		return false
	}
	if native {
		// On a native-only stream, release the oldest notice before
		// accepting more. Ordinary findings must survive buffer pressure.
		const maxPending = 64
		if len(w.modsecPending) == maxPending {
			w.releaseModSecNotice()
		}
		w.modsecPending = append(w.modsecPending, modsecNativeNotice{client, rule.ID, line, obs, now})
		return true
	}

	// Log order and timestamp order can differ between the two writers.
	// Compare server times, never the time at which a backlog was read.
	for i, pending := range w.modsecPending {
		if client == pending.client && rule.ID == pending.rule && obs.Stream == pending.obs.Stream &&
			obs.ObservedAt.Sub(pending.obs.ObservedAt).Abs() <= modsecTwinWindow {
			w.modsecPending = slices.Delete(w.modsecPending, i, i+1)
			break
		}
	}
	return false
}

func (w *LogWatcher) releaseModSecNotice() {
	p := w.modsecPending[0]
	w.modsecPending = slices.Delete(w.modsecPending, 0, 1)
	if w.backlog != nil {
		// The following record can release a notice hours older than itself.
		defer replayClock.Store(replayClock.Swap(&p.received))
	}
	w.emitLineFindings(w.handler(p.line, w.currentCfg()), p.line, p.obs, p.received)
}

// Unpaired notices survive through the following poll so a pair split at
// EOF can still join. Rotation, drain and shutdown flush the whole queue.
func (w *LogWatcher) flushModSecNotices(before time.Time) {
	for len(w.modsecPending) > 0 && (before.IsZero() || w.modsecPending[0].received.Before(before)) {
		w.releaseModSecNotice()
	}
}
