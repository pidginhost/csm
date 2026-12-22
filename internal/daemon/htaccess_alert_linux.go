package daemon

import (
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
)

type htaccessAlert struct {
	queued     time.Time
	removal    uint64
	latest     *alert.Finding
	scanned    os.FileInfo
	unverified bool
}

type htaccessAlerts struct {
	mu    sync.Mutex
	byKey map[string]*htaccessAlert
}

// Keep just the latest observation while the alert waits for dispatch.
// Otherwise a second write could invalidate the first snapshot and remain
// uncleaned for the entire cooldown.
func (fm *FileMonitor) queueHtaccessFinding(f alert.Finding, removal uint64, scanned os.FileInfo) {
	a := &fm.htaccessAlerts
	a.mu.Lock()
	defer a.mu.Unlock()
	key := f.Check + ":" + f.FilePath
	if prev := a.byKey[key]; prev != nil {
		// A displaced descriptor can report a problem but cannot authorize
		// cleanup. Once dispatched it must still admit the first live report.
		liveAfterDisplacement := prev.unverified && f.ContentSHA256 != ""
		if !liveAfterDisplacement && prev.removal == removal && f.Timestamp.Sub(prev.queued) < alertDedupTTL {
			if prev.latest != nil && f.ContentSHA256 != "" && (prev.latest.ContentSHA256 == "" || f.Timestamp.After(prev.latest.Timestamp)) {
				prev.latest = &f
				prev.scanned = scanned
			}
			return
		}
		if !liveAfterDisplacement && f.Timestamp.Before(prev.queued) {
			return
		}
	}
	if !alert.TryEnqueue(fm.alertCh, f) {
		atomic.AddInt64(&fm.droppedAlerts, 1)
		return
	}
	if a.byKey == nil {
		a.byKey = make(map[string]*htaccessAlert)
	}
	entry := &htaccessAlert{queued: f.Timestamp, removal: removal}
	if strings.HasPrefix(f.Check, "htaccess_") {
		entry.latest = &f
		entry.scanned = scanned
	}
	a.byKey[key] = entry
}

func (fm *FileMonitor) coalesceHtaccess(findings []alert.Finding) []alert.Finding {
	a := &fm.htaccessAlerts
	var updated []alert.Finding
	for i, f := range findings {
		if !strings.HasPrefix(f.Check, "htaccess_") {
			continue
		}
		a.mu.Lock()
		entry := a.byKey[f.Check+":"+f.FilePath]
		if entry == nil || entry.latest == nil || !entry.queued.Equal(f.Timestamp) {
			a.mu.Unlock()
			continue
		}
		a.mu.Unlock()
		// A second write may already be on disk while its analyzer is
		// still running. Keep filesystem I/O outside the queue lock.
		current, _ := os.Lstat(f.FilePath)
		a.mu.Lock()
		latest := entry.latest
		if latest != nil {
			entry.unverified = latest.ContentSHA256 == "" || !checks.SameFileVersion(entry.scanned, current)
			entry.latest, entry.scanned = nil, nil
		}
		a.mu.Unlock()
		if latest != nil && !latest.Timestamp.Equal(f.Timestamp) {
			// Leave the original queue tickets intact for FinishQueued.
			if updated == nil {
				updated = slices.Clone(findings)
			}
			updated[i] = *latest
		}
	}
	if updated != nil {
		return updated
	}
	return findings
}

func (a *htaccessAlerts) evict(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	maps.DeleteFunc(a.byKey, func(_ string, entry *htaccessAlert) bool {
		return now.Sub(entry.queued) > alertDedupTTL
	})
}
