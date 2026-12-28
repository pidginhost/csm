//go:build linux

package daemon

import (
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
)

// The analyzer already saw the later bytes. Keep its finding, including the
// writer and any inline response decision, never the descriptor or a callback
// that could run remediation a second time.
type mutedFile struct {
	finding alert.Finding
	version os.FileInfo
	paths   []string
	due     time.Time
}

// One timer for the monitor. Replacing a finding does not extend the cooldown.
type mutedFiles struct {
	mu      sync.Mutex
	pending map[string]*mutedFile
	timer   *time.Timer
	next    time.Time
}

func (m *mutedFiles) wake() <-chan time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.timer == nil {
		m.timer = time.NewTimer(time.Until(m.next))
		if m.next.IsZero() {
			m.timer.Stop()
		}
	}
	return m.timer.C
}

func (m *mutedFiles) schedule(due time.Time) {
	if m.next.IsZero() || due.Before(m.next) {
		m.next = due
		if m.timer != nil {
			m.timer.Reset(time.Until(due))
		}
	}
}

func (m *mutedFiles) due(now time.Time) map[string]*mutedFile {
	m.mu.Lock()
	defer m.mu.Unlock()
	ready := make(map[string]*mutedFile)
	m.next = time.Time{}
	for key, item := range m.pending {
		if now.Before(item.due) {
			m.schedule(item.due)
			continue
		}
		// Keep the slot until delivery. A later directory cooldown can
		// still be holding this rewrite even after the path is free.
		ready[key] = item
	}
	return ready
}

func (m *mutedFiles) waiting(key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pending[key] != nil
}

func (m *mutedFiles) finish(key string, item *mutedFile) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending[key] == item {
		delete(m.pending, key)
	}
}

func (m *mutedFiles) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.timer != nil {
		m.timer.Stop()
	}
	m.pending = nil
}

// A digest distinguishes equal-sized writes on a coarse file clock. Check
// it on delivery, and before one such snapshot can displace another.
func (item *mutedFile) current(checkDigest bool) bool {
	info, err := os.Lstat(item.finding.FilePath)
	if err != nil || !checks.SameFileVersion(item.version, info) {
		return false
	}
	return !checkDigest || item.finding.ContentSHA256 == "" || checks.FileContentSHA256(item.finding.FilePath) == item.finding.ContentSHA256
}

func (fm *FileMonitor) rememberMuted(key string, item *mutedFile) {
	m := &fm.muted
	m.mu.Lock()
	defer m.mu.Unlock()
	for !fm.stopping() {
		old := m.pending[key]
		sameStamp := old != nil && checks.SameFileVersion(item.version, old.version)
		if sameStamp && old.finding.Severity >= item.finding.Severity && !item.due.After(old.due) &&
			old.finding.ContentSHA256 == item.finding.ContentSHA256 {
			return
		}
		// Do not hold up unrelated paths on a filesystem lookup. If another
		// worker won the slot during the lookup, check the version again.
		m.mu.Unlock()
		current := item.current(sameStamp)
		m.mu.Lock()
		if !current || fm.stopping() {
			return
		}
		if old != m.pending[key] {
			continue
		}
		if old == nil && len(m.pending) >= cap(fm.alertCh) {
			// Limit the waiting set to one alert queue's worth of findings.
			atomic.AddInt64(&fm.droppedAlerts, 1)
			return
		}
		if m.pending == nil {
			m.pending = make(map[string]*mutedFile)
		}
		m.pending[key] = item
		m.schedule(item.due)
		return
	}
}

func (fm *FileMonitor) sendScannedAlert(severity alert.Severity, check, message, details, path, processInfo string, scanned os.FileInfo) {
	f := alert.Finding{Severity: severity, Check: check, Message: message, Details: details, FilePath: path, ProcessInfo: processInfo}
	fm.sendScannedFinding(&f, scanned, nil, path)
}

// A reservation can still be computing its digest. Only compare with
// published deliveries, including one that completed while we waited.
func (fm *FileMonitor) alreadyDelivered(key string, f *alert.Finding, scanned os.FileInfo) bool {
	value, ok := fm.alertDedup.Load(key)
	if !ok {
		return false
	}
	last := value.(alertClaim)
	return last.severity >= f.Severity && checks.SameFileVersion(last.version, scanned) && last.digest == f.ContentSHA256
}

// A grouped directory alert must never turn into one delayed alert per file.
// Only writes that have a cooldown on the actual file are eligible.
func (fm *FileMonitor) sendScannedFinding(f *alert.Finding, scanned os.FileInfo, prepare func(), paths ...string) {
	claim := alertClaim{at: time.Now(), severity: f.Severity, version: scanned}
	prepared := false
	fill := func() {
		if prepared {
			return
		}
		prepared = true
		if f.Timestamp.IsZero() {
			// A timer retry carries the evidence and time of the original scan.
			f.Timestamp = claim.at
		}
		if prepare != nil {
			prepare()
		}
		checks.StampContentFingerprint(f)
	}
	attempted := false
	fm.tryAlert(f.Check, claim, fill, func() (string, bool) {
		attempted = true
		return f.ContentSHA256, fm.enqueueFinding(*f)
	}, paths...)
	if attempted || scanned == nil || !scanned.Mode().IsRegular() {
		return
	}

	key := f.Check + ":" + paths[len(paths)-1]
	held, ok := fm.blockingClaim(key, claim, false)
	if !ok && (len(paths) == 1 || !fm.muted.waiting(key)) {
		return
	}
	fill()
	if fm.alreadyDelivered(key, f, scanned) {
		return
	}
	for _, group := range paths[:len(paths)-1] {
		if other, busy := fm.blockingClaim(f.Check+":"+group, claim, false); busy && other.at.After(held.at) {
			held, ok = other, true
		}
	}
	if !ok {
		return
	}
	fm.rememberMuted(key, &mutedFile{finding: *f, version: scanned, paths: paths, due: held.at.Add(alertDedupTTL)})
}

// Rechecking a file can block on storage. Keep that work off the loop
// responsible for reporting queue drops and reconciling missed events.
func (fm *FileMonitor) mutedFileLoop() {
	defer fm.wg.Done()
	defer fm.muted.stop()
	for {
		select {
		case <-fm.stopCh:
			return
		case <-fm.muted.wake():
			fm.deliverMuted()
		}
	}
}

func (fm *FileMonitor) deliverMuted() {
	for key, item := range fm.muted.due(time.Now()) {
		f := item.finding
		if fm.stopping() {
			return
		}
		if !fm.alreadyDelivered(key, &f, item.version) && !fm.suppressedPath(f.FilePath) && item.current(true) && !fm.stopping() {
			// A live writer may already hold the next window. A pending
			// reservation can also turn into a later delivery deadline.
			f.FileRewriteAt = f.Timestamp
			fm.sendScannedFinding(&f, item.version, nil, item.paths...)
		}
		fm.muted.finish(key, item)
	}
}
