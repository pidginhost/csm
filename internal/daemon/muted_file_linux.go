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

func (m *mutedFiles) takeDue(now time.Time) []*mutedFile {
	m.mu.Lock()
	defer m.mu.Unlock()
	var ready []*mutedFile
	m.next = time.Time{}
	for key, item := range m.pending {
		if now.Before(item.due) {
			m.schedule(item.due)
			continue
		}
		ready = append(ready, item)
		delete(m.pending, key)
	}
	return ready
}

func (m *mutedFiles) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.timer != nil {
		m.timer.Stop()
	}
	m.pending = nil
}

// An older worker finishing last must not displace a newer version. Stat only
// to compare with the already scanned descriptor, never to read new content.
func (item *mutedFile) current() bool {
	info, err := os.Lstat(item.finding.FilePath)
	return err == nil && checks.SameFileVersion(item.version, info)
}

func (fm *FileMonitor) rememberMuted(key string, item *mutedFile) {
	m := &fm.muted
	m.mu.Lock()
	defer m.mu.Unlock()
	for !fm.stopping() {
		old := m.pending[key]
		if old != nil && old.finding.Severity >= item.finding.Severity && checks.SameFileVersion(item.version, old.version) {
			return
		}
		// Do not hold up unrelated paths on a filesystem lookup. If another
		// worker won the slot during the lookup, check the version again.
		m.mu.Unlock()
		current := item.current()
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
	fm.tryAlert(f.Check, claim, fill, func() bool {
		attempted = true
		return fm.enqueueFinding(*f)
	}, paths...)
	if attempted || scanned == nil || !scanned.Mode().IsRegular() {
		return
	}

	key := f.Check + ":" + paths[len(paths)-1]
	held, ok := fm.blockingClaim(key, claim, false)
	if !ok || checks.SameFileVersion(held.version, scanned) {
		return
	}
	fill()
	fm.rememberMuted(key, &mutedFile{finding: *f, version: scanned, paths: paths, due: held.at.Add(alertDedupTTL)})
}

func (fm *FileMonitor) deliverMuted() {
	for _, item := range fm.muted.takeDue(time.Now()) {
		f := item.finding
		if fm.stopping() {
			return
		}
		if fm.suppressedPath(f.FilePath) || !item.current() {
			continue
		}
		// A live writer may already hold the next window. A pending
		// reservation can also turn into a later delivery deadline.
		fm.sendScannedFinding(&f, item.version, nil, item.paths...)
	}
}
