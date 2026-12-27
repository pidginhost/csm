//go:build linux

package daemon

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/safepath"
)

type reconcileDirectory struct {
	firstDrop time.Time
	lastDrop  time.Time
	ticket    queuehealth.Ticket

	// Keep the original scan window and progress when a pass yields.
	cutoff time.Time
	after  string
	failed bool
	// Renames and hard links preserve mtime, so their recovery has no age gate.
	placements bool
	// A BPF placement can still be waiting for the syscall to commit.
	ready time.Time
}

// Repeated drops refresh eviction priority without postponing recovery age.
func (fm *FileMonitor) recordDroppedDir(path string) {
	fm.recordDroppedEvent(fileEvent{path: path})
}

func (fm *FileMonitor) recordDroppedEvent(event fileEvent) {
	fm.recordDroppedEventAfter(event, time.Time{})
}

func (fm *FileMonitor) recordDroppedEventAfter(event fileEvent, ready time.Time) {
	fm.initQueueHealth()
	dir := filepath.Dir(event.path)
	fm.reconcileMu.Lock()
	defer fm.reconcileMu.Unlock()
	if fm.reconcileDirs == nil {
		fm.reconcileDirs = make(map[string]reconcileDirectory)
	}
	now := time.Now()
	entry, exists := fm.reconcileDirs[dir]
	if !exists {
		entry.firstDrop = now
		entry.ticket = fm.reconcileHealth.Begin(now)
	}
	// A new write may precede the saved cursor and must be examined again.
	entry.after = ""
	entry.placements = entry.placements || event.mask&eventPlacedIn != 0
	if ready.After(entry.ready) {
		entry.ready = ready
	}
	entry.lastDrop = now
	fm.reconcileDirs[dir] = entry
	fm.evictOverflowDirLocked(now)
}

// evictOverflowDirLocked drops the least recently refreshed directory once the
// tracker is over its cap. The caller holds reconcileMu.
func (fm *FileMonitor) evictOverflowDirLocked(now time.Time) {
	if len(fm.reconcileDirs) <= reconcileDirCap {
		return
	}
	var oldestKey string
	var oldestTime time.Time
	first := true
	for path, candidate := range fm.reconcileDirs {
		if first || candidate.lastDrop.Before(oldestTime) {
			oldestKey, oldestTime, first = path, candidate.lastDrop, false
		}
	}
	fm.reconcileDirs[oldestKey].ticket.Reject(now)
	delete(fm.reconcileDirs, oldestKey)
}

// startReconcile runs one recovery pass off the caller's goroutine. Passes
// never overlap and never run closer together than reconcileMinInterval: the
// eager trigger fires on drop volume, and a storm produces that volume far
// faster than a pass can absorb it.
func (fm *FileMonitor) startReconcile() {
	select {
	case <-fm.stopCh:
		return
	default:
	}
	if !fm.reconcileRunning.CompareAndSwap(false, true) {
		return
	}
	// Acquire single-flight ownership before reading the completion time:
	// the previous pass may finish while this caller is being scheduled.
	now := time.Now()
	if last := fm.reconcileLastPass.Load(); last != 0 && now.Sub(time.Unix(0, last)) < reconcileMinInterval {
		fm.reconcileRunning.Store(false)
		return
	}
	fm.reconcileMu.Lock()
	pending := len(fm.reconcileDirs) > 0
	fm.reconcileMu.Unlock()
	if !pending {
		fm.reconcileRunning.Store(false)
		return
	}
	// The overflow reporter owns a wg count until its last call returns,
	// so shutdown cannot observe zero while this Add is possible.
	fm.wg.Add(1)
	obs.Go("fanotify-reconcile", func() {
		defer fm.wg.Done()
		defer func() {
			fm.reconcileLastPass.Store(time.Now().UnixNano())
			fm.reconcileRunning.Store(false)
		}()
		fm.reconcileDrops()
	})
}

func (fm *FileMonitor) reconcileDrops() {
	fm.initQueueHealth()
	fm.reconcileMu.Lock()
	dirs := fm.reconcileDirs
	fm.reconcileDirs = make(map[string]reconcileDirectory)
	started := time.Now()
	for dir, entry := range dirs {
		entry.ticket.Start(started)
		if entry.cutoff.IsZero() {
			entry.cutoff = started.Add(-reconcileWindow)
		}
		dirs[dir] = entry
	}
	fm.reconcileMu.Unlock()
	if len(dirs) == 0 {
		return
	}
	// A panic abandons every unfinished directory in this detached batch.
	defer func() {
		now := time.Now()
		for _, entry := range dirs {
			entry.ticket.Reject(now)
		}
	}()
	if fanotifyReconcileDur != nil {
		defer func() { fanotifyReconcileDur.Observe(time.Since(started).Seconds()) }()
	}
	deadline := started.Add(reconcileBudget)
	for dir, entry := range dirs {
		if fm.reconcilePassDone(deadline) {
			fm.deferReconcileDirs(dirs)
			return
		}
		if !fm.reconcileDirectory(dir, &entry, deadline) {
			// A pending placement can sort before this pass's cursor.
			if started.Before(entry.ready) {
				entry.after = ""
			}
			dirs[dir] = entry
			fm.deferReconcileDirs(dirs)
			return
		}
		// A pre-commit placement may have landed after this pass listed
		// the directory. Keep its obligation for another pass. Still scan
		// now so continuous drops cannot postpone all recovery forever.
		if started.Before(entry.ready) {
			entry.after = ""
			fm.deferReconcileDirs(map[string]reconcileDirectory{dir: entry})
			delete(dirs, dir)
			continue
		}
		// Write-only recovery cannot recover an obligation outside its scan window.
		if !entry.failed && (entry.placements || !entry.firstDrop.Before(entry.cutoff)) {
			entry.ticket.Finish(time.Now())
		} else {
			entry.ticket.Reject(time.Now())
		}
		delete(dirs, dir)
	}
}

// reconcilePassDone reports whether this pass must stop: its budget is spent,
// or the monitor is shutting down.
func (fm *FileMonitor) reconcilePassDone(deadline time.Time) bool {
	select {
	case <-fm.stopCh:
		return true
	default:
	}
	return !time.Now().Before(deadline)
}

// deferReconcileDirs returns directories this pass did not reach to the
// tracker so the next pass takes them, and empties the detached batch so the
// panic guard does not count them as lost. A directory that took a new drop
// while the pass ran is already represented by a waiting ticket; merging keeps
// the older admission age rather than restarting the clock on it.
func (fm *FileMonitor) deferReconcileDirs(dirs map[string]reconcileDirectory) {
	now := time.Now()
	fm.reconcileMu.Lock()
	defer fm.reconcileMu.Unlock()
	if fm.reconcileDirs == nil {
		fm.reconcileDirs = make(map[string]reconcileDirectory)
	}
	for dir, entry := range dirs {
		delete(dirs, dir)
		if waiting, exists := fm.reconcileDirs[dir]; exists {
			waiting.ticket.MergeRunning(entry.ticket, now)
			if entry.firstDrop.Before(waiting.firstDrop) {
				waiting.firstDrop = entry.firstDrop
			}
			if waiting.cutoff.IsZero() || entry.cutoff.Before(waiting.cutoff) {
				waiting.cutoff = entry.cutoff
			}
			// The new admission may concern a file behind the old cursor.
			waiting.after = ""
			waiting.failed = waiting.failed || entry.failed
			waiting.placements = waiting.placements || entry.placements
			if entry.ready.After(waiting.ready) {
				waiting.ready = entry.ready
			}
			fm.reconcileDirs[dir] = waiting
			continue
		}
		entry.ticket.Requeue(now)
		fm.reconcileDirs[dir] = entry
		fm.evictOverflowDirLocked(now)
	}
}

// A tree removed before recovery ran holds nothing left to scan, so the
// kernel loss that started the recovery is the only loss. Reads that failed
// for any other reason left work the operator can still act on.
// Returns false only when the pass yields; read failures stay on the
// obligation until completion so a later pass cannot conceal partial loss.
func (fm *FileMonitor) reconcileDirectory(dir string, work *reconcileDirectory, deadline time.Time) bool {
	// Recorded paths are resolved, so a link anywhere in one was put there
	// after the event and leads to files the event never named.
	pinned, err := safepath.OpenDirNoFollow(dir)
	if err != nil {
		work.failed = work.failed || !errors.Is(err, fs.ErrNotExist)
		return true
	}
	defer func() { _ = pinned.Close() }()
	entries, err := pinned.ReadDir()
	if err != nil {
		// A directory removed after the open also reports not-exist.
		work.failed = work.failed || !errors.Is(err, fs.ErrNotExist)
		return true
	}
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, entry := range entries {
		if fm.reconcilePassDone(deadline) {
			return false
		}
		// Names are sorted, so continuation does not rescan the prefix.
		if entry.Name() <= work.after {
			continue
		}
		work.after = entry.Name()
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		info, err := pinned.Lstat(entry.Name())
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				work.failed = true
			}
			continue
		}
		if work.placements {
			if info.Mode().IsRegular() {
				st := info.Sys().(*syscall.Stat_t)
				if !fm.reconcilePlacedFile(pinned, path, uint64(st.Dev), st.Ino) {
					work.failed = true
				}
			}
			continue
		}
		// The account can set mtime to any date, but only the kernel sets ctime.
		if platform.FileChanged(info).Before(work.cutoff) {
			continue
		}
		// The descriptor decides whether a file is analyzed. Anything else is
		// admitted by name alone, and a socket cannot be opened to decide.
		if !info.Mode().IsRegular() && !fm.isInteresting(path) {
			continue
		}
		if !fm.reconcileFile(pinned, path) {
			work.failed = true
		}
	}
	return true
}

func (fm *FileMonitor) reconcileFile(dir *safepath.Dir, path string) bool {
	// The original event fd is gone. dir opens without waiting for a FIFO's
	// writer: one FIFO would end recovery for the whole host. It is still
	// analyzed, since its mode alone can be a finding. A symlink is not: no write event ever names
	// one, and its target could be any file or device on the host.
	file, err := dir.OpenFile(filepath.Base(path), os.O_RDONLY, 0)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ELOOP)
	}
	// Close per file, including panic, rather than retaining the whole batch's fds.
	defer func() { _ = file.Close() }()
	// The name alone misses files a handler maps to PHP and executables, so
	// recovery asks the same question the reader asks of a live event.
	// #nosec G115 -- Linux file descriptors are nonnegative int32 values and fit Go int.
	if event, admit := fm.classifyEvent(path, int(file.Fd())); admit {
		fileAnalyzer(fm, event)
	}
	return true
}

// Reader and worker producers have joined before shutdown discards this map.
func (fm *FileMonitor) discardReconcilePending() {
	fm.reconcileMu.Lock()
	defer fm.reconcileMu.Unlock()
	now := time.Now()
	for dir, entry := range fm.reconcileDirs {
		entry.ticket.Reject(now)
		delete(fm.reconcileDirs, dir)
	}
}
