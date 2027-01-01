//go:build linux && bpf

package daemon

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	bpfprog "github.com/pidginhost/csm/internal/daemon/sensitive_file_bpfprog"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/state"
)

// sensitiveWriteFlush is how often a process that keeps writing one watched
// file is evaluated again, and how long it must pause to be done with it.
const sensitiveWriteFlush = time.Second

type sensitiveFileBPF struct {
	objs         *bpfprog.SensitiveFileObjects
	links        []io.Closer
	reader       *bpf.Reader[SensitiveFileEvent]
	alertCh      chan<- alert.Finding
	cfg          *config.Config
	count        atomic.Uint64
	store        *state.Store
	pending      []sensitiveReport
	initialPaths []string
	incomplete   bool
	// settleQueued is settleWrites for the events of Run.
	settleQueued func() map[string]struct{}

	// paths resolves a ringbuf event's dev+inode back to a watchset path.
	// digests tracks per-path content identity across refreshes; it is keyed
	// by path, not inode, because an atomic rewrite gives the same path a new
	// inode and that is a modification, not a new file.
	// liveReported collects exact file states whose LSM findings reached the
	// alert pipeline, so the digest diff suppresses only the same write.
	mu            sync.RWMutex
	paths         map[fileid]string
	previousPaths map[fileid]string
	// A retargeted link no longer tells us which directory its old
	// watch covered. The kernel map walk can miss a slot or see it
	// after reuse, so keep the watch values with their names.
	currentWatches  sensitiveWatchset
	previousWatches sensitiveWatchset
	refreshed       map[string]refreshReceipt
	replaced        map[string]pendingRename // rename hooks seen before the operation
	renames         map[string]*sensitiveRename
	digests         map[string]checks.SensitiveFileState
	liveReported    map[string]checks.SensitiveFileState
}

// sensitiveRename is what the refresh needs to know about the renames over one
// path since the last one. The refresh reports them, because it also knows the
// earlier version of the file, and the panel logs a call only after it ends.
type sensitiveRename struct {
	writer checks.SensitiveWriter // writer of the highest-severity version
	latest checks.SensitiveWriter
	file   fileid // the inode the last one put in place
	// Once displaced, even the same inode number can belong to a new file.
	displaced bool
	// snapshot is the state file was found in, once it is in place. Any other
	// state at the refresh is not the work of writer.
	snapshot checks.SensitiveFileState
	// lastSeen includes intervening restores and writes, even when the
	// refresh baseline still holds an older version.
	lastSeen checks.SensitiveFileState
	// A restore can change the reference for the next rename, even when
	// it was replaced too quickly to provide a snapshot.
	afterRestore bool
	// altered marks a version other than the one the last refresh saw and not
	// CSM's own. By the next refresh the file can be back to one of those.
	altered bool
	// worst is the content that counts most for the severity, of all those
	// versions.
	worst        []byte
	worstDigest  string
	scheduleOnly bool
	// An observed read failure also rules out trust on account files.
	unread bool
	// A scheduled content scan cannot attest to ownership or mode.
	metadata bool
	// about is the digest of the version the finding describes, where that is
	// not the current one. A scheduled check only judges the current one.
	about *string
	// unseen marks a version whose content nobody could read.
	unseen bool
}

type pendingRename struct {
	old, next fileid
	dir       uint64 // target directory at the hook
	pid       uint32 // preserved even for CSM
	displaced bool   // neither inode was at the path at the first event
	held      bool   // the last refresh still saw the original in place
	peer      string // other watched name of next before the rename
	writer    checks.SensitiveWriter
	reverse   *checks.SensitiveWriter
}

// A queued rename can arrive after the refresh already reported its version.
type refreshReceipt struct {
	version  string
	severity alert.Severity
	writer   checks.SensitiveWriter
}

type fileid struct {
	Dev uint64
	Ino uint64
}

func (id fileid) matches(st *syscall.Stat_t) bool {
	return st.Ino == id.Ino && kernelDeviceID(uint64(st.Dev)) == id.Dev
}

func startSensitiveFileBPF(_ context.Context, alertCh chan<- alert.Finding, cfg *config.Config) (*sensitiveFileBPF, error) {
	if missing := bpf.Probe().MissingLSMFeatures(true, true); missing != "" {
		return nil, bpf.Unsupported(missing)
	}

	objs := &bpfprog.SensitiveFileObjects{}
	if err := bpfprog.LoadSensitiveFileObjects(objs, nil); err != nil {
		return nil, fmt.Errorf("load BPF objects: %w", err)
	}

	links, err := attachSensitiveFile(objs)
	if err != nil {
		_ = objs.Close()
		return nil, err
	}

	reader, err := bpf.NewReader[SensitiveFileEvent](objs.Events, objs.QueueStats, decodeSensitiveFileEvent)
	if err != nil {
		closeAll(links)
		_ = objs.Close()
		return nil, fmt.Errorf("ringbuf reader: %w", err)
	}

	s := &sensitiveFileBPF{
		objs:         objs,
		links:        links,
		reader:       reader,
		alertCh:      alertCh,
		cfg:          cfg,
		paths:        map[fileid]string{},
		digests:      map[string]checks.SensitiveFileState{},
		liveReported: map[string]checks.SensitiveFileState{},
	}
	if err := s.initializeWatchset(); err != nil {
		return nil, err
	}
	return s, nil
}

func attachSensitiveFile(objs *bpfprog.SensitiveFileObjects) ([]io.Closer, error) {
	write, err := link.AttachLSM(link.LSMOptions{Program: objs.CsmFilePerm})
	if err != nil {
		return nil, fmt.Errorf("attach lsm/file_permission: %w", err)
	}
	rename, err := link.AttachLSM(link.LSMOptions{Program: objs.CsmFileRename})
	if err != nil {
		_ = write.Close()
		return nil, fmt.Errorf("attach lsm/inode_rename: %w", err)
	}
	return []io.Closer{write, rename}, nil
}

func closeAll(links []io.Closer) {
	for _, l := range links {
		_ = l.Close()
	}
}

func (s *sensitiveFileBPF) initializeWatchset() error {
	if err := s.refreshWatchset(false); err != nil {
		_ = s.reader.Close()
		closeAll(s.links)
		_ = s.objs.Close()
		return fmt.Errorf("populate watchset: %w", err)
	}
	return nil
}

// regularTargets returns the files whose writes the hook reports, and all the
// paths that exist. Only regular files are hooked: a masked unit is a link to
// /dev/null, which the whole host writes to.
func regularTargets(paths []string) (hooked map[fileid]string, present []string, complete bool) {
	complete = true
	hooked = make(map[fileid]string)
	links := checks.RootWatchLinks(paths)
	for _, p := range paths {
		var st syscall.Stat_t
		if err := syscall.Lstat(p, &st); err != nil {
			if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ENOTDIR) {
				complete = false
			}
			continue
		}
		present = append(present, p)
		if crontabTemp(p) && singleRegularFile(&st) {
			// It becomes a user's crontab in a moment, and a watch on it
			// would not know the owner. Its rename over a crontab counts.
			continue
		}
		linked := st.Mode&syscall.S_IFMT == syscall.S_IFLNK
		if linked && (links[p].Watched != "" || syscall.Stat(p, &st) != nil) {
			continue
		}
		if st.Mode&syscall.S_IFMT == syscall.S_IFREG {
			id := fileid{Dev: kernelDeviceID(uint64(st.Dev)), Ino: st.Ino}
			selectWatchTarget(hooked, id, p, !linked)
		}
	}
	return hooked, present, complete
}

// A crontab name describes only a regular file with no other hard links.
// The hook also follows writes to the target of a symbolic link.
func singleRegularFile(st *syscall.Stat_t) bool {
	return st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Nlink <= 1
}

func directCrontab(path string) bool {
	var st syscall.Stat_t
	return syscall.Lstat(path, &st) == nil && singleRegularFile(&st)
}

func ownerCrontabChange(path string, uid uint32) bool {
	return ownCrontab(path, uid) && directCrontab(path)
}

// Prefer a listed file over an enabling link or a retained path. A shared
// inode must keep the watch that reports every writer, in either order.
func selectWatchTarget(hooked map[fileid]string, id fileid, path string, direct bool) {
	current := hooked[id]
	if current == "" || !deferredCrontab(path) && (direct || deferredCrontab(current)) {
		hooked[id] = path
	}
}

// The owner's next crontab can take a number the rename freed.
func holdsOwnersCrontab(path string) bool {
	var st syscall.Stat_t
	return syscall.Lstat(path, &st) == nil && singleRegularFile(&st) && st.Uid != 0 && st.Uid == crontabOwnerUID(path)
}

func deferredCrontab(path string) bool {
	return crontabTemp(path) || crontabOwnerUID(path) != 0
}

func (s *sensitiveFileBPF) watchTargets(paths []string, complete bool) (map[fileid]string, []string) {
	hooked, present, readable := regularTargets(paths)
	s.incomplete = !complete || !readable
	if s.incomplete {
		// A partial listing cannot retire a watch. A known path may
		// already hold a replacement whose event is still queued.
		listed := make(map[string]bool, len(hooked))
		for _, path := range hooked {
			listed[path] = true
		}
		var retained []string
		for id, path := range s.paths {
			if listed[path] || crontabTemp(path) && directCrontab(path) {
				continue
			}
			var st syscall.Stat_t
			err := syscall.Stat(path, &st)
			switch {
			case err == nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG:
				current := fileid{Dev: kernelDeviceID(uint64(st.Dev)), Ino: st.Ino}
				// An enabling link can be listed without its unit. If
				// both still name the same file, compare them together
				// and keep the unit as the owner of the write.
				if link := hooked[current]; link != "" && checks.IsRootPersistence(link) &&
					(s.digests[link].WatchedTarget == path || checks.RootWatchLinks([]string{path, link})[link].Watched == path) {
					hooked[current] = path
					listed[path] = true
					retained = append(retained, path)
					continue
				}
				selectWatchTarget(hooked, current, path, false)
			case err != nil && !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ENOTDIR):
				if _, found := hooked[id]; !found {
					hooked[id] = path
				}
			}
		}
		if len(retained) != 0 {
			present = append(retained, present...)
		}
	}
	return hooked, present
}

type sensitiveWatchMap interface {
	Lookup(key, value any) error
	Put(key, value any) error
	Delete(key any) error
}

var sensitiveWatches = func(objs *bpfprog.SensitiveFileObjects) sensitiveWatchMap { return objs.Watched }

type sensitiveWatchset map[fileid]bpfprog.SensitiveFileWatchedFile

func (s *sensitiveFileBPF) lookupWatch(id fileid) (bpfprog.SensitiveFileWatchedFile, bool, error) {
	key := bpfprog.SensitiveFileFileid{Dev: id.Dev, Ino: id.Ino}
	var value bpfprog.SensitiveFileWatchedFile
	err := sensitiveWatches(s.objs).Lookup(&key, &value)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return value, false, nil
	}
	return value, err == nil, err
}

// Installation and retirement must agree on the directory and owner. For
// a missing name we only have its former path to compare with the map.
func watchValue(path string, entry *syscall.Stat_t) bpfprog.SensitiveFileWatchedFile {
	var value bpfprog.SensitiveFileWatchedFile
	switch {
	case entry == nil || singleRegularFile(entry):
		value.Owner = uint64(crontabOwnerUID(path))
	case entry.Mode&syscall.S_IFMT == syscall.S_IFLNK:
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			return value
		}
		path = target
	}
	var dir syscall.Stat_t
	if syscall.Stat(filepath.Dir(path), &dir) == nil {
		value.Dir = dir.Ino
	}
	return value
}

func currentWatchValue(path string) bpfprog.SensitiveFileWatchedFile {
	var entry syscall.Stat_t
	if syscall.Lstat(path, &entry) != nil {
		return watchValue(path, nil)
	}
	return watchValue(path, &entry)
}

// watch reports whether id still names a live target at path. Pin the inode
// through the last check so a temporary file cannot reuse its number while
// we put the watch in place or take it back.
func (s *sensitiveFileBPF) watch(id fileid, path string) (bool, error) {
	// Account lookup can block. Verify the inode after the lookup, before
	// changing a slot the hook may have assigned to a different file.
	var entry syscall.Stat_t
	if err := syscall.Lstat(path, &entry); err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return false, s.unwatchIfUnchanged(id, watchValue(path, nil))
		}
		return false, err
	}
	value := watchValue(path, &entry)
	if value.Owner == 0 && singleRegularFile(&entry) && crontabTemp(path) {
		return false, s.unwatchIfUnchanged(id, value)
	}
	flags, stat := unix.O_PATH|unix.O_CLOEXEC, syscall.Stat
	if entry.Mode&syscall.S_IFMT != syscall.S_IFLNK {
		// A symlink to the same inode is a watch on a different name.
		flags |= unix.O_NOFOLLOW
		stat = syscall.Lstat
	}
	fd, err := unix.Open(path, flags, 0)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
		return false, s.unwatchIfUnchanged(id, value)
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(fd) }()
	var file syscall.Stat_t
	if err := syscall.Fstat(fd, &file); err != nil {
		return false, err
	}
	if file.Mode&syscall.S_IFMT != syscall.S_IFREG || !id.matches(&file) || value.Owner != 0 && file.Nlink != 1 {
		return false, s.unwatchIfUnchanged(id, value)
	}
	if ok, err := s.putWatch(id, path, value); !ok {
		return false, err
	}
	statErr := stat(path, &entry)
	if statErr == nil && id.matches(&entry) && (value.Owner == 0 || entry.Nlink == 1) {
		if s.currentWatches != nil {
			s.currentWatches[id] = value
		}
		return true, nil
	}
	return false, s.undoWatch(id, value, statErr)
}

func (s *sensitiveFileBPF) undoWatch(id fileid, value bpfprog.SensitiveFileWatchedFile, err error) error {
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
		err = nil // a missing name is a normal inventory change
	}
	return errors.Join(err, s.unwatchIfUnchanged(id, value))
}

func (s *sensitiveFileBPF) putWatch(id fileid, path string, value bpfprog.SensitiveFileWatchedFile) (bool, error) {
	if value.Owner != 0 {
		// Leave an existing watch alone. Rewriting it could undo a
		// concurrent deletion and would require waiting on the directory.
		existing, ok, err := s.lookupWatch(id)
		if err != nil {
			return false, err
		}
		if ok && existing == value {
			return true, nil
		}
	}
	key := bpfprog.SensitiveFileFileid{Dev: id.Dev, Ino: id.Ino}
	if err := sensitiveWatches(s.objs).Put(&key, &value); err != nil {
		return false, err
	}
	if value.Owner == 0 {
		return true, nil
	}
	if err := waitForCrontabRename(path); err != nil {
		return false, s.undoWatch(id, value, err)
	}
	// The hook also runs for a rename that ultimately fails. In
	// that case the path still matches but the watch can be gone.
	current, ok, err := s.lookupWatch(id)
	if err != nil {
		return false, errors.Join(err, s.unwatchIfUnchanged(id, value))
	}
	return ok && current == value, nil
}

// The hook can delete the slot before Put while stat still sees the old
// name. Reading the directory takes its shared inode lock, so a rename
// already past the hook has finished by the time we check the name again.
func waitForCrontabRename(path string) error {
	dir, err := os.OpenFile(filepath.Dir(path), os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	_, err = dir.Readdirnames(1)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// Even a pinned inode can move to another watched path during verification.
func (s *sensitiveFileBPF) unwatchIfUnchanged(id fileid, before bpfprog.SensitiveFileWatchedFile) error {
	current, ok, err := s.lookupWatch(id)
	if !ok || current != before {
		return err
	}
	return s.unwatch(id)
}

// unwatch frees the slot of id. The kernel may have done so already.
func (s *sensitiveFileBPF) unwatch(id fileid) error {
	key := bpfprog.SensitiveFileFileid{Dev: id.Dev, Ino: id.Ino}
	if err := sensitiveWatches(s.objs).Delete(&key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return nil
}

// watchedInodes lists the kernel's map. It can hold inodes that s.paths does
// not: a rename adds one there even when its event is lost.
func (s *sensitiveFileBPF) watchedInodes() (sensitiveWatchset, error) {
	// Deleting the iterator's cursor restarts a hash walk. Keep each slot
	// once and retry an interrupted walk without waiting for a quiet host.
	watched := make(sensitiveWatchset)
	var key bpfprog.SensitiveFileFileid
	var value bpfprog.SensitiveFileWatchedFile
	var err error
	for range 2 {
		it := s.objs.Watched.Iterate()
		for it.Next(&key, &value) {
			watched[fileid{Dev: key.Dev, Ino: key.Ino}] = value
		}
		err = it.Err()
		if !errors.Is(err, ebpf.ErrIterationAborted) {
			break
		}
	}
	return watched, err
}

func (s *sensitiveFileBPF) refreshWatchset(reportNew bool) error {
	watched, err := s.watchedInodes() // first, to keep what a rename adds from here on
	if err != nil && !reportNew {
		return fmt.Errorf("list watched inodes: %w", err)
	}
	paths, complete := checks.SensitiveInventory()
	return errors.Join(err, s.refreshPaths(watched, paths, complete, reportNew))
}

func (s *sensitiveFileBPF) refreshPaths(watched sensitiveWatchset, paths []string, complete, reportNew bool) error {
	// Settling an earlier rename may retire a number now in use by a
	// different file. Finish that before installing the new watches.
	s.resolveReplacements(true)
	s.previousWatches = s.currentWatches
	s.currentWatches = make(sensitiveWatchset, len(watched))
	var updateErr error
	next, present := s.watchTargets(paths, complete)

	// Free obsolete slots before inserting replacements. A full inode map
	// must not prevent the path comparison of an already running watcher.
	for id, before := range watched {
		if _, ok := next[id]; ok {
			continue
		}
		if err := s.unwatchIfUnchanged(id, before); err != nil {
			updateErr = fmt.Errorf("retire watched inode: %w", err)
		}
	}
	// Write known inodes again too: a rename can add one to both maps while
	// the loop above removes its previous use from the kernel's.
	// Give a path that moved during installation one fresh lookup. A
	// continuously changing crontab must not hold up the rest of the set.
	batch := next
	for attempt := range 2 {
		var moved []string
		for id, path := range batch {
			if attempt > 0 && next[id] != "" {
				continue
			}
			ok, err := s.watch(id, path)
			if err != nil {
				updateErr = fmt.Errorf("update watched map: %w", err)
				if !reportNew {
					return updateErr
				}
				if s.incomplete && s.paths[id] == path {
					// Keep an unreadable path unless the hook already
					// dropped its watch. Queued events have previousPaths.
					if _, live, lookupErr := s.lookupWatch(id); live || lookupErr != nil {
						s.currentWatches[id] = s.previousWatches[id]
						continue
					}
				}
			} else if !ok && attempt == 0 {
				moved = append(moved, path)
			}
			if ok {
				next[id] = path
			} else {
				delete(next, id)
			}
		}
		if len(moved) == 0 {
			break
		}
		batch, _, complete = regularTargets(moved)
		s.incomplete = s.incomplete || !complete
	}
	// The comparison handles events of its own, so they need the new names.
	s.publishWatchset(next)
	if !reportNew {
		// The backend selector gives us the state store after attachment.
		s.initialPaths = present
		return updateErr
	}
	digests := s.compareDigests(present, true)
	s.mu.Lock()
	s.digests = digests
	s.mu.Unlock()
	return updateErr
}

func (s *sensitiveFileBPF) publishWatchset(next map[fileid]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Events queued during the refresh can name an inode we just unhooked.
	// The next pre-refresh drain settles them before this map is retired.
	// A hook already received can land during installation or hashing.
	// Keep it for the comparison, even if next has followed the rename.
	s.previousPaths, s.paths = s.paths, next
}

func (s *sensitiveFileBPF) refreshDigests(present []string, reportNew bool) map[string]checks.SensitiveFileState {
	s.resolveReplacements(true)
	return s.compareDigests(present, reportNew)
}

func (s *sensitiveFileBPF) compareDigests(present []string, reportNew bool) map[string]checks.SensitiveFileState {
	// Startup and the event loop serialize all digest changes. Hashing reads
	// every watchset file, so it happens outside the lock.
	s.mu.RLock()
	prevDigests := s.digests
	s.mu.RUnlock()

	if !reportNew {
		prevDigests = checks.RootReferences(s.store)
	}
	started := time.Now()
	versions := make(map[string]string)
	digests, contents := checks.NextSensitiveDigestsWithVersions(prevDigests, present, versions)
	if reportNew && (s.settleQueued != nil || len(s.replaced) != 0) {
		s.settleHashed(prevDigests, present, digests, contents, versions)
	}
	s.refreshed = make(map[string]refreshReceipt)

	// Run handles BPF events and refresh ticks in the same select loop, so no
	// event handler can update this set from here on. Snapshot after the last
	// event to keep that sequencing explicit.
	s.mu.Lock()
	liveReported := s.liveReported
	s.liveReported = map[string]checks.SensitiveFileState{}
	s.mu.Unlock()

	unreported := map[string]*sensitiveRename{}
	var newFindings []alert.Finding
	if reportNew {
		newFindings = s.refreshFindings(prevDigests, digests, contents, liveReported, unreported)
		var quiet []string
		for path := range contents {
			if r := s.renames[path]; prevDigests[path] == digests[path] && (r == nil || !r.altered) {
				quiet = append(quiet, path)
			}
		}
		checks.ForgetFileReports(s.store, started, quiet...)
	} else {
		checks.SeedRootReferences(s.store, prevDigests, digests)
		roots := make(map[string]checks.SensitiveFileState)
		for path, current := range digests {
			if checks.IsRootPersistence(path) {
				roots[path] = current
			}
		}
		newFindings = append(initialSensitiveFindings(digests), checks.DiffSensitiveWatchset(prevDigests, roots, contents, nil)...)
	}
	for _, f := range newFindings {
		digest := s.renames[f.FilePath].describes(prevDigests[f.FilePath], digests[f.FilePath])
		if !s.pendingChange(f.FilePath, digests[f.FilePath]) &&
			checks.ReportWatchedChange(sensitiveFileCfg(s.cfg), s.store, f, digest, s.emitFinding) {
			if r := s.renames[f.FilePath]; versions[f.FilePath] != "" && (r == nil || r.about == nil) {
				receipt := refreshReceipt{version: versions[f.FilePath], severity: f.Severity}
				// A later event for the same pair can disprove a panel
				// attribution. A schedule-only edit stands on its own.
				if r != nil && !r.scheduleOnly {
					receipt.writer = r.writer
				}
				s.refreshed[f.FilePath] = receipt
			}
			continue
		}
		// Do not absorb a finding that never reached the alert pipeline. Keeping
		// the old state makes the next refresh retry it.
		if r := s.renames[f.FilePath]; r != nil {
			unreported[f.FilePath] = r
			// A later live write may already have reached the queue. Keep
			// its receipt so the retry still describes the earlier rename.
			if live, ok := liveReported[f.FilePath]; ok && !checks.IsRootPersistence(f.FilePath) {
				s.liveReported[f.FilePath] = live
			}
		}
		if live, ok := liveReported[f.FilePath]; ok && checks.IsRootPersistence(f.FilePath) {
			digests[f.FilePath] = live
		} else if prev, ok := prevDigests[f.FilePath]; ok {
			digests[f.FilePath] = prev
		} else {
			delete(digests, f.FilePath)
		}
	}
	s.renames = unreported
	if s.incomplete {
		for path, live := range liveReported {
			if _, present := digests[path]; !present {
				if checks.IsRootPersistence(path) {
					digests[path] = live
				} else {
					s.liveReported[path] = live
				}
			}
		}
		for path, prior := range prevDigests {
			if _, ok := digests[path]; !ok {
				digests[path] = prior
			}
		}
	}
	checks.SaveRootReferences(s.store, prevDigests, digests, !s.incomplete)
	return digests
}

// settleHashed handles the events that arrived during the hashing pass, or a
// change it found would be reported without its process. Each event can be of a
// later version than the one read, so those files are read again. Whatever
// comes after that waits for the loop: a file that never rests must not hold up
// the refresh.
func (s *sensitiveFileBPF) settleHashed(prev map[string]checks.SensitiveFileState, present []string,
	digests map[string]checks.SensitiveFileState, contents map[string][]byte, versions map[string]string) {
	waiting := maps.Clone(s.replaced)
	var changed map[string]struct{}
	if s.settleQueued != nil {
		changed = s.settleQueued()
	} else {
		changed = make(map[string]struct{})
	}
	s.settleCrontabRenames()
	s.resolveReplacements(true)
	for path, p := range waiting {
		if _, pending := s.replaced[path]; pending {
			continue
		}
		changed[path] = struct{}{}
		if p.peer != "" {
			changed[p.peer] = struct{}{}
		}
	}
	for path, p := range s.replaced {
		// An exchange can land after the refresh with both numbers
		// still listed under their original names. Give it one interval.
		// A reverse hook can also name a provisional watch until both
		// inventories have forgotten it.
		if p.held && s.previousPaths[p.next] != path && s.paths[p.next] != path {
			delete(s.replaced, path)
			continue
		}
		p.held = true
		s.replaced[path] = p
	}
	if len(changed) == 0 {
		return
	}
	s.followChanged(changed)
	states, read := checks.RecheckSensitiveDigests(prev, present, changed, versions)
	for path := range states {
		delete(contents, path)
	}
	maps.Copy(digests, states)
	maps.Copy(contents, read)
}

// A later rename over the original normally proves an attempt failed.
// The crontab owner's next rename is silent. Wait for the directory lock
// before treating the unchanged name as proof of failure instead.
func (s *sensitiveFileBPF) settleCrontabRenames() {
	for path, p := range s.replaced {
		if p.reverse != nil || s.paths[p.old] != path || s.currentWatches[p.old].Owner == 0 {
			continue
		}
		if err := waitForCrontabRename(path); err != nil {
			csmlog.Warn("sensitive_file bpf: cannot verify crontab rename", "err", err)
			continue
		}
		if !sensitivePathMatchesFileID(path, p.old) {
			continue
		}
		delete(s.replaced, path)
		if p.displaced {
			// We saw the original leave. Its return cannot explain
			// away the event that preceded it.
			s.recordRename(path, p)
		}
		if p.peer != "" && sensitivePathMatchesFileID(p.peer, p.next) {
			s.paths[p.next] = p.peer
			if _, err := s.watch(p.next, p.peer); err != nil {
				csmlog.Warn("sensitive_file bpf: cannot restore peer watch", "err", err)
			}
		} else {
			s.retire(p.next, path)
		}
	}
}

// Settling a rename for good leaves its number with the name it had before, for
// the next inventory to correct. This one is out already.
func (s *sensitiveFileBPF) followChanged(changed map[string]struct{}) {
	for path := range changed {
		var st syscall.Stat_t
		if syscall.Stat(path, &st) != nil {
			continue
		}
		id := fileid{Dev: kernelDeviceID(uint64(st.Dev)), Ino: st.Ino}
		if other := s.paths[id]; other != "" && other != path && !sensitivePathMatchesFileID(other, id) {
			s.paths[id] = path
			if s.objs != nil {
				if _, err := s.watch(id, path); err != nil {
					csmlog.Warn("sensitive_file bpf: cannot follow exchange", "err", err)
				}
			}
		}
	}
}

func (s *sensitiveFileBPF) refreshFindings(prev, cur map[string]checks.SensitiveFileState, contents map[string][]byte, live map[string]checks.SensitiveFileState, kept map[string]*sensitiveRename) []alert.Finding {
	found := checks.DiffSensitiveWatchset(prev, cur, contents, live)
	for i, f := range found {
		found[i] = s.attribute(f, cur[f.FilePath], contents)
	}
	return append(found, s.otherRenames(cur, found, kept)...)
}

// describes returns the digest of the content that a finding for the change from
// prev to cur is about.
func (r *sensitiveRename) describes(prev, cur checks.SensitiveFileState) string {
	if r != nil {
		if r.unseen || r.metadata {
			return ""
		}
		if r.about != nil {
			return *r.about
		}
	}
	return contentOnlyDigest(prev, cur)
}

// contentOnlyDigest returns the content of cur when that is all that changed
// since prev. A scheduled check compares content alone, so its report covers
// neither a new owner or mode, nor a file it could not read, nor a write that
// was undone before anyone looked.
func contentOnlyDigest(prev, cur checks.SensitiveFileState) string {
	if cur.OversizedVersion != "" || prev.ContentDigest == cur.ContentDigest || prev.PathIdentity != "" && prev.PathIdentity != cur.PathIdentity {
		return ""
	}
	return cur.ContentDigest
}

// Startup baselines existing files silently, but an unread file cannot
// establish a clean baseline. Use the same delivery and retry path.
func initialSensitiveFindings(digests map[string]checks.SensitiveFileState) []alert.Finding {
	oversized := make(map[string]checks.SensitiveFileState)
	for path, snapshot := range digests {
		if snapshot.OversizedVersion != "" && !checks.IsRootPersistence(path) {
			oversized[path] = snapshot
		}
	}
	return checks.DiffSensitiveWatchset(nil, oversized, nil, nil)
}

func (s *sensitiveFileBPF) Mode() string       { return "bpf" }
func (s *sensitiveFileBPF) EventCount() uint64 { return s.count.Load() }

func (s *sensitiveFileBPF) QueueStatuses(now time.Time) map[string]queuehealth.Status {
	return s.reader.QueueStatuses(now)
}

func (s *sensitiveFileBPF) Run(ctx context.Context) {
	s.digests = s.refreshDigests(s.initialPaths, false)
	s.initialPaths = nil
	stopReader := s.reader.Start(ctx)
	defer func() {
		closeAll(s.links)
		stopReader()
		_ = s.objs.Close()
	}()

	errorsCh := s.reader.Errors()
	eventsCh := s.reader.Events()

	refresh := time.NewTicker(s.refreshInterval())
	defer refresh.Stop()

	writes := sensitiveWrites{}
	flush := time.NewTicker(sensitiveWriteFlush)
	defer flush.Stop()
	defer s.finishWrites(writes)
	s.settleQueued = func() map[string]struct{} { return s.settleWrites(eventsCh, writes) }

	// Cancellation closes the reader. Consume its buffered events through
	// channel close before settling, or the last write can still be queued.
	for {
		select {
		case <-flush.C:
			s.flushWrites(writes)
		case err, ok := <-errorsCh:
			if !ok {
				errorsCh = nil
				continue
			}
			emitBPFReaderError(s.alertCh, "sensitive-file", err)
		case <-refresh.C:
			s.settleQueued()
			if err := s.refreshWatchset(true); err != nil {
				csmlog.Warn("sensitive_file bpf: watchset refresh failed", "err", err)
			}
		case work, ok := <-eventsCh:
			if !ok {
				return
			}
			work.Process(func(ev SensitiveFileEvent) { s.receive(writes, ev) })
		}
	}
}

// receive returns the watched path ev is about, or "".
func (s *sensitiveFileBPF) receive(writes sensitiveWrites, ev SensitiveFileEvent) string {
	s.count.Add(1)
	ev.Path = s.eventPath(ev)
	switch {
	case ev.Path == "":
		// The inode was just unwatched, there is no path to report.
	case ev.Replaced != 0:
		writer := checks.SensitiveWriter{UID: ev.UID}
		if !ev.fromCSM() {
			writer = checks.SensitiveWriter{UID: ev.UID, PID: ev.PID, Comm: ev.Comm, Ancestry: ev.provenance()}
		}
		if pending, ok := s.replaced[ev.Path]; ok {
			if ev.Ino == pending.old.Ino {
				pending.reverse = &writer
			} else {
				pending.writer = writer
			}
			s.replaced[ev.Path] = pending
			s.resolveExchange(ev.Path, pending, fileid{})
		} else {
			s.recordRename(ev.Path, pendingRename{next: fileid{Dev: ev.Dev, Ino: ev.Ino}, dir: ev.Dir, writer: writer})
		}
	default:
		writes.add(ev, s.reportWrite)
	}
	return ev.Path
}

// Another path can use the same number in either inventory while its
// rename is still queued. Retire only the name that was replaced.
func (s *sensitiveFileBPF) retire(id fileid, path string) {
	if cmp.Or(s.paths[id], s.previousPaths[id]) != path {
		return
	}
	delete(s.paths, id)
	delete(s.currentWatches, id)
	if s.previousPaths[id] == path {
		delete(s.previousPaths, id)
	}
	if s.objs != nil {
		if err := s.unwatchIfUnchanged(id, currentWatchValue(path)); err != nil {
			csmlog.Warn("sensitive_file bpf: cannot retire watch", "err", err)
		}
	}
}

// Vars so tests can use a crontab outside the system's spool, rename files
// without being taken for CSM, and stand for processes that do not run.
var (
	processStartedAt = func(pid int) (time.Time, bool) { return rootProcessClock.ReadStartedAt(pid) }
	renameAncestry   = liveRenameAncestry
	ownCrontab       = checks.IsOwnCrontab
	crontabOwnerUID  = checks.CrontabOwnerUID
	crontabTemp      = checks.IsCrontabTemp
	ownPID           = uint32(os.Getpid())
)

// A hook can precede a failed rename or describe the reverse direction
// of an exchange. Keep the existing watch and evidence until it lands.
func (s *sensitiveFileBPF) resolveReplacements(final bool) {
	for path, p := range s.replaced {
		if s.resolveExchange(path, p, fileid{}) {
			continue
		}
		// A flush can split the two hooks. Leave both names available
		// to the second hook, including in the pre-refresh watchset.
		if p.peer != "" && s.paths[p.next] == path {
			if !final {
				continue
			}
			// The inventory will publish the current names. Preserve
			// the original pair for a reverse hook still in the queue.
			s.paths[p.next] = p.peer
		}
		if other := s.paths[p.next]; other != "" && other != path &&
			(sensitivePathMatchesFileID(other, p.old) || sensitivePathMatchesFileID(path, p.next)) {
			if final {
				delete(s.replaced, path)
				s.recordRename(path, p)
			}
			continue
		}
		// If neither inode is there, a later event may still tell us
		// which operation succeeded. Wait for it until the refresh.
		switch {
		case sensitivePathMatchesFileID(path, p.next):
			s.landReplacement(path, p)
		case final && p.reverse != nil:
			s.landBoth(path, p)
			if !sensitivePathMatchesFileID(path, p.old) {
				// Neither inode remains. A queued rename can still name
				// either one in the watchset we are about to retire.
				s.paths[p.next] = path
			}
		case final && (p.displaced || !sensitivePathMatchesFileID(path, p.old)):
			s.landReplacement(path, p)
		}
	}
}

// Two watched names have separate pending hooks. Move both watches together:
// by the time we see the swap, either inode may already have moved on again.
func (s *sensitiveFileBPF) resolveExchange(path string, p pendingRename, incoming fileid) bool {
	other := s.paths[p.next]
	peer, ok := s.replaced[other]
	if !ok || other == path || peer.old != p.next || peer.next != p.old {
		if p.peer == "" || !sensitivePathMatchesFileID(p.peer, p.old) {
			return false
		}
		// The first hook copies its directory and owner to both slots.
		// Across directories the reverse hook cannot match that watch.
		want := currentWatchValue(p.peer)
		if want.Owner != 0 {
			return false
		}
		if s.objs != nil {
			watch, _, err := s.lookupWatch(p.old)
			if err == nil && watch != want {
				_, err = s.watch(p.old, p.peer)
			}
			if err != nil {
				csmlog.Warn("sensitive_file bpf: cannot verify exchange watch", "err", err)
			}
		}
		if p.dir != 0 && want.Dir != 0 && p.dir != want.Dir && sensitivePathMatchesFileID(path, p.next) {
			s.landReplacement(path, p)
			return true
		}
		return false
	}
	// An original still in place suggests a failed exchange, unless a
	// subsequent rename over that inode landed at the opposite path.
	if (sensitivePathMatchesFileID(path, p.old) || sensitivePathMatchesFileID(other, peer.old)) &&
		(incoming.Ino == 0 || !sensitivePathMatchesFileID(other, incoming)) {
		return false
	}
	delete(s.replaced, path)
	delete(s.replaced, other)
	s.paths[p.next], s.paths[peer.next] = path, other
	s.recordRename(path, p)
	s.recordRename(other, peer)
	return true
}

// An inverse pair may also be two rapid replacements that reused the
// original inode number. Keep both writers and leave the final watch intact.
func (s *sensitiveFileBPF) landBoth(path string, p pendingRename) {
	delete(s.replaced, path)
	s.recordRename(path, p)
	s.retire(p.next, path)
	s.paths[p.old] = path
	s.recordRename(path, pendingRename{next: p.old, dir: p.dir, writer: *p.reverse})
}

func (s *sensitiveFileBPF) landReplacement(path string, p pendingRename) {
	delete(s.replaced, path)
	other := s.paths[p.next]
	if other == path && p.peer != "" && !holdsOwnersCrontab(p.peer) {
		other = p.peer
	}
	if other != "" && other != path && sensitivePathMatchesFileID(other, p.old) {
		s.paths[p.old] = other
	} else {
		s.retire(p.old, path)
	}
	// A later hook can already have given the replacement to another
	// file while this rename was pending.
	if other == "" || other == path || other == p.peer {
		s.paths[p.next] = path
	}
	s.recordRename(path, p)
}

func (s *sensitiveFileBPF) recordRename(path string, p pendingRename) {
	id, writer := p.next, p.writer
	// After a swap the old inode belongs to the peer. A write already
	// queued on it can still carry this name's watch.
	if s.previousPaths[p.old] == path {
		delete(s.previousPaths, p.old)
	}
	// A rename reported in the crontab's own directory passed the kernel's
	// owner check. The replaced file can have had a second link.
	if writer.PID != 0 && ownerCrontabChange(path, writer.UID) && p.dir != currentWatchValue(path).Dir {
		writer = checks.SensitiveWriter{UID: writer.UID}
	}
	// Retiring an earlier inode can race with the kernel reusing its
	// number for this replacement. Restore the watch on the current file.
	if s.objs != nil && sensitivePathMatchesFileID(path, id) {
		if crontabTemp(path) && directCrontab(path) {
			// A queued event can still name a login the refresh retired.
			if s.paths[id] == path {
				s.retire(id, path)
			}
		} else if _, err := s.watch(id, path); err != nil {
			csmlog.Warn("sensitive_file bpf: cannot watch replacement", "err", err)
		}
	}
	r := s.renames[path]
	if writer.PID == 0 && writer.UID != 0 && r == nil {
		return // Leave ordinary crontab changes to the refresh.
	}
	if r == nil {
		r = &sensitiveRename{}
		if s.renames == nil {
			s.renames = map[string]*sensitiveRename{}
		}
		s.renames[path] = r
	} else {
		r.afterRestore = r.latest.PID == 0
		if r.snapshot == (checks.SensitiveFileState{}) {
			r.lastSeen = checks.SensitiveFileState{}
			if !r.afterRestore {
				r.unseen = true
				r.changed(path, nil, "", false)
			}
		}
	}
	r.latest = writer
	r.file, r.displaced, r.snapshot = id, p.displaced, checks.SensitiveFileState{}
	s.confirmRename(path, r)
}

// Keep writer and content together. For equal severities prefer the less
// trusted writer, then the content that vetoes a demotion.
func (r *sensitiveRename) changed(path string, content []byte, digest string, scheduleOnly bool) {
	if r.altered {
		known := r.known(path)
		prev, prevRank := r.writer.ReplacementScore(path, r.worst, known, r.scheduleOnly)
		next, nextRank := r.latest.ReplacementScore(path, content, known, scheduleOnly)
		if prev > next || prev == next && (r.writer.Outranks(r.latest) ||
			!r.latest.Outranks(r.writer) && prevRank > nextRank) {
			return
		}
	}
	r.writer = r.latest
	r.worst, r.worstDigest, r.scheduleOnly = content, digest, scheduleOnly
	r.altered = true
}

// confirmRename takes the snapshot when the rename has landed. The hook runs
// first.
func (s *sensitiveFileBPF) confirmRename(path string, r *sensitiveRename) {
	if r.displaced || r.snapshot != (checks.SensitiveFileState{}) || !sensitivePathMatchesFileID(path, r.file) {
		return
	}
	receipt, reported := s.refreshed[path]
	var versions map[string]string
	if reported {
		versions = make(map[string]string)
	}
	state, contents := checks.NextSensitiveDigestsWithVersions(nil, []string{path}, versions)
	if !sensitivePathMatchesFileID(path, r.file) {
		return
	}
	last := r.lastSeen
	r.snapshot = state[path]
	r.lastSeen = r.snapshot
	if r.latest.PID == 0 {
		return // A restore is a reference, never evidence against CSM.
	}
	content, known := contents[path]
	prev := s.digests[path]
	if live, ok := s.liveReported[path]; ok {
		prev = live
	}
	for i := len(s.pending) - 1; i >= 0; i-- {
		if report := s.pending[i]; report.finding.FilePath == path && report.snapshot.PathIdentity != "" {
			prev = report.snapshot
			break
		}
	}
	// A scan of the baseline cannot account for an intervening change.
	digest := contentOnlyDigest(prev, r.snapshot)
	if known && checks.SensitiveContentManaged(path, content, true) {
		return
	}
	if r.afterRestore && last.PathIdentity != "" && last.PathIdentity != r.snapshot.PathIdentity {
		r.metadata = true
	}
	sameVersion := r.snapshot == prev || r.snapshot.OversizedVersion != "" && r.snapshot.OversizedVersion == prev.OversizedVersion
	if reported && sameVersion && versions[path] == receipt.version && !r.altered && prev == s.digests[path] {
		// A late writer can raise the severity of the very version
		// already reported. A restore can disprove a schedule-only edit.
		if !receipt.upgradedBy(path, r, content, last) {
			return
		}
		r.unseen, r.unread = !known, !known
		r.changed(path, content, "", false)
		return
	}
	switch {
	case !known:
		r.unseen, r.unread = true, true
	case r.snapshot == prev:
		// Returning to the baseline can undo an intervening change.
		// Keep the original evidence on a tie, including its digest.
		if last == prev || last.PathIdentity == "" && !r.altered && !r.afterRestore {
			return
		}
		if r.altered && !r.latest.Outranks(r.writer) && (!r.afterRestore || !r.scheduleOnly || r.snapshot.ScheduleOnlySince(last)) {
			return
		}
		prev = last
	}

	if prev.PathIdentity != "" && prev.PathIdentity != r.snapshot.PathIdentity {
		r.metadata = true
	}
	scheduleOnly := known && r.snapshot.ScheduleOnlySince(prev) && (!r.afterRestore || r.snapshot.ScheduleOnlySince(last))
	r.changed(path, content, digest, scheduleOnly)
}

func (receipt refreshReceipt) upgradedBy(path string, r *sensitiveRename, content []byte, last checks.SensitiveFileState) bool {
	if r.latest.UID != 0 {
		return receipt.severity < alert.Critical
	}
	if receipt.severity >= alert.High || !r.afterRestore && !r.latest.Outranks(receipt.writer) {
		return false
	}
	f, emit := checks.EvaluateSensitiveFileReplaced(path, false, content, r.snapshot.ScheduleOnlySince(last))
	return emit && r.latest.Attribute(f, content, true).Severity > receipt.severity
}

func (r *sensitiveRename) unconfirmed() bool {
	return r.latest.PID != 0 && r.snapshot == (checks.SensitiveFileState{})
}

func (r *sensitiveRename) known(path string) bool {
	return !r.unread && (!checks.SensitiveContentCounts(path) || !r.unseen && r.snapshot != (checks.SensitiveFileState{}))
}

func (r *sensitiveRename) earlierFinding(path string, gone bool) (alert.Finding, bool) {
	known := r.known(path)
	f, emit := checks.EvaluateSensitiveFileReplaced(path, gone, r.worst, known && r.scheduleOnly)
	if !emit {
		return alert.Finding{}, false
	}
	r.about = &r.worstDigest
	return checks.FileChangeEvent(r.writer.Attribute(f, r.worst, known)), true
}

// otherRenames returns a finding for each file that was replaced and has none
// in reported: it is gone, back to what the last refresh saw, or CSM's own, or
// a later write to it was reported.
func (s *sensitiveFileBPF) otherRenames(cur map[string]checks.SensitiveFileState, reported []alert.Finding, kept map[string]*sensitiveRename) []alert.Finding {
	var findings []alert.Finding
	for path, r := range s.renames {
		_, present := cur[path]
		unconfirmed := r.unconfirmed()
		// A queued undo still names the restore in previousPaths. Keep
		// its evidence for as long as that mapping survives.
		if kept != nil && present && r.latest.PID == 0 && cmp.Or(s.paths[r.file], s.previousPaths[r.file]) != "" && !sensitivePathMatchesFileID(path, r.file) {
			// Only the restore is a reference for the queued event. An
			// earlier writer reported in this pass must not go out again.
			kept[path] = &sensitiveRename{latest: r.latest, file: r.file, displaced: r.displaced, snapshot: r.snapshot, lastSeen: r.lastSeen}
		}
		switch {
		case slices.ContainsFunc(reported, func(f alert.Finding) bool { return f.FilePath == path }):
			continue
		case !present && s.incomplete && kept != nil:
			kept[path] = r // it may still be there
			continue
		case !r.altered && !unconfirmed:
			continue // only unchanged or managed versions were seen
		}
		if unconfirmed {
			r.unseen = true
			r.changed(path, nil, "", false)
		}
		if f, emit := r.earlierFinding(path, !present); emit {
			findings = append(findings, f)
		}
	}
	return findings
}

// attribute names the process behind a change that the refresh diff found.
func (s *sensitiveFileBPF) attribute(f alert.Finding, cur checks.SensitiveFileState, contents map[string][]byte) alert.Finding {
	path := f.FilePath
	r := s.renames[path]
	if r == nil {
		return f
	}
	r.about = nil
	if r.unconfirmed() {
		r.unseen = true
		r.changed(path, nil, "", false)
	}
	if !r.altered {
		return f
	}
	content, known := contents[path]
	// A refresh carries forward the last readable digest for an oversized
	// file. The event snapshot has no previous digest to carry forward.
	if cur.OversizedVersion != "" && cur.OversizedVersion == r.snapshot.OversizedVersion {
		cur.ContentDigest, cur.CronSchedule = "", ""
	}
	if cur.PathIdentity != r.snapshot.PathIdentity {
		r.metadata = true
	}
	matched := r.latest.PID != 0 && r.snapshot == cur && sensitivePathMatchesFileID(path, r.file)
	if matched {
		f = checks.FileChangeEvent(r.latest.Attribute(f, content, known && r.known(path)))
		if r.writer == r.latest && bytes.Equal(r.worst, content) &&
			(r.scheduleOnly || !cur.ScheduleOnlySince(s.digests[path])) {
			return f
		}
	}
	// A prior writer cannot lower the severity of a later version, even
	// when the earlier finding would normally win on writer evidence.
	preferEarlier := matched || r.writer.Ancestry == "" || r.worst != nil
	if earlier, emit := r.earlierFinding(path, false); emit && (earlier.Severity > f.Severity ||
		earlier.Severity == f.Severity && preferEarlier) {
		return earlier
	}
	r.about = nil
	return f
}

// Bound the wait for a stalled reader or a ring that never empties.
const sensitiveReaderWait = time.Second

// settleWrites reports the finished writes and those still queued, or the
// refresh diff reports the same content again as an unseen change. A write
// that arrives while the refresh reads the files can still raise a second
// finding. Nothing about the file can tell it from one that was undone in
// between, so it is never left out. It returns the files with events.
func (s *sensitiveFileBPF) settleWrites(events <-chan queuehealth.Work[SensitiveFileEvent], writes sensitiveWrites) map[string]struct{} {
	s.retryWrites()
	changed := make(map[string]struct{})
	caughtUp := func() bool { return true }
	if s.reader != nil {
		// The hook runs before the change lands. What the refresh finds in
		// place is in the ring at least.
		caughtUp = s.reader.CaughtUp()
	}
	drainSensitiveEvents(events, caughtUp, func(ev SensitiveFileEvent) {
		// A cross-directory exchange can have only one hook. Its
		// other name needs a fresh comparison as well.
		other := s.paths[fileid{Dev: ev.Dev, Ino: ev.Ino}]
		if path := s.receive(writes, ev); path != "" {
			changed[path] = struct{}{}
			if ev.Replaced != 0 && other != "" {
				changed[other] = struct{}{}
			}
		}
	})
	// The refresh compares replacements with all their linked units.
	// Comparing a link alone here can report its new target twice.
	maps.Copy(changed, s.evaluateBatch(writes.settle))
	return changed
}

func drainSensitiveEvents(events <-chan queuehealth.Work[SensitiveFileEvent], caughtUp func() bool, receive func(SensitiveFileEvent)) {
	if !caughtUp() {
		poll := time.NewTicker(time.Millisecond)
		defer poll.Stop()
		for deadline := time.Now().Add(sensitiveReaderWait); time.Now().Before(deadline) && !caughtUp(); {
			select {
			case work, ok := <-events:
				if !ok {
					return // unread kernel records are counted at shutdown
				}
				work.Process(receive)
			case <-poll.C:
			}
		}
	}
	// Take the length after the reader has queued the last record. Later
	// traffic belongs to the event loop and must not extend the refresh.
	for range len(events) {
		work := <-events
		work.Process(receive)
	}
}

// A batch can include both sides of a rename. Check replacements only
// after every writer has had a chance to report the current inode, whatever
// order the map of writers happens to visit them in.
func (s *sensitiveFileBPF) evaluateBatch(batch func(sensitiveEvaluate)) map[string]struct{} {
	s.resolveReplacements(false)
	for path, r := range s.renames {
		s.confirmRename(path, r)
	}
	replaced := make(map[string]struct{})
	remember := func(path string) { replaced[path] = struct{}{} }
	batch(func(ev SensitiveFileEvent, last checks.SensitiveWrite, settled bool) checks.SensitiveWrite {
		return s.evaluateWrite(ev, last, settled, remember)
	})
	return replaced
}

func (s *sensitiveFileBPF) reportBatch(batch func(sensitiveEvaluate)) {
	for path := range s.evaluateBatch(batch) {
		s.reportReplacement(path)
	}
}

func (s *sensitiveFileBPF) reportWrite(ev SensitiveFileEvent, last checks.SensitiveWrite, settled bool) checks.SensitiveWrite {
	return s.evaluateWrite(ev, last, settled, s.reportReplacement)
}

func (ev SensitiveFileEvent) watch() bpfprog.SensitiveFileWatchedFile {
	return bpfprog.SensitiveFileWatchedFile{Dir: ev.Dir, Owner: ev.Owner}
}

// Compare watches only to distinguish competing names. A single name
// survives changes to the directory, link target or number of links.
func (ev SensitiveFileEvent) isAbout(path string) bool {
	return path != "" && (ev.Dir == 0 || currentWatchValue(path) == ev.watch())
}

// A second event on the replacement proves the hook installed its watch.
// The peer's own watch, or its removal by the owner, puts the refresh
// after that hook. A pending swap would still have the copied watch.
func (s *sensitiveFileBPF) peerReused(path string, p pendingRename, ev SensitiveFileEvent) bool {
	if ev.Dir == 0 || s.objs == nil || s.previousPaths == nil || !ev.isAbout(path) {
		return false
	}
	peer := currentWatchValue(p.peer)
	if peer == ev.watch() {
		return false
	}
	watch, ok, err := s.lookupWatch(p.next)
	if err != nil {
		csmlog.Warn("sensitive_file bpf: cannot verify peer watch", "err", err)
		return false
	}
	return !ok || watch == peer
}

// The hook copies the replaced file's watch. A later write on the new
// inode can already be in the queue when the link changes again.
func (s *sensitiveFileBPF) followPrevious(id fileid, path string, ev SensitiveFileEvent) {
	s.previousPaths[id] = path
	if s.previousWatches != nil {
		s.previousWatches[id] = ev.watch()
	}
}

// eventPath returns the watched path ev is about, or "". A renamed file takes
// over the path of the one it replaced, whatever its inode was before.
func (s *sensitiveFileBPF) eventPath(ev SensitiveFileEvent) string {
	id := fileid{Dev: ev.Dev, Ino: ev.Ino}
	known := id
	if ev.Replaced != 0 {
		known.Ino = ev.Replaced
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	path := s.paths[known]
	previous := s.previousPaths[known]
	now := s.paths[id]
	if ev.Dir != 0 && ev.Replaced != 0 && now != "" && (path != "" || previous != "") &&
		!ev.isAbout(path) && !ev.isAbout(previous) && ev.isAbout(now) {
		// The refresh has followed this rename already. The names of the
		// replaced number are from other uses of it.
		return now
	}
	if previous != "" && path != previous {
		if ev.Replaced != 0 && path != "" && now == previous {
			// Both hooks in one directory can carry the first owner's
			// watch. The opposite move confirms the swap even if a later
			// replacement has already landed.
			r := s.renames[path]
			paired := s.previousPaths[id] == path || r != nil && r.file == known && r.latest.PID == ev.PID
			watch := currentWatchValue(previous)
			if paired && watch.Dir == ev.Dir ||
				(ev.Dir == 0 || watch == ev.watch()) && sensitivePathMatchesFileID(previous, id) {
				delete(s.previousPaths, known)
				return previous
			}
		}
		if path != "" && !ev.isAbout(previous) && (ev.isAbout(path) || ev.watch() != s.previousWatches[known]) {
			previous = ""
		} else if !ev.isAbout(path) && (path != "" || now != "" && now != previous) {
			// Either number can already belong to another live file.
			// Follow the queued rename in the old inventory only.
			if ev.Replaced != 0 {
				delete(s.previousPaths, known)
				if now != previous {
					s.followPrevious(id, previous, ev)
				}
			}
			return previous
		}
	}
	if peer := s.previousPaths[id]; ev.Replaced != 0 && previous != "" && peer != "" && peer != previous &&
		(path == peer && sensitivePathMatchesFileID(peer, known) || now == previous && sensitivePathMatchesFileID(previous, id)) {
		// The inventory already followed at least one side of the swap.
		// The other may have moved on, with its event still queued.
		if now == "" {
			s.paths[id] = previous
		}
		if path == "" {
			s.paths[known] = peer
		}
		return previous
	}
	path = cmp.Or(path, previous)
	if path == "" {
		// The same pair of numbers can come back after the refresh or a
		// flush settled its first use. The file in place tells whose it is.
		if ev.Dir != 0 && ev.Replaced != 0 && id != known && ev.isAbout(now) && sensitivePathMatchesFileID(now, id) {
			return now
		}
		return ""
	}
	if p, ok := s.replaced[path]; ok && p.peer != "" && p.next == known {
		// Before the exchange lands, each file still has its original
		// name. Afterwards only the matching reverse hook names the peer.
		atPeer := p.old == id && p.pid == ev.PID && p.writer.UID == ev.UID
		if sensitivePathMatchesFileID(path, p.old) {
			atPeer = sensitivePathMatchesFileID(p.peer, known) || sensitivePathMatchesFileID(p.peer, id)
		}
		if atPeer {
			if id != p.old && s.peerReused(path, p, ev) {
				delete(s.replaced, path)
				s.paths[known] = p.peer
				s.recordRename(path, p)
				if s.paths[id] != path {
					s.followPrevious(id, path, ev)
				}
				return path
			}
			if ev.Replaced == 0 {
				return p.peer
			}
			path = p.peer
			s.paths[known] = path
		}
	}
	if p, ok := s.replaced[path]; ok && s.resolveExchange(path, p, id) {
		path = s.paths[known]
	}
	if p, ok := s.replaced[path]; ok {
		overNext := ev.Replaced != 0 && known == p.next
		switch {
		case p.reverse != nil:
			// A rename over the second inode proves that it was in place.
			if sensitivePathMatchesFileID(path, p.next) || known == p.next && (ev.Replaced != 0 || !sensitivePathMatchesFileID(path, p.old)) {
				s.landReplacement(path, p)
			} else {
				s.landBoth(path, p)
			}
			if s.paths[known] != path {
				return "" // queued on the displaced inode
			}
		case overNext && id == p.old && ev.PID == p.pid && ev.UID == p.writer.UID && !ownerCrontabChange(path, ev.UID):
			// A same-directory exchange can report its reverse hook on
			// the provisional watch. Both events can also arrive late.
			return path
		case ev.Replaced != 0 && known == p.old:
			// A replacement at the opposite name confirms an exchange
			// even when only one direction reached us.
			if p.peer != "" && id != p.next && sensitivePathMatchesFileID(path, p.next) &&
				(sensitivePathMatchesFileID(p.peer, p.old) || sensitivePathMatchesFileID(p.peer, id)) {
				s.paths[known] = p.peer
				s.landReplacement(path, p)
				path = p.peer
				break
			}
			// A second rename over the original proves the first failed.
			delete(s.replaced, path)
			if p.next != id && s.paths[p.next] == path {
				if p.peer != "" && sensitivePathMatchesFileID(p.peer, p.next) {
					s.paths[p.next] = p.peer
				} else {
					s.retire(p.next, path)
				}
			}
		case overNext, !sensitivePathMatchesFileID(path, p.old):
			// A second rename over the intermediate file proves the first
			// landed. If the original is still here, that number came
			// back for this path while both events were queued.
			if prior := s.previousPaths[p.old]; overNext && id != p.old && prior != path && ev.isAbout(prior) &&
				sensitivePathMatchesFileID(path, p.old) {
				delete(s.replaced, path)
				path = prior
			}
			s.landReplacement(path, p)
			if known == p.old {
				path = s.paths[known]
				if path == "" {
					return ""
				}
				if peer, ok := s.replaced[path]; ok && peer.next == known && peer.old == p.next {
					s.landReplacement(path, peer)
				}
			}
		case known == p.next:
			return "" // the temporary file is not the watched file
		}
	}
	if ev.Replaced == 0 {
		// A temporary file that becomes a crontab can still carry a
		// watch from another directory when the owner writes to it.
		if ev.Dir != 0 && ownerCrontabChange(path, ev.UID) && ev.Dir != currentWatchValue(path).Dir {
			return ""
		}
		return path
	}
	if id == known {
		return ""
	}
	other := s.paths[id]
	atNext := sensitivePathMatchesFileID(path, id)
	peer := other != "" && other != path
	// When neither inode remains, the next event can still disambiguate
	// an exchange from a pair of successive renames.
	if !atNext || peer {
		if s.replaced == nil {
			s.replaced = map[string]pendingRename{}
		}
		p := pendingRename{old: known, next: id, dir: ev.Dir, pid: ev.PID, displaced: !atNext && !sensitivePathMatchesFileID(path, known)}
		if peer {
			// If only one direction can report, route later writes
			// through the pending rename until the names settle.
			p.peer = other
			watch := currentWatchValue(other)
			if s.replaced[other].next == known || watch.Owner == 0 && (ev.Dir == 0 || watch == ev.watch()) &&
				(sensitivePathMatchesFileID(other, id) || sensitivePathMatchesFileID(other, known)) {
				s.replaced[path] = p
				return path
			}
		}
		s.replaced[path] = p
	} else {
		s.retire(known, path)
	}
	if other == "" && s.currentWatches != nil {
		s.currentWatches[id] = ev.watch()
	}
	s.paths[id] = path
	return path
}

func (a sensitiveAncestor) matchesProcess() bool {
	started, ok := rootProcessClock.StartTimeFromBootNS(a.Start)
	if !ok {
		return false
	}
	now, alive := processStartedAt(int(a.PID))
	return alive && now.Equal(started)
}

// fromCSM reports whether this daemon, or a program it started, is the writer.
// A program can change users, so only a chain of root processes counts.
func (ev SensitiveFileEvent) fromCSM() bool {
	for _, a := range ev.chain() {
		if !a.Root {
			break
		}
		if a.PID == ownPID {
			return a.matchesProcess()
		}
	}
	return false
}

// chain is the process behind a rename and its ancestors.
func (ev SensitiveFileEvent) chain() [1 + sensitiveAncestors]sensitiveAncestor {
	chain := [1 + sensitiveAncestors]sensitiveAncestor{{Start: ev.Start, PID: ev.PID, Root: ev.Root}}
	copy(chain[1:], ev.Ancestors[:])
	return chain
}

// The kernel proved pid was root at the rename. Use procfs to identify it,
// and to check credentials only above the captured chain.
func liveRenameAncestry(pid uint32, limit int) string {
	roots := panelToolRoots()
	p, err := readProcStatus(int32(pid), roots) // #nosec G115 -- Linux task IDs fit in a signed pid_t.
	if err != nil {
		return ""
	}
	ev := readProcAncestry(p.ppid, roots, limit-1)
	switch {
	case p.panelTool || ev.panelTool:
		return panelToolAncestryReason
	case isPackageManagerComm(p.comm) || ev.packageManager:
		return pkgAncestryReason
	}
	return ""
}

// Check each captured process separately. A walk starting at its child
// must not bypass a missing or mismatched start time. Only extend the
// walk beyond the last slot of a full kernel snapshot. The kernel recorded
// who was root, so a process that has exited can still end the chain.
func (ev SensitiveFileEvent) provenance() string {
	for i, a := range ev.chain() {
		if !a.Root {
			return ""
		}
		if a.PID <= 1 || a.Start == 0 {
			continue
		}
		limit := 1
		if i == sensitiveAncestors {
			limit = maxAncestryDepth
		}
		reason := renameAncestry(a.PID, limit)
		if reason == "" || reason == pkgAncestryReason && !tmpExecPkgWindow(time.Now()) {
			continue
		}
		// Check last so the PID cannot have changed hands during the read.
		if a.matchesProcess() {
			return reason
		}
	}
	return ""
}

func (s *sensitiveFileBPF) evaluateWrite(ev SensitiveFileEvent, last checks.SensitiveWrite, settled bool, replaced func(string)) checks.SensitiveWrite {
	eventID := fileid{Dev: ev.Dev, Ino: ev.Ino}
	path := ev.Path
	matchesBefore := sensitivePathMatchesFileID(path, eventID)
	state, contents := checks.NextSensitiveDigests(nil, []string{path})
	matchesAfter := sensitivePathMatchesFileID(path, eventID)
	content, contentKnown := contents[path]
	stableEventPath := matchesBefore && matchesAfter
	if !stableEventPath {
		if settled {
			// A replacement needs its own path-based finding even when
			// shutdown prevents the next scheduled refresh.
			replaced(path)
		}
		if last.Check != "" && !last.Held {
			last.RecheckAncestry()
			return last
		}
		// The event belongs to an inode that is no longer at this path.
		// Evaluate without content-based suppression, and do not let
		// replacement bytes suppress the path-based refresh finding.
		content = nil
		contentKnown = false
	}
	write, emit := checks.EvaluateSensitiveFileRewrite(last, path, ev.UID, ev.PID, ev.Comm, content, contentKnown)
	if emit && stableEventPath && state[path].OversizedVersion != "" && checks.IsRootPersistence(path) {
		if write.Severity < alert.High {
			write.Severity = alert.High
		}
		write.Message = "File is too large to check: " + path
		write.DedupKey += " version=" + state[path].OversizedVersion
	}
	if !emit {
		last.RecheckAncestry()
		return last
	}
	if !last.Held && sensitiveWriteRepeats(last.Finding, write.Finding, settled) {
		// Nothing new to report, but keep what this look at the writer proved.
		write.Finding = last.Finding
		return write
	}
	if !settled && last.FilePath == "" && (checks.JudgedByScheduledCheck(path) || checks.IsRootPersistence(path)) {
		// The hook runs before the bytes land. Reporting now and again for the
		// finished content would raise two findings for one change. The next
		// flush reports, also while the writer goes on, with the ancestry
		// proven here.
		write.Held = true
		return write
	}
	report := sensitiveReport{finding: write.Finding}
	if stableEventPath {
		report.snapshot = state[path]
		if r := s.renames[path]; r != nil {
			r.lastSeen = report.snapshot
		}
	}
	s.offerWrite(report)
	return write
}

func (s *sensitiveFileBPF) reportReplacement(path string) {
	// Settling an older write must not consume a recorded rename.
	if _, waiting := s.replaced[path]; waiting || s.renames[path] != nil {
		return
	}
	prev := s.digests[path]
	current, contents := checks.SensitiveEventDigests(s.digests, []string{path})
	if current[path].PathIdentity == "" || s.pendingChange(path, current[path]) {
		return
	}
	for _, f := range checks.DiffSensitiveWatchset(s.digests, current, contents, s.liveReported) {
		s.offerWrite(sensitiveReport{finding: f, snapshot: current[path], replaceFrom: &prev})
	}
}

// Leave the baseline unchanged while the matching report awaits delivery.
// Only root persistence paths accept a live write as their first reference.
func (s *sensitiveFileBPF) pendingChange(path string, snapshot checks.SensitiveFileState) bool {
	_, known := s.digests[path]
	for i := range s.pending {
		r := &s.pending[i]
		if r.finding.FilePath == path && r.snapshot == snapshot && (known || r.replaceFrom != nil || checks.IsRootPersistence(path)) {
			return true
		}
	}
	return false
}

// Keep the exact finding and state together across backpressure. Re-reading
// the path on retry could report a later file under the original writer.
type sensitiveReport struct {
	finding     alert.Finding
	snapshot    checks.SensitiveFileState
	replaceFrom *checks.SensitiveFileState
	rename      *sensitiveRename
}

func (s *sensitiveFileBPF) sendWrite(r sensitiveReport) bool {
	path := r.finding.FilePath
	previous := s.digests[path]
	if live, ok := s.liveReported[path]; ok && r.replaceFrom == nil {
		previous = live
	}
	digest := r.rename.describes(previous, r.snapshot)
	if !checks.ReportWatchedChange(sensitiveFileCfg(s.cfg), s.store, r.finding, digest, func(f alert.Finding) bool {
		return alert.TryEnqueueRetained(s.alertCh, f)
	}) {
		return false
	}
	s.acceptWrite(r)
	return true
}

func (s *sensitiveFileBPF) acceptWrite(r sensitiveReport) {
	path := r.finding.FilePath
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.replaceFrom != nil {
		// A retry may outlive the baseline it was compared against.
		if s.digests[path] == *r.replaceFrom {
			s.digests[path] = r.snapshot
			checks.SaveRootReference(s.store, path, r.snapshot)
			delete(s.liveReported, path)
		}
	} else if (r.snapshot.ContentDigest != "" || r.snapshot.OversizedVersion != "") && r.snapshot.PathIdentity != "" {
		s.liveReported[path] = r.snapshot
		checks.SaveRootReference(s.store, path, r.snapshot)
	}
}

func (s *sensitiveFileBPF) offerWrite(r sensitiveReport) {
	s.retryWrites()
	if len(s.pending) == 0 && s.sendWrite(r) {
		return
	}
	// Bound retry memory by the existing ingest capacity. If the dispatcher
	// stays blocked, use the same persistent replay as at shutdown.
	if len(s.pending) >= max(1, cap(s.alertCh)) {
		s.parkWrites()
	}
	s.pending = append(s.pending, r)
}

func (s *sensitiveFileBPF) retryWrites() {
	for len(s.pending) != 0 && s.sendWrite(s.pending[0]) {
		s.pending[0] = sensitiveReport{}
		s.pending = s.pending[1:]
	}
}

func (s *sensitiveFileBPF) flushWrites(writes sensitiveWrites) {
	s.retryWrites()
	s.reportBatch(writes.flush)
}

func (s *sensitiveFileBPF) finishWrites(writes sensitiveWrites) {
	s.resolveReplacements(true)
	s.reportBatch(writes.settle)
	s.retryWrites()
	// The next startup baselines account files silently. Finish the last
	// interval now, with the same comparison and replay as a settled write.
	if len(s.renames) != 0 {
		_, present := s.watchTargets(slices.Collect(maps.Keys(s.renames)), true)
		cur, contents := checks.SensitiveEventDigests(s.digests, present)
		// Reports already queued ahead of the rename go to the same
		// destination, including when both must be parked for replay.
		live := make(map[string]checks.SensitiveFileState)
		maps.Copy(live, s.liveReported)
		for _, report := range s.pending {
			if report.snapshot.PathIdentity != "" {
				live[report.finding.FilePath] = report.snapshot
			}
		}
		for _, f := range s.refreshFindings(s.digests, cur, contents, live, nil) {
			path := f.FilePath
			prev := s.digests[path]
			s.offerWrite(sensitiveReport{finding: f, snapshot: cur[path], replaceFrom: &prev, rename: s.renames[path]})
		}
		s.renames = nil
	}
	s.parkWrites()
}

func (s *sensitiveFileBPF) parkWrites() {
	if len(s.pending) == 0 {
		return
	}
	batch := make([]alert.Finding, len(s.pending))
	for i, r := range s.pending {
		batch[i] = r.finding
		if checks.IsRootPersistence(r.finding.FilePath) {
			// Parking bypasses normal delivery through ReportWatchedChange.
			batch[i] = checks.FileChangeEvent(r.finding)
		}
	}
	pending := s.pending
	s.pending = nil
	if s.store != nil {
		s.store.AppendHistory(batch)
		if err := s.store.AppendPendingFindings(batch); err == nil {
			for _, r := range pending {
				if checks.IsRootPersistence(r.finding.FilePath) {
					s.acceptWrite(r)
				}
			}
			return
		} else {
			csmlog.Warn("sensitive_file bpf: cannot park findings", "err", err)
		}
	}
	alert.RecordQueueLoss(s.alertCh, uint64(len(batch)))
	csmlog.Warn("sensitive_file bpf: alert channel full, lost findings", "count", len(batch))
}

func sensitivePathMatchesFileID(path string, want fileid) bool {
	var st syscall.Stat_t
	return syscall.Stat(path, &st) == nil && want.matches(&st)
}

func (s *sensitiveFileBPF) emitFinding(f alert.Finding) bool {
	if alert.TryEnqueue(s.alertCh, f) {
		return true
	} else {
		csmlog.Warn("sensitive_file bpf: alert channel full, dropping finding")
		return false
	}
}

func (s *sensitiveFileBPF) refreshInterval() time.Duration {
	if d := s.cfg.Detection.SensitiveFilesPollInterval; d > 0 {
		return d
	}
	return 5 * time.Minute
}
