//go:build linux && bpf

package daemon

import (
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf/link"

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
	link         io.Closer
	reader       *bpf.Reader[SensitiveFileEvent]
	alertCh      chan<- alert.Finding
	cfg          *config.Config
	count        atomic.Uint64
	store        *state.Store
	pending      []sensitiveReport
	initialPaths []string
	incomplete   bool

	// paths resolves a ringbuf event's dev+inode back to a watchset path.
	// digests tracks per-path content identity across refreshes; it is keyed
	// by path, not inode, because an atomic rewrite gives the same path a new
	// inode and that is a modification, not a new file.
	// liveReported collects exact file states whose LSM findings reached the
	// alert pipeline, so the digest diff suppresses only the same write.
	mu            sync.RWMutex
	paths         map[fileid]string
	previousPaths map[fileid]string
	digests       map[string]checks.SensitiveFileState
	liveReported  map[string]checks.SensitiveFileState
}

type fileid struct {
	Dev uint64
	Ino uint64
}

func startSensitiveFileBPF(_ context.Context, alertCh chan<- alert.Finding, cfg *config.Config) (*sensitiveFileBPF, error) {
	if missing := bpf.Probe().MissingLSMFeatures(true, true); missing != "" {
		return nil, bpf.Unsupported(missing)
	}

	objs := &bpfprog.SensitiveFileObjects{}
	if err := bpfprog.LoadSensitiveFileObjects(objs, nil); err != nil {
		return nil, fmt.Errorf("load BPF objects: %w", err)
	}

	l, err := link.AttachLSM(link.LSMOptions{Program: objs.CsmFilePerm})
	if err != nil {
		_ = objs.Close()
		return nil, fmt.Errorf("attach lsm/file_permission: %w", err)
	}

	reader, err := bpf.NewReader[SensitiveFileEvent](objs.Events, objs.QueueStats, decodeSensitiveFileEvent)
	if err != nil {
		_ = l.Close()
		_ = objs.Close()
		return nil, fmt.Errorf("ringbuf reader: %w", err)
	}

	s := &sensitiveFileBPF{
		objs:         objs,
		link:         l,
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

func (s *sensitiveFileBPF) initializeWatchset() error {
	if err := s.refreshWatchset(false); err != nil {
		_ = s.reader.Close()
		_ = s.link.Close()
		_ = s.objs.Close()
		return fmt.Errorf("populate watchset: %w", err)
	}
	return nil
}

// sensitiveTargets returns the files whose writes the hook reports, and all the
// paths that exist. Only regular files are hooked: a masked unit is a link to
// /dev/null, which the whole host writes to.
func sensitiveTargets(paths []string) (hooked map[fileid]string, present []string) {
	hooked = make(map[fileid]string)
	links := checks.RootWatchLinks(paths)
	for _, p := range paths {
		var st syscall.Stat_t
		if err := syscall.Lstat(p, &st); err != nil {
			continue
		}
		present = append(present, p)
		linked := st.Mode&syscall.S_IFMT == syscall.S_IFLNK
		if linked && (links[p].Watched != "" || syscall.Stat(p, &st) != nil) {
			continue
		}
		if st.Mode&syscall.S_IFMT == syscall.S_IFREG {
			id := fileid{Dev: kernelDeviceID(uint64(st.Dev)), Ino: st.Ino}
			// A write belongs to the file, not to a link that enables it.
			if _, taken := hooked[id]; !taken || !linked {
				hooked[id] = p
			}
		}
	}
	return hooked, present
}

func (s *sensitiveFileBPF) refreshWatchset(reportNew bool) error {
	paths, complete := checks.SensitiveInventory()
	s.incomplete = !complete
	next, present := sensitiveTargets(paths)

	// Free obsolete slots before inserting replacements. A full inode map
	// must not prevent the path comparison of an already running watcher.
	for id := range s.paths {
		if _, ok := next[id]; !ok {
			key := bpfprog.SensitiveFileFileid{Dev: id.Dev, Ino: id.Ino}
			_ = s.objs.Watched.Delete(&key)
		}
	}
	var updateErr error
	for id := range next {
		if _, ok := s.paths[id]; ok {
			continue
		}
		key := bpfprog.SensitiveFileFileid{Dev: id.Dev, Ino: id.Ino}
		one := uint32(1)
		if err := s.objs.Watched.Update(&key, &one, 0); err != nil {
			updateErr = fmt.Errorf("update watched map: %w", err)
			if !reportNew {
				return updateErr
			}
			delete(next, id)
		}
	}
	digests := s.digests
	if reportNew {
		digests = s.refreshDigests(present, true)
	} else {
		// The backend selector gives us the state store after attachment.
		s.initialPaths = present
	}
	s.publishWatchset(next, digests)
	return updateErr
}

func (s *sensitiveFileBPF) publishWatchset(next map[fileid]string, digests map[string]checks.SensitiveFileState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Events queued during the refresh can name an inode we just unhooked.
	// The next pre-refresh drain settles them before this map is retired.
	s.previousPaths, s.paths = s.paths, next
	s.digests = digests
}

func (s *sensitiveFileBPF) refreshDigests(present []string, reportNew bool) map[string]checks.SensitiveFileState {
	// Startup and the event loop serialize all digest changes. Hashing reads
	// every watchset file, so it happens outside the lock.
	s.mu.RLock()
	prevDigests := s.digests
	s.mu.RUnlock()

	if !reportNew {
		prevDigests = checks.RootReferences(s.store)
	}
	started := time.Now()
	digests, contents := checks.NextSensitiveDigests(prevDigests, present)

	// Run handles BPF events and refresh ticks in the same select loop, so no
	// event handler can update this set during the hashing pass. Snapshot after
	// hashing to keep that sequencing explicit.
	s.mu.Lock()
	liveReported := s.liveReported
	s.liveReported = map[string]checks.SensitiveFileState{}
	s.mu.Unlock()

	var newFindings []alert.Finding
	if reportNew {
		newFindings = checks.DiffSensitiveWatchset(prevDigests, digests, contents, liveReported)
		var quiet []string
		for path := range contents {
			if prevDigests[path] == digests[path] {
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
		digest := contentOnlyDigest(prevDigests[f.FilePath], digests[f.FilePath])
		if !s.pendingChange(f.FilePath, digests[f.FilePath]) &&
			checks.ReportWatchedChange(sensitiveFileCfg(s.cfg), s.store, f, digest, s.emitFinding) {
			continue
		}
		// Do not absorb a finding that never reached the alert pipeline. Keeping
		// the old state makes the next refresh retry it.
		if live, ok := liveReported[f.FilePath]; ok && checks.IsRootPersistence(f.FilePath) {
			digests[f.FilePath] = live
		} else if prev, ok := prevDigests[f.FilePath]; ok {
			digests[f.FilePath] = prev
		} else {
			delete(digests, f.FilePath)
		}
	}
	if s.incomplete {
		for path, prior := range prevDigests {
			if _, ok := digests[path]; !ok {
				digests[path] = prior
			}
		}
	}
	checks.SaveRootReferences(s.store, prevDigests, digests, !s.incomplete)
	return digests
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
		_ = s.link.Close()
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
			s.settleWrites(eventsCh, writes)
			if err := s.refreshWatchset(true); err != nil {
				csmlog.Warn("sensitive_file bpf: watchset refresh failed", "err", err)
			}
		case work, ok := <-eventsCh:
			if !ok {
				return
			}
			work.Process(func(ev SensitiveFileEvent) {
				s.count.Add(1)
				writes.add(ev, s.reportWrite)
			})
		}
	}
}

// settleWrites reports the finished writes and those still queued, or the
// refresh diff reports the same content again as an unseen change. A write
// that arrives while the refresh reads the files can still raise a second
// finding. Nothing about the file can tell it from one that was undone in
// between, so it is never left out.
func (s *sensitiveFileBPF) settleWrites(events <-chan queuehealth.Work[SensitiveFileEvent], writes sensitiveWrites) {
	s.retryWrites()
	for range len(events) {
		work, ok := <-events
		if !ok {
			break
		}
		work.Process(func(ev SensitiveFileEvent) {
			s.count.Add(1)
			writes.add(ev, s.reportWrite)
		})
	}
	s.reportBatch(writes.settle)
}

// A batch can include both sides of a rename. Check replacements only
// after every writer has had a chance to report the current inode, whatever
// order the map of writers happens to visit them in.
func (s *sensitiveFileBPF) reportBatch(batch func(sensitiveEvaluate)) {
	replaced := make(map[string]struct{})
	remember := func(path string) { replaced[path] = struct{}{} }
	batch(func(ev SensitiveFileEvent, last checks.SensitiveWrite, settled bool) checks.SensitiveWrite {
		return s.evaluateWrite(ev, last, settled, remember)
	})
	for path := range replaced {
		s.reportReplacement(path)
	}
}

func (s *sensitiveFileBPF) reportWrite(ev SensitiveFileEvent, last checks.SensitiveWrite, settled bool) checks.SensitiveWrite {
	return s.evaluateWrite(ev, last, settled, s.reportReplacement)
}

func (s *sensitiveFileBPF) evaluateWrite(ev SensitiveFileEvent, last checks.SensitiveWrite, settled bool, replaced func(string)) checks.SensitiveWrite {
	eventID := fileid{Dev: ev.Dev, Ino: ev.Ino}
	s.mu.RLock()
	path := s.paths[eventID]
	if path == "" {
		path = s.previousPaths[eventID]
	}
	s.mu.RUnlock()
	if path == "" {
		// Inode was just unwatched; skip rather than emit a path-less finding.
		return last
	}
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
	if !emit || !last.Held && sensitiveWriteRepeats(last.Finding, write.Finding, settled) {
		return last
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
	}
	s.offerWrite(report)
	return write
}

func (s *sensitiveFileBPF) reportReplacement(path string) {
	prev := s.digests[path]
	current, contents := checks.NextSensitiveDigests(s.digests, []string{path})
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
}

func (s *sensitiveFileBPF) sendWrite(r sensitiveReport) bool {
	path := r.finding.FilePath
	previous := s.digests[path]
	if live, ok := s.liveReported[path]; ok && r.replaceFrom == nil {
		previous = live
	}
	digest := contentOnlyDigest(previous, r.snapshot)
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
	s.reportBatch(writes.settle)
	s.retryWrites()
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
	if err := syscall.Stat(path, &st); err != nil {
		return false
	}
	return fileid{Dev: kernelDeviceID(uint64(st.Dev)), Ino: st.Ino} == want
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
