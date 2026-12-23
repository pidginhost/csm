package daemon

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/maillog"
	"github.com/pidginhost/csm/internal/metrics"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/obs"
)

// Lines written while the daemon was down are read once at start, before any
// live reading: from every log at once, in the order they were written, with
// logNow at the time of the line. The detectors then count them as they would
// have when they were written, not as one burst at start.

// logBacklogMaxBytes bounds what one log adds to a start; the newest lines
// are kept. A variable for tests.
var logBacklogMaxBytes int64 = 8 << 20

const (
	// journalBacklogMaxEntries bounds a journal, whose entries cost far more
	// to read than a file's lines.
	journalBacklogMaxEntries = 50000
	// maxRotatedLogs bounds how many rotated files are searched for the rest
	// of a log.
	maxRotatedLogs = 64
	// replayFresh is the age past which a replayed finding must not stand in
	// for a later one. Half the time evidence can justify a block leaves the
	// rest to reach the dispatcher, which a baseline scan can hold.
	replayFresh = admission.RootFreshness / 2
)

// replayClock is the time of the line being replayed; nil once live.
var replayClock atomic.Pointer[time.Time]

// logNow is the time detectors count a log line at: now, or during a replay
// the time the line was written.
func logNow() time.Time {
	if at := replayClock.Load(); at != nil {
		return *at
	}
	return time.Now()
}

func logReplaying() bool { return replayClock.Load() != nil }

// replayTooOldToAct reports whether evidence logged at at is replayed and too
// old to act on. The finding is still reported.
func replayTooOldToAct(at time.Time) bool {
	return logReplaying() && time.Since(at) > admission.RootFreshness
}

// setReplayIdentity keeps an old replayed finding apart from a recent one it
// shares its key with. Batches keep the first of a key and automatic blocks
// refuse old evidence, so the old one would shield an attack still going on.
// Findings from a log any local user can write never block, and the scheduled
// scans must recognise them as the ones they build themselves.
func setReplayIdentity(f *alert.Finding, producer admission.ProducerID, at time.Time) {
	const prefix = "backlog:"
	if logReplaying() && time.Since(at) > replayFresh && !checks.ProducerWritableLog(producer) && !strings.HasPrefix(f.DedupKey, prefix) {
		f.DedupKey = prefix + f.Key()
	}
}

// backlogTime is when a replayed line was written, by the server's own stamp.
// A line without one, or stamped in the future, is undated.
func backlogTime(producer admission.ProducerID, line string, now time.Time) (time.Time, bool) {
	var at time.Time
	var ok bool
	switch producer {
	case checks.ProducerAccessLog:
		at, ok = checks.AccessLogTime(line)
	case checks.ProducerModSecLog:
		at, ok = modsec.ErrorLogTime(line)
	case checks.ProducerCpanelAccessLog:
		at, ok = checks.CPanelAccessLogTime(line)
	default:
		at, ok = logLineTime(line, now)
	}
	if !ok || at.After(now.Add(time.Second)) {
		return time.Time{}, false
	}
	return at, true
}

// logPart is one file of a backlog and where to read it from.
type logPart struct {
	f      *os.File
	id     logFileID
	offset int64
	size   int64
}

// logBacklog is what a watcher has to read before it goes live.
type logBacklog struct {
	parts []logPart // oldest first; the last is the file being followed
	// handledUntil: lines dated up to here may have been handled before the
	// restart. The first later line ends the doubt, as logs grow in order.
	handledUntil time.Time
	// last is the latest time read so far, the best guess for an undated line.
	last time.Time
	// next waits for the turn of a line written at at; false means stop.
	next func(at time.Time) bool
	stop <-chan struct{}
}

// date returns the time to count line at, whether the line itself says so,
// and whether it may have been handled before the restart.
func (b *logBacklog) date(producer admission.ProducerID, line string) (at time.Time, dated, handled bool) {
	at, dated = backlogTime(producer, line, time.Now())
	if !b.handledUntil.IsZero() {
		if !dated || !at.After(b.handledUntil) {
			return at, dated, true
		}
		b.handledUntil = time.Time{}
	}
	if !dated {
		return b.last, false, false
	}
	if at.After(b.last) {
		b.last = at
	}
	return at, true, false
}

func (b *logBacklog) closeFiles() {
	for _, p := range b.parts {
		_ = p.f.Close()
	}
}

// openLogBacklog finds what the log at path holds past pos: the rest of the
// file pos names, also under the name rotation gave it, then every later
// file. base is the name rotated files start with.
func openLogBacklog(path, base string, pos logPosition, boot string, open func(string) (*os.File, error)) (*logBacklog, error) {
	cur, info, err := openLogPart(path, open)
	if err != nil {
		return nil, err
	}
	b := &logBacklog{last: pos.At, handledUntil: pos.maybeHandledUntil(boot)}
	if pos.matches(cur.f, info) {
		cur.offset = pos.Offset
		b.parts = []logPart{cur}
	} else {
		rotated, found := openRotatedParts(filepath.Dir(path), base, info, pos)
		if !found {
			csmlog.Warn("the log was replaced while CSM was down and its unread rest was not found", "log", path)
			// Truncation keeps no proof of which lines are new.
			b.handledUntil = later(b.handledUntil, pos.At)
		}
		b.parts = slices.Concat(rotated, []logPart{cur})
	}
	b.limit(path)
	return b, nil
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func openLogPart(path string, open func(string) (*os.File, error)) (logPart, os.FileInfo, error) {
	f, err := open(path)
	if err != nil {
		return logPart{}, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return logPart{}, nil, err
	}
	return logPart{f: f, id: fileID(info), size: info.Size()}, info, nil
}

// openRegularLog opens a log without following a symlink or blocking on a
// FIFO, and only as a regular file.
func openRegularLog(path string) (*os.File, error) {
	// #nosec G304 -- a log its configuration or a listing of its directory names; no-follow and the regular-file check below bound the open.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// openRotatedParts opens the rotated file pos was saved in, from pos on, and
// the ones rotated after it. current is the file now being written.
func openRotatedParts(dir, base string, current os.FileInfo, pos logPosition) ([]logPart, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		csmlog.Warn("cannot look for rotated logs", "dir", dir, "err", err)
		return nil, false
	}
	var files []fs.FileInfo
	for _, e := range entries {
		if !isRotatedLogName(e.Name(), base) {
			continue
		}
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() && !os.SameFile(info, current) {
			files = append(files, info)
		}
	}
	slices.SortFunc(files, func(a, b fs.FileInfo) int {
		return cmp.Or(a.ModTime().Compare(b.ModTime()), cmp.Compare(a.Name(), b.Name()))
	})
	files = files[max(0, len(files)-maxRotatedLogs):]
	for i := len(files) - 1; i >= 0; i-- {
		part, info, err := openLogPart(filepath.Join(dir, files[i].Name()), openRegularLog)
		if err != nil {
			continue
		}
		if !pos.matches(part.f, info) {
			_ = part.f.Close()
			continue
		}
		part.offset = pos.Offset
		parts := []logPart{part}
		for _, next := range files[i+1:] {
			name := filepath.Join(dir, next.Name())
			if isCompressedLog(name) {
				skipLogBytes(name, next.Size(), "the rotated log is compressed")
				continue
			}
			part, _, err := openLogPart(name, openRegularLog)
			if err != nil {
				skipLogBytes(name, next.Size(), err.Error())
				continue
			}
			parts = append(parts, part)
		}
		return parts, true
	}
	return nil, false
}

// isRotatedLogName reports whether name is base with the number or date
// rotation adds: log.1, log-20060102, log.2006-01-02.
func isRotatedLogName(name, base string) bool {
	rest, ok := strings.CutPrefix(name, base)
	return ok && len(rest) > 1 && (rest[0] == '.' || rest[0] == '-') && rest[1] >= '0' && rest[1] <= '9'
}

func isCompressedLog(name string) bool {
	return slices.Contains([]string{".gz", ".bz2", ".xz", ".zst", ".lz4", ".zip"}, filepath.Ext(name))
}

// limit drops the oldest bytes past logBacklogMaxBytes.
func (b *logBacklog) limit(path string) {
	var total int64
	for _, p := range b.parts {
		total += max(0, p.size-p.offset)
	}
	if total == 0 {
		return
	}
	drop := total - logBacklogMaxBytes
	if drop > 0 {
		skipLogBytes(path, drop, "too much was written")
	}
	for drop > 0 {
		p := &b.parts[0]
		if rest := max(0, p.size-p.offset); rest <= drop && len(b.parts) > 1 {
			drop -= rest
			_ = p.f.Close()
			b.parts = b.parts[1:]
			continue
		}
		p.offset += drop
		drop = 0
	}
	csmlog.Info("reading log lines written while CSM was down", "log", path, "bytes", min(total, logBacklogMaxBytes))
}

var (
	logSkippedBytes     *metrics.Counter
	logSkippedBytesOnce sync.Once
)

func skipLogBytes(path string, n int64, why string) {
	logSkippedBytesOnce.Do(func() {
		logSkippedBytes = metrics.NewCounter(
			"csm_log_backlog_skipped_bytes_total",
			"Bytes of watched log files written while CSM was down that it did not read at start, because there were more than 8 MiB for one log or a rotated file could not be read.",
		)
		metrics.MustRegister("csm_log_backlog_skipped_bytes_total", logSkippedBytes)
	})
	logSkippedBytes.Add(float64(n))
	csmlog.Warn("log lines written while CSM was down were skipped", "log", path, "bytes", n, "reason", why)
}

// resumeWatcher continues w where the previous run stopped reading its log,
// or records where it starts. name is the log's position, base the name its
// rotated files start with.
func (d *Daemon) resumeWatcher(w *LogWatcher, name, base string) {
	w.pos = d.logPositions.source(name)
	saved, ok := w.pos.take()
	if ok && saved.Cursor != "" {
		csmlog.Warn("the log was read from the journal before; it is read from its end", "log", w.path)
		ok = false
	}
	if ok {
		b, err := openLogBacklog(w.path, base, saved, d.logPositions.boot, w.openPath)
		if err == nil {
			b.stop = d.stopCh
			w.backlog = b
			return
		}
		csmlog.Warn("cannot read log lines written while CSM was down", "log", w.path, "err", err)
	}
	w.savePosition()
}

// backlogSource replays one log. read calls next before each line, with the
// time the line was written, and handles the line only if it returns true.
type backlogSource struct {
	name string
	read func(next func(at time.Time) bool)
}

// logReplay is the start of log reading: the backlogs, then live.
type logReplay struct {
	sources []backlogSource
	// ready is closed once what the handlers use is in place, live once the
	// backlogs are read.
	ready     chan struct{}
	readyOnce sync.Once
	live      chan struct{}
}

func newLogReplay() *logReplay {
	return &logReplay{ready: make(chan struct{}), live: make(chan struct{})}
}

// addBacklog registers a source. Only startLogWatchers may add one.
func (d *Daemon) addBacklog(name string, read func(next func(time.Time) bool)) {
	if d.logReplay != nil {
		d.logReplay.sources = append(d.logReplay.sources, backlogSource{name, read})
	}
}

// waitLogsLive blocks a live reader until the backlogs are read. The replay
// ends as soon as the daemon stops, so this needs no stop of its own.
func (d *Daemon) waitLogsLive() {
	if d.logReplay != nil {
		<-d.logReplay.live
	}
}

// runLogReplay reads the backlogs once ready, then lets live reading start.
func (d *Daemon) runLogReplay() {
	r := d.logReplay
	if len(r.sources) == 0 {
		close(r.live)
		return
	}
	d.wg.Add(1)
	obs.Go("log-backlog", func() {
		defer d.wg.Done()
		defer close(r.live)
		select {
		case <-r.ready:
		case <-d.stopCh:
			return
		}
		started := time.Now()
		restore := d.limitReplaySuppression()
		replayInOrder(r.sources, d.stopCh)
		restore()
		forgetReplayedAlerts(time.Now())
		csmlog.Info("log lines written while CSM was down were read", "logs", len(r.sources), "elapsed_ms", time.Since(started).Milliseconds())
	})
}

// allowLogReplay lets the backlogs be read; everything their handlers use,
// GeoIP included, must be in place.
func (d *Daemon) allowLogReplay() {
	if d.logReplay != nil {
		d.logReplay.readyOnce.Do(func() { close(d.logReplay.ready) })
	}
}

// replayInOrder merges the sources by the time of their lines. Each source
// keeps its own order, so a line with a forged time can only delay the log it
// is in.
func replayInOrder(sources []backlogSource, stop <-chan struct{}) {
	type head struct {
		at    time.Time
		next  func() (time.Time, bool)
		close func()
	}
	var heads []*head
	defer replayClock.Store(nil)
	defer func() {
		for _, h := range heads {
			h.close()
		}
	}()
	for _, s := range sources {
		next, closeSource := iter.Pull(iter.Seq[time.Time](s.read))
		h := &head{next: next, close: closeSource}
		heads = append(heads, h)
	}
	advance := func(h *head) bool {
		at, ok := h.next()
		h.at = at
		return !ok
	}
	heads = slices.DeleteFunc(heads, advance)
	var clock time.Time
	for len(heads) > 0 {
		select {
		case <-stop:
			return
		default:
		}
		h := slices.MinFunc(heads, func(a, b *head) int { return a.at.Compare(b.at) })
		clock = later(clock, h.at)
		at := clock
		replayClock.Store(&at)
		if advance(h) {
			heads = slices.DeleteFunc(heads, func(o *head) bool { return o == h })
		}
	}
}

// limitReplaySuppression bounds how long an alert from an old line mutes its
// source. Such an alert is too old to block, so a longer configured gap would
// leave an attack that is still going on unblocked.
func (d *Daemon) limitReplaySuppression() (restore func()) {
	var undo []func()
	limit := func(mu sync.Locker, gap *time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		configured := *gap
		if configured <= replayFresh {
			return
		}
		*gap = replayFresh
		undo = append(undo, func() {
			mu.Lock()
			defer mu.Unlock()
			// A reload during the replay set its own.
			if *gap == replayFresh {
				*gap = configured
			}
		})
	}
	for _, t := range []*smtpAuthTracker{d.smtpAuthTracker, d.fileSMTPAuthTracker} {
		if t != nil {
			limit(&t.mu, &t.suppression)
		}
	}
	for _, t := range []*mailAuthTracker{d.mailAuthTracker, d.fileMailAuthTracker} {
		if t != nil {
			limit(&t.mu, &t.suppression)
		}
	}
	for _, m := range []*mailSpray{d.mailSpray, d.fileMailSpray} {
		if m != nil {
			limit(&m.mu, &m.cfg.Suppression)
		}
	}
	if d.smtpProbeTracker != nil {
		limit(&d.smtpProbeTracker.mu, &d.smtpProbeTracker.suppression)
	}
	return func() {
		for _, u := range undo {
			u()
		}
	}
}

// forgetReplayedAlerts lets a source alert again after the replay where its
// detector would otherwise stay quiet for as long as the source keeps going.
func forgetReplayedAlerts(now time.Time) {
	accessLogTrackers.Range(func(_, v any) bool {
		t := v.(*accessLogTracker)
		t.mu.Lock()
		t.wpLoginAlerted, t.xmlrpcAlerted, t.adminPanelAlerted = false, false, false
		t.mu.Unlock()
		return true
	})
	modsecBlockCount.Range(func(_, v any) bool {
		c := v.(*modsecIPCounter)
		c.mu.Lock()
		if now.Sub(c.lastEscalated) > replayFresh {
			c.escalated, c.lastEscalated = false, time.Time{}
		}
		c.mu.Unlock()
		return true
	})
}

// readerStart is where a mail or journal reader starts, once the backlog is
// read, and where its position is saved.
type readerStart struct {
	pos    *logPositionFile
	path   string
	file   *LogWatcher
	cursor string
}

// apply hands the start to the first reader attached; later ones start at the
// end of their source, as after any outage.
func (s *readerStart) apply(r maillog.Reader) {
	switch r := r.(type) {
	case *maillog.FileReader:
		if w := s.file; w != nil {
			s.file = nil
			r.StartFrom(s.path, w.file, w.offset)
		}
	case *maillog.JournalReader:
		if s.cursor != "" {
			r.StartAfter(s.cursor)
			s.cursor = ""
		}
	}
}

// close releases the log of a start no reader took.
func (s *readerStart) close() {
	if s.file != nil {
		s.file.Stop()
		s.file = nil
	}
}

// claimed saves the position after each line before consume handles it.
func (s *readerStart) claimed(consume func(maillog.Line) bool) func(maillog.Line) bool {
	return func(line maillog.Line) bool {
		at := line.Position.ObservedAt
		if at.IsZero() || line.Source == "file" {
			at = time.Now()
		}
		s.pos.saveLine(line, at)
		return consume(line)
	}
}

// resumeMailFile prepares the start of a reader of the log at path. A log
// that does not exist yet is read from its end when it appears.
func (d *Daemon) resumeMailFile(name, path, base string, producer admission.ProducerID, consume func(maillog.Line) bool) *readerStart {
	s := &readerStart{pos: d.logPositions.source(name), path: path}
	if s.pos == nil {
		return s
	}
	w, err := newLogWatcher(path, d.cfg, nil, d.alertCh, nil)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			csmlog.Warn("cannot continue the mail log where it was left", "log", path, "err", err)
		}
		return s
	}
	w.producer, w.deliver = producer, consume
	d.resumeWatcher(w, name, base)
	s.file = w
	if w.backlog != nil {
		d.addBacklog(name, w.replayBacklog)
	}
	return s
}

// resumeJournal prepares the start of a reader of the units' and identifiers'
// journal entries. rules narrow the bounded backlog to entries a trusted
// sender wrote, so no one else can push those out of it.
func (d *Daemon) resumeJournal(name string, units, identifiers []string, rules func() []maillog.SenderRule, consume func(maillog.Line) bool) *readerStart {
	s := &readerStart{pos: d.logPositions.source(name)}
	if s.pos == nil {
		return s
	}
	saved, ok := s.pos.take()
	if ok && saved.Cursor == "" {
		csmlog.Warn("the log was read from a file before; the journal is read from its end", "log", name)
		ok = false
	}
	if !ok {
		s.startAtJournalTail(name, units, identifiers)
		return s
	}
	d.addBacklog(name, func(next func(time.Time) bool) {
		lines, complete, err := readJournalAfter(units, identifiers, rules(), saved.Cursor, saved.At, journalBacklogMaxEntries, int(logBacklogMaxBytes))
		if err != nil {
			csmlog.Warn("cannot read all journal entries written while CSM was down", "log", name, "err", err)
		}
		if len(lines) == 0 && err != nil {
			// Continuing at the saved entry would read the backlog as live.
			s.startAtJournalTail(name, units, identifiers)
			return
		}
		if !complete && len(lines) > 0 {
			csmlog.Warn("journal entries written while CSM was down were skipped; only the newest are read", "log", name,
				"from", saved.At.Format(time.RFC3339), "to", lines[0].Position.ObservedAt.Format(time.RFC3339))
		}
		s.cursor = saved.Cursor
		b := logBacklog{last: saved.At, handledUntil: saved.maybeHandledUntil(d.logPositions.boot)}
		for _, line := range lines {
			at := line.Position.ObservedAt
			if at.After(b.handledUntil) {
				if at.After(b.last) {
					b.last = at
				}
				if !next(b.last) {
					return
				}
				s.pos.saveLine(line, b.last)
				if !consume(line) {
					return
				}
			}
			s.cursor = line.Resume.Cursor
		}
	})
	return s
}

// startAtJournalTail records the newest entry as read.
func (s *readerStart) startAtJournalTail(name string, units, identifiers []string) {
	tail, err := readJournalTail(units, identifiers, nil, 1)
	if err != nil && maillog.JournalSupported() {
		csmlog.Warn("cannot record where the journal is read from", "log", name, "err", err)
	}
	if len(tail) == 1 {
		s.pos.saveLine(tail[0], tail[0].Position.ObservedAt)
		s.cursor = tail[0].Resume.Cursor
	}
}

// Journal reads, as variables for tests.
var (
	readJournalAfter = maillog.ReadJournalAfter
	readJournalTail  = maillog.ReadJournalTail
)
