package daemon

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/eximlog"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/maillog"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

const (
	recentOutgoingMailHoldWindow = 2 * time.Hour
	logWatcherMaxLineBytes       = 256 * 1024
	logWatcherOffsetMarkerBytes  = 256
)

// LogLineHandler parses a log line and returns findings (if any).
type LogLineHandler func(line string, cfg *config.Config) []alert.Finding

// ObservedLineHandler is a LogLineHandler that also receives the line's
// observation, for a handler that keeps a finding and emits it later.
type ObservedLineHandler func(line string, obs alert.Observation, cfg *config.Config) []alert.Finding

// logWatchSpec is one log the daemon watches: the handler, and the evidence
// producer its findings come from (empty for a log that feeds none).
type logWatchSpec struct {
	name           string
	path           string
	handler        LogLineHandler
	handlerForPath func(string) LogLineHandler
	observed       ObservedLineHandler
	producer       admission.ProducerID
	// optional marks a log a host may not have; its absence is not a
	// warning.
	optional bool
	// truncateAt, when positive, lets the daemon empty a log it owns once
	// it has read past that size and caught up.
	truncateAt int64
	// reset, when set, is told whenever lines may have been skipped: the
	// watcher started at the end, or the log was truncated or rotated.
	reset func()
	// beforeRead checks source trust even on polls that find no new lines.
	beforeRead func()
	// onWatch, when set, receives each watcher created for the spec.
	onWatch func(*LogWatcher)
	// liveOnly logs start at their end every time: what they missed is read
	// elsewhere or proves nothing later.
	liveOnly bool
}

// LogWatcher tails a log file using inotify and processes new lines.
type LogWatcher struct {
	modsecPending []modsecNativeNotice
	lastDropLog   atomic.Int64
	// drainCh asks Run for an immediate read to the end; done closes when
	// Run returns or Stop closes a watcher that never ran.
	drainCh   chan chan struct{}
	done      chan struct{}
	path      string
	cfg       *config.Config
	handler   LogLineHandler
	alertCh   chan<- alert.Finding
	file      *os.File
	offset    int64
	fileID    logFileID
	marker    []byte
	closeOnce sync.Once
	// producer names the evidence producer this log feeds; empty leaves
	// findings without an observation.
	producer admission.ProducerID
	// observed, when set, replaces handler and also gets the observation.
	observed ObservedLineHandler
	// open opens path for reading; nil means os.Open.
	open func(path string) (*os.File, error)
	// stream caches the stream name of streamOf, so an observed log does not
	// format it for every line.
	stream   string
	streamOf logFileID
	// unframed is set while the offset is inside a line that began before
	// this watcher read the file: that remainder names no observation.
	unframed bool
	// truncateAt and onReset come from the spec; see logWatchSpec.
	truncateAt int64
	onReset    func()
	beforeRead func()
	// pos saves how far the log was read; nil saves nothing.
	pos *logPositionFile
	// backlog is what is left to read from before this start; nil once live.
	backlog *logBacklog
	// deliver, when set, replaces the handlers during the backlog: a mail
	// reader takes over the log afterwards.
	deliver func(maillog.Line) bool
	// previous is the log this one replaced: its writer keeps using it until
	// it reopens its files. Only logs with a saved position keep one.
	previous *rotatedLog
}

// rotatedLogGrace is how long a replaced log is still read.
const rotatedLogGrace = time.Minute

// rotatedLog is a replaced log and how far it was read.
type rotatedLog struct {
	file     *os.File
	fileID   logFileID
	offset   int64
	marker   []byte
	unframed bool
	until    time.Time
}

type logFileID struct {
	dev   uint64
	ino   uint64
	known bool
}

func fileID(info os.FileInfo) logFileID {
	if info == nil {
		return logFileID{}
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return logFileID{
			dev:   uint64(st.Dev), // #nosec G115 -- device IDs are non-negative on supported Unix hosts
			ino:   uint64(st.Ino), // #nosec G115 -- inode numbers are non-negative
			known: st.Dev != 0 || st.Ino != 0,
		}
	}
	return logFileID{}
}

func (id logFileID) same(other logFileID) bool {
	return id.known && other.known && id.dev == other.dev && id.ino == other.ino
}

func readOffsetMarker(f *os.File, offset int64) ([]byte, bool, error) {
	if f == nil || offset <= 0 {
		return nil, true, nil
	}
	n := int64(logWatcherOffsetMarkerBytes)
	if offset < n {
		n = offset
	}
	buf := make([]byte, n)
	read, err := f.ReadAt(buf, offset-n)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, err
	}
	return buf[:read], read == len(buf), nil
}

// logWatcherPollInterval is how often each LogWatcher reads new lines.
const logWatcherPollInterval = 2 * time.Second

// NewLogWatcher creates a watcher for a log file.
func NewLogWatcher(path string, cfg *config.Config, handler LogLineHandler, alertCh chan<- alert.Finding) (*LogWatcher, error) {
	return newLogWatcher(path, cfg, handler, alertCh, nil)
}

// newLogWatcher creates a watcher that opens the log with open, or with
// os.Open when open is nil, every time it opens it.
func newLogWatcher(path string, cfg *config.Config, handler LogLineHandler, alertCh chan<- alert.Finding, open func(string) (*os.File, error)) (*LogWatcher, error) {
	w := &LogWatcher{path: path, cfg: cfg, handler: handler, alertCh: alertCh, open: open,
		drainCh: make(chan chan struct{}), done: make(chan struct{})}
	f, err := w.openFile()
	if err != nil {
		return nil, err
	}

	// Seek to end - only process new lines
	offset, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	marker, markerOK, err := readOffsetMarker(f, offset)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("read offset marker for %s: %w", path, err)
	}
	if !markerOK {
		// The file rotated or shrank between Seek and ReadAt. Start without a
		// marker rather than fail: a constructor error would disable this
		// watcher until daemon restart, while readNewLines treats the saved
		// position as untrusted and reads from the beginning on the next tick.
		marker = nil
	}
	w.file, w.offset, w.fileID, w.marker = f, offset, fileID(info), marker
	// Only a newline before the start offset makes the next byte a record start.
	w.unframed = len(marker) > 0 && marker[len(marker)-1] != '\n'
	return w, nil
}

func (w *LogWatcher) openFile() (*os.File, error) { return w.openPath(w.path) }

func (w *LogWatcher) openPath(path string) (*os.File, error) {
	if w.open != nil {
		return w.open(path)
	}
	// #nosec G304 -- path is operator-configured log path from csm.yaml.
	return os.Open(path)
}

// savePosition records where the next read starts, unless it is recorded.
func (w *LogWatcher) savePosition() {
	w.saveReadPosition(nil)
}

// following is the position in the newer log when reading its predecessor.
func (w *LogWatcher) saveReadPosition(following *rotatedPosition) {
	if w.pos == nil || following == nil && w.pos.atFile(w.fileID, w.offset, w.marker, w.previous != nil) {
		return
	}
	at := time.Now()
	if w.backlog != nil {
		at = w.backlog.last
		if w.offset == 0 && len(w.backlog.parts) == 0 {
			at = w.backlog.started
		}
	}
	w.saveReadOffset(w.offset, maillog.FileHead(w.file, w.offset), at, w.previous.position(), following)
}

func (w *LogWatcher) saveReadOffset(offset int64, head string, at time.Time, previous, following *rotatedPosition) {
	pos := logPosition{filePosition: markFile(w.fileID, offset, string(w.marker), head), At: at, Previous: previous}
	if following != nil {
		pos.Previous = &rotatedPosition{pos.filePosition, following.Until}
		pos.filePosition = following.filePosition
	}
	w.pos.save(pos)
}

func (r *rotatedLog) position() *rotatedPosition {
	if r == nil {
		return nil
	}
	return &rotatedPosition{markFile(r.fileID, r.offset, string(r.marker), maillog.FileHead(r.file, r.offset)), r.until}
}

// replayBacklog reads the lines written before this start. next waits for
// each line's turn; false leaves the rest for the next start.
func (w *LogWatcher) replayBacklog(next func(time.Time) bool) {
	b := w.backlog
	b.next = next
	_ = w.file.Close()
	for len(b.parts) > 0 {
		part := b.parts[0]
		b.parts = b.parts[1:]
		w.file, w.fileID, w.offset = part.f, part.id, part.offset
		w.refreshOffsetMarker()
		w.unframed = len(w.marker) > 0 && w.marker[len(w.marker)-1] != '\n'
		if !w.readLines(io.LimitReader(w.file, part.size-part.offset), part.following) || len(b.parts) == 0 {
			break
		}
		if len(b.parts) == 1 && w.deliver == nil && w.onReset == nil {
			w.keepRotated()
			if part.following != nil {
				w.previous.until = part.following.Until
			}
		} else {
			_ = part.f.Close()
		}
	}
	w.flushModSecNotices(time.Time{})
	b.closeFiles()
	w.backlog = nil
}

// newObservedLogWatcher watches a log as the evidence producer spec names.
func newObservedLogWatcher(spec logWatchSpec, cfg *config.Config, alertCh chan<- alert.Finding) (*LogWatcher, error) {
	handler := spec.handler
	if spec.handlerForPath != nil {
		handler = spec.handlerForPath(spec.path)
	}
	w, err := NewLogWatcher(spec.path, cfg, handler, alertCh)
	if err != nil {
		return nil, err
	}
	w.producer = spec.producer
	w.observed = spec.observed
	w.truncateAt, w.onReset = spec.truncateAt, spec.reset
	w.beforeRead = spec.beforeRead
	// The watcher starts at the end: anything before it was never read.
	w.reset()
	if spec.onWatch != nil {
		spec.onWatch(w)
	}
	return w, nil
}

// reset tells the spec's hook that lines may have been skipped.
func (w *LogWatcher) reset() {
	if w.onReset != nil {
		w.onReset()
	}
}

// truncateIfFull empties a log the daemon owns once it has read past
// truncateAt and caught up with its writer. A line appended between the
// size check and the truncation is lost, so the reset hook is told.
func (w *LogWatcher) truncateIfFull() {
	if w.truncateAt <= 0 || w.offset < w.truncateAt || w.file == nil {
		return
	}
	info, err := w.file.Stat()
	if err != nil || info.Size() < w.offset {
		w.reset()
		return
	}
	if info.Size() != w.offset {
		return
	}
	// Open without O_TRUNC and pin the identity before modifying anything:
	// rotation may have replaced path since the reader opened it.
	// #nosec G304 -- path is the daemon-owned log selected by the watch spec.
	f, err := os.OpenFile(w.path, os.O_WRONLY, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] Warning: could not open %s for emptying: %v\n", ts(), w.path, err)
		return
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) || current.Size() < w.offset {
		w.reset()
		return
	}
	if current.Size() != w.offset {
		return
	}
	// Publish uncertainty before destroying bytes, as verdict readers run
	// concurrently. Repeat afterwards to cover appends during the syscall.
	w.reset()
	if err := f.Truncate(0); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] Warning: could not empty %s: %v\n", ts(), w.path, err)
		return
	}
	w.offset, w.marker, w.unframed = 0, nil, false
	w.reset()
}

// lineObservation is observation for a framed line. An unframed line has
// no position, but a log any local user can write still names its producer.
func (w *LogWatcher) lineObservation(framed bool, lineStart int64, line string, at time.Time) alert.Observation {
	if !framed {
		return checkpolicy.UnpositionedObservation(w.producer)
	}
	return w.observation(lineStart, line, at)
}

// observation names the line that starts at lineStart in the current file
// by its offset and bytes; zero when the log feeds no producer, and only a
// writable log's producer when the file has no identity.
func (w *LogWatcher) observation(lineStart int64, line string, at time.Time) alert.Observation {
	if w.producer == "" || !w.fileID.known {
		return checkpolicy.UnpositionedObservation(w.producer)
	}
	// HTTP peer verification is anchored to the request, not to a delayed
	// read. An undated request cannot borrow a later connection's verdict.
	var dated bool
	switch w.producer {
	case checkpolicy.ProducerAccessLog:
		at, dated = checks.AccessLogTime(line)
	case checkpolicy.ProducerModSecLog:
		at, dated = modsec.ErrorLogTime(line)
	default:
		dated = true
	}
	if !dated {
		return alert.Observation{}
	}
	if w.stream == "" || w.streamOf != w.fileID {
		w.stream = alert.FileStream(w.fileID.dev, w.fileID.ino)
		w.streamOf = w.fileID
	}
	return alert.Observation{
		Producer:   string(w.producer),
		Stream:     w.stream,
		Cursor:     alert.RecordCursor(lineStart, line),
		ObservedAt: at,
	}
}

// currentCfg returns the live daemon config so SIGHUP changes to thresholds,
// infra_ips, trusted_countries, and suppression settings reach the log-line
// handlers without a restart. Falls back to the startup snapshot before the
// first hot-reload publishes an active config.
func (w *LogWatcher) currentCfg() *config.Config {
	if cfg := config.Active(); cfg != nil {
		return cfg
	}
	return w.cfg
}

// Run starts watching the log file. Uses polling (every 2 seconds) instead of
// inotify to avoid complexity with log rotation. Simple, reliable, low overhead.
func (w *LogWatcher) Run(stopCh <-chan struct{}) {
	// Run owns the file for its lifetime. Closing it here, rather than from a
	// separate shutdown goroutine, keeps w.file single-threaded: a concurrent
	// Stop() close used to race readNewLines/reopen, and the freed fd could be
	// reused by another goroutine mid-Stat/Read.
	defer w.closeFile()

	ticker := time.NewTicker(logWatcherPollInterval)
	defer ticker.Stop()

	// Also reopen the file every 5 minutes to handle log rotation
	reopenTicker := time.NewTicker(5 * time.Minute)
	defer reopenTicker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-reopenTicker.C:
			w.reopen()
		case <-ticker.C:
			w.readNewLines()
		case reply := <-w.drainCh:
			w.readNewLines()
			w.flushModSecNotices(time.Time{})
			close(reply)
		}
	}
}

// Drain reads the log to its end in Run's goroutine and reports whether that
// finished within timeout.
func (w *LogWatcher) Drain(timeout time.Duration) bool {
	reply := make(chan struct{})
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case w.drainCh <- reply:
	case <-w.done:
		return false
	case <-t.C:
		return false
	}
	select {
	case <-reply:
		return true
	case <-t.C:
		return false
	}
}

// Stop closes the watcher's file. Safe to call when Run was never started
// (unit tests open a watcher just to drive readNewLines directly). When Run is
// active it closes the file itself on stopCh, so the daemon must not call Stop
// concurrently with a running Run.
func (w *LogWatcher) Stop() {
	w.closeFile()
}

func (w *LogWatcher) closeFile() {
	w.closeOnce.Do(func() {
		if len(w.modsecPending) > 0 {
			w.readNewLines()
			w.flushModSecNotices(time.Time{})
		}
		if w.previous != nil {
			// The saved position may no longer lead back to it.
			w.readRotated()
			w.flushModSecNotices(time.Time{})
			w.dropRotated()
		}
		if w.file != nil {
			_ = w.file.Close()
		}
		if w.backlog != nil {
			w.backlog.closeFiles()
		}
		if w.done != nil {
			close(w.done)
		}
	})
}

func (w *LogWatcher) readNewLines() {
	if len(w.modsecPending) > 0 {
		defer w.flushModSecNotices(time.Now())
	}
	if w.beforeRead != nil {
		w.beforeRead()
	}
	// A loss-sensitive log cannot keep using an old inode until the periodic
	// reopen: its replacement may already contain a forged-client record.
	if (w.onReset != nil || w.pos != nil) && w.file != nil {
		info, err := os.Stat(w.path)
		if err != nil && w.onReset != nil {
			w.reset()
			return
		}
		if err == nil && !w.fileID.same(fileID(info)) {
			w.reset()
			w.reopen()
		}
	}
	if w.file == nil {
		w.reopen()
		if w.file == nil {
			return
		}
	}
	if w.previous != nil && (!w.readRotated() || !time.Now().Before(w.previous.until)) {
		w.dropRotated()
	}

	info, err := w.file.Stat()
	if err != nil {
		w.reset()
		w.reopen()
		return
	}

	// File was truncated or rotated (smaller than our offset)
	if info.Size() < w.offset {
		w.reset()
		w.reopen()
		return
	}

	if !w.offsetMarkerMatches(w.file) {
		w.flushModSecNotices(time.Time{})
		w.offset = 0
		w.marker = nil
		w.unframed = false
		w.reset()
	}

	// A watcher attaches at EOF, which may already be past the cap.
	if info.Size() == w.offset {
		w.savePosition()
		w.truncateIfFull()
		return
	}

	var source io.Reader = w.file
	if w.producer == checkpolicy.ProducerModSecLog {
		// Finishing pending notices on shutdown must not chase new writes.
		source = io.LimitReader(w.file, info.Size()-w.offset)
	}
	w.readLines(source, nil)
	w.truncateIfFull()
}

// readLines handles every complete line of source, which reads the open file
// from the current offset. It reports false when the replay was stopped.
func (w *LogWatcher) readLines(source io.Reader, following *rotatedPosition) bool {
	if _, err := w.file.Seek(w.offset, io.SeekStart); err != nil {
		w.reset()
		return true
	}
	stopped := false
	reader := bufio.NewReaderSize(source, 64*1024)
	committedOffset := w.offset
	markerUnknown := false
	// The other offset is fixed for this batch. Hash its prefix once.
	var previous *rotatedPosition
	if following == nil {
		previous = w.previous.position()
	}
	var head string
	lineLimit := logWatcherMaxLineBytes
	if w.deliver != nil {
		lineLimit = maillog.MaxFileLineBytes
	}
	for {
		lineStart := committedOffset
		rawLine, truncated, readErr := readBoundedWatcherLine(reader, lineLimit)
		if len(rawLine) > 0 && readErr != nil {
			w.reset()
			break
		}
		framed := !w.unframed
		if readErr == nil {
			// This line ends here, so the next one starts a record.
			w.unframed = false
			if !truncated {
				committedOffset += int64(len(rawLine))
			} else if current, seekErr := w.file.Seek(0, io.SeekCurrent); seekErr == nil {
				committedOffset = current - int64(reader.Buffered())
			}
			if w.onReset != nil || w.pos != nil {
				if truncated {
					markerUnknown = true
					w.marker = nil
				} else {
					// Save bytes actually read, not bytes a concurrent truncate
					// and append may put at the same position afterwards.
					w.marker = appendWatcherMarker(w.marker, rawLine)
				}
			}
		}
		if truncated {
			w.reset()
			fmt.Fprintf(os.Stderr, "[%s] Warning: skipped oversized log line from %s at %d bytes\n", ts(), w.path, lineLimit)
		}
		if len(rawLine) > 0 && !truncated {
			if !framed && w.onReset != nil {
				w.reset()
				continue
			}
			line := trimWatcherLineEnding(rawLine)
			if line == "" {
				w.reset()
				if readErr != nil {
					break
				}
				continue
			}

			now, readTo, dated := time.Now(), time.Time{}, true
			if b := w.backlog; b != nil {
				// A line cut off by the cap can start inside client text.
				if !framed {
					continue
				}
				var handled bool
				now, dated, handled = b.date(w.producer, line)
				if handled {
					continue
				}
				if !b.next(now) {
					committedOffset, stopped = lineStart, true
					break
				}
				readTo = b.last
				w.flushModSecNotices(now.Add(-logWatcherPollInterval))
			}
			if w.pos != nil {
				if head == "" || lineStart < logWatcherOffsetMarkerBytes {
					head = maillog.FileHead(w.file, committedOffset)
				}
				w.saveReadOffset(committedOffset, head, later(readTo, now), previous, following)
			}
			if w.backlog != nil && w.deliver != nil {
				if !w.deliver(w.mailLine(rawLine, lineStart, dated, now)) {
					stopped = true
					break
				}
				continue
			}
			cfg := w.currentCfg()
			if framed && dated && w.producer == checkpolicy.ProducerModSecLog && w.holdModSecTwin(line, lineStart, now, cfg) {
				continue
			}
			var findings []alert.Finding
			var obs alert.Observation
			if w.observed != nil {
				obs = w.lineObservation(framed && dated, lineStart, line, now)
				findings = w.observed(line, obs, cfg)
			} else if findings = w.handler(line, cfg); len(findings) > 0 {
				obs = w.lineObservation(framed && dated, lineStart, line, now)
			}
			w.emitLineFindings(findings, line, obs, now)
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				w.reset()
			}
			break
		}
	}

	w.offset = committedOffset
	switch {
	case stopped || (w.onReset == nil && w.pos == nil):
		w.refreshOffsetMarker()
	case markerUnknown:
		// An oversized record has no complete saved bytes. Everything up to
		// this read is unknown before accepting a fresh position marker.
		w.reset()
		w.refreshOffsetMarker()
	case !w.offsetMarkerMatches(w.file):
		w.reset()
	}
	w.saveReadPosition(following)
	return !stopped
}

// mailLine is a backlog line as the mail reader would deliver it.
func (w *LogWatcher) mailLine(raw string, start int64, dated bool, at time.Time) maillog.Line {
	line := maillog.Line{Source: "file", Message: raw}
	if dated {
		line.Position = maillog.FilePosition(w.fileID.dev, w.fileID.ino, start, raw)
		line.Position.ObservedAt = at
	}
	return line
}

func (w *LogWatcher) emitLineFindings(findings []alert.Finding, line string, obs alert.Observation, now time.Time) {
	for _, f := range findings {
		if !f.DeferredLog || checkpolicy.ProducerWritableLog(w.producer) {
			if w.backlog != nil || f.Timestamp.IsZero() {
				f.Timestamp = now
			}
			f.Observation = obs
			if w.backlog != nil {
				setReplayIdentity(&f, w.producer, now)
			}
		}
		if !w.enqueueLineFinding(f, line) {
			// Queue health counts every loss. Keep stderr bounded when a
			// persistent fault qualifies on every line during backpressure.
			last := w.lastDropLog.Load()
			if now.Unix()-last >= 60 && w.lastDropLog.CompareAndSwap(last, now.Unix()) {
				fmt.Fprintf(os.Stderr, "[%s] Warning: alert channel full, dropping findings from %s\n", ts(), w.path)
			}
		}
	}
}

// Two watchers can parse the same domain before either has queued its
// finding. Recheck under the lock through delivery and marker publication.
var mailAlertMu sync.Mutex

func (w *LogWatcher) enqueueLineFinding(f alert.Finding, line string) bool {
	var key string
	window := 24 * time.Hour
	switch f.Check {
	case "email_dkim_failure":
		key = "dkim_fail:" + f.Domain
	case "email_spf_rejection":
		key = "spf_reject:" + f.Domain
	case "email_compromised_account":
		if strings.Contains(mailPermissionLogText(line), "outgoing mail hold") {
			key = "email_hold:" + f.Domain
			window = time.Hour
		}
	}
	db := store.Global()
	if key != "" && db != nil {
		mailAlertMu.Lock()
		defer mailAlertMu.Unlock()
		if !isDedupExpired(db.GetMetaString(key), window) {
			return true
		}
	}
	var queued bool
	if w.backlog != nil {
		// Nothing else waits on a replay, so it can wait for room.
		queued = alert.Enqueue(w.alertCh, f, w.backlog.stop)
	} else {
		queued = alert.TryEnqueue(w.alertCh, f)
	}
	if queued {
		if key != "" && db != nil {
			_ = db.SetMetaString(key, logNow().Format(time.RFC3339Nano))
		}
		if f.Domain != "" && (f.Check == "email_spam_outbreak" || f.Check == "email_compromised_account" && key != "") {
			RecordCompromisedDomain(f.Domain)
		}
	} else {
		switch f.Check {
		case "exim_frozen_realtime":
			releaseEximFrozenDedup(line)
		case "email_rate_warning", "email_rate_critical":
			releaseEmailRate(f)
		case "modsec_block_escalation", "modsec_csm_block_escalation":
			releaseModSecEscalation(f)
		case "wp_login_bruteforce", "xmlrpc_abuse", "admin_panel_bruteforce":
			releaseAccessLogAlert(f, line)
		}
	}
	if f.Check == "email_php_relay_abuse" {
		if eng := PHPRelayEvaluator(); eng != nil {
			eng.finishFinding(f, queued)
		}
	}
	return queued
}

func appendWatcherMarker(marker []byte, line string) []byte {
	if len(line) >= logWatcherOffsetMarkerBytes {
		return append(marker[:0], line[len(line)-logWatcherOffsetMarkerBytes:]...)
	}
	if keep := logWatcherOffsetMarkerBytes - len(line); len(marker) > keep {
		marker = marker[:copy(marker, marker[len(marker)-keep:])]
	}
	return append(marker, line...)
}

func readBoundedWatcherLine(r *bufio.Reader, maxBytes int) (string, bool, error) {
	var b strings.Builder
	truncated := false
	for {
		chunk, err := r.ReadSlice('\n')
		if len(chunk) > 0 {
			switch {
			case truncated:
			case b.Len()+len(chunk) <= maxBytes:
				b.Write(chunk)
			default:
				if room := maxBytes - b.Len(); room > 0 {
					b.Write(chunk[:room])
				}
				truncated = true
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return b.String(), truncated, err
	}
}

func trimWatcherLineEnding(line string) string {
	line = strings.TrimSuffix(line, "\n")
	return strings.TrimSuffix(line, "\r")
}

// keepRotated keeps the open log, which another replaced, to be read further.
func (w *LogWatcher) keepRotated() {
	w.previous = &rotatedLog{w.file, w.fileID, w.offset, w.marker, w.unframed, time.Now().Add(rotatedLogGrace)}
}

func (w *LogWatcher) dropRotated() {
	if w.previous != nil {
		_ = w.previous.file.Close()
		w.previous = nil
	}
}

// swapRotated exchanges the open log with the one it replaced.
func (w *LogWatcher) swapRotated() {
	p := w.previous
	w.file, p.file = p.file, w.file
	w.fileID, p.fileID = p.fileID, w.fileID
	w.offset, p.offset = p.offset, w.offset
	w.marker, p.marker = p.marker, w.marker
	w.unframed, p.unframed = p.unframed, w.unframed
}

// readRotated drains the old writer and reports whether its offset is
// still valid. Reopen needs that offset even at the end of the grace
// period if the old file took its name back.
func (w *LogWatcher) readRotated() bool {
	w.swapRotated()
	defer w.swapRotated()
	info, err := w.file.Stat()
	if err != nil || info.Size() < w.offset || !w.offsetMarkerMatches(w.file) {
		return false
	}
	if info.Size() > w.offset {
		w.readLines(io.LimitReader(w.file, info.Size()-w.offset), w.previous.position())
	}
	return true
}

func (w *LogWatcher) reopen() {
	if w.file != nil && w.pos == nil {
		_ = w.file.Close()
		// Drop the closed handle so a failed open below doesn't leave a dead
		// fd behind for the next readNewLines to Stat in a loop.
		w.file = nil
	}

	f, err := w.openFile()
	if err != nil {
		w.reset()
		return
	}

	info, err := f.Stat()
	if err != nil {
		w.reset()
		_ = f.Close()
		return
	}

	id := fileID(info)
	kept, back := false, false
	if w.file != nil {
		if !w.fileID.same(id) && w.previous != nil && !w.readRotated() {
			w.dropRotated()
		}
		// Pin the old descriptor until a replacement is open. Bytes
		// appended between the last poll and rename still belong to it.
		if !w.fileID.same(id) && w.offsetMarkerMatches(w.file) {
			if old, statErr := w.file.Stat(); statErr == nil && old.Size() > w.offset {
				w.readLines(io.LimitReader(w.file, old.Size()-w.offset), nil)
			}
		}
		kept = w.onReset == nil && w.fileID.known && id.known && !w.fileID.same(id)
		if kept {
			earlier := w.previous
			w.keepRotated()
			if earlier != nil {
				if back = earlier.fileID.same(id); back {
					// The log before this one took its name back.
					w.offset, w.marker, w.unframed = earlier.offset, earlier.marker, earlier.unframed
				}
				_ = earlier.file.Close()
			}
		} else {
			_ = w.file.Close()
		}
	}
	w.file = f
	prevOffset, prevID := w.offset, w.fileID
	switch {
	case !back && w.fileID.known && id.known && !w.fileID.same(id):
		// Rotated by rename+create: new file, read from the start regardless
		// of its size.
		w.offset = 0
	case !back && info.Size() < w.offset:
		// A returning file may have grown during readRotated after
		// the Stat above. Its marker below checks the latest size too.
		w.offset = 0
	case !w.offsetMarkerMatches(f):
		// The saved offset now points into different content. This catches a
		// truncate-and-regrow between polling ticks and cheap inode reuse.
		w.offset = 0
	}
	if w.offset == 0 {
		w.marker = nil
		w.unframed = false
		if prevOffset != 0 || (prevID.known && id.known && !prevID.same(id)) {
			if !kept {
				w.flushModSecNotices(time.Time{})
			}
			w.reset()
		}
	}
	// Same file, size >= offset, matching marker: keep w.offset so lines
	// written since the last read tick are not skipped. readNewLines seeks
	// before every read.
	w.fileID = id
}

func (w *LogWatcher) offsetMarkerMatches(f *os.File) bool {
	if w.offset == 0 {
		return true
	}
	if len(w.marker) == 0 {
		return false
	}
	marker, ok, err := readOffsetMarker(f, w.offset)
	return err == nil && ok && bytes.Equal(marker, w.marker)
}

func (w *LogWatcher) refreshOffsetMarker() {
	marker, ok, err := readOffsetMarker(w.file, w.offset)
	if err != nil || !ok {
		w.marker = nil
		return
	}
	w.marker = marker
}

// --- Log line handlers ---

func parseSessionLogLine(line string, cfg *config.Config) []alert.Finding {
	r, ok := checks.ParseSessionRecord(line)
	if !ok {
		return nil
	}
	var findings []alert.Finding

	// cPanel login from non-infra IP - only alert on direct form login,
	// not API-created sessions (from portal create_user_session)
	if r.Service == "cpaneld" && r.Event == "NEW" {
		addr, isAddr := r.ClientAddr()
		// Track IP→account for purge correlation (before any filtering)
		if isAddr && !replayTooOldToAct(logNow()) {
			purgeTracker.recordLogin(addr.String(), r.Account)
		}

		switch {
		case cfg.Suppressions.SuppressCpanelLogin:
			// Skip all cPanel login alerts
		case r.CreatedByAPI():
			// Portal-created session - no alert
		case !isAddr || addr.IsLoopback():
			// No client to report, as in the scheduled scan
		default:
			ip := addr.String()
			if !isInfraIPDaemon(ip, cfg.InfraIPs) && !isTrustedCountry(ip, cfg.Suppressions.TrustedCountries) {
				// WARNING severity - logins are useful for audit trail but
				// not paging-level. Multi-IP correlation and brute-force
				// stay at CRITICAL/HIGH via their own checks.
				method := r.Attr("method")
				switch method {
				case "handle_form_login":
					method = "direct form login"
				case "":
					method = "unknown"
				}
				findings = append(findings, alert.Finding{
					Severity: alert.Warning,
					Check:    "cpanel_login_realtime",
					Message:  fmt.Sprintf("cPanel direct login from non-infra IP: %s (account: %s, method: %s)", ip, r.Account, method),
					Details:  truncateDaemon(line, 300),
					SourceIP: ip,
					TenantID: r.Account,
				})
			}
		}
	}

	// Password purge
	if r.Event == "PURGE" && r.Reason() == "password_change" {
		if !replayTooOldToAct(logNow()) {
			purgeTracker.recordPurge(r.Account)
		}
		findings = append(findings, alert.Finding{
			Severity: alert.High,
			Check:    "cpanel_password_purge_realtime",
			Message:  fmt.Sprintf("cPanel password purge for: %s", r.Account),
			TenantID: r.Account,
		})
	}

	return findings
}

// parseSecureLogLine reports accepted SSH logins from the authentication log.
// The scheduled ssh_logins check reads the same file and will meet this line
// again, so the finding comes from the shared builder: identical findings
// collapse in the state store, while a login this watcher never saw is still
// reported by the scan.
func parseSecureLogLine(line string, cfg *config.Config) []alert.Finding {
	if f, ok := checks.SSHAcceptedLoginFinding(line, cfg); ok {
		return []alert.Finding{f}
	}
	return nil
}

func parseEximLogLine(line string, cfg *config.Config) []alert.Finding {
	var findings []alert.Finding

	if id, sender, ok := eximlog.Arrival(line); ok {
		if domain := extractDomainFromEmail(sender); domain != "" {
			arrivalDomains.note(id, domain)
		}
	}

	// 1. Frozen bounces - spam indicator. The capitalized form is the initial
	// freeze event ("Frozen (delivery error message)"); the lowercase form is
	// exim re-logging "Message is frozen" on every queue run. Dedup by queue
	// ID so one stuck message alerts once, and unfreeze events never do.
	if eximFrozenShouldAlert(line, logNow()) {
		findings = append(findings, alert.Finding{
			Severity: alert.Warning,
			Check:    "exim_frozen_realtime",
			Message:  "Exim frozen message detected",
			Details:  truncateDaemon(line, 200),
		})
	}

	// 2. Outgoing mail hold - account is held by cPanel.
	// Format: "Sender office@example.com has an outgoing mail hold"
	// or: "Domain example.org has an outgoing mail hold"
	//
	// Exim emits this rejection from the enforce_mail_permissions router on
	// EVERY queued-message retry while the hold is active, so re-applying the
	// hold here creates a feedback loop: an operator who clears a
	// false-positive hold (e.g. caused by external transit defers like the
	// 2026-05-11 Microsoft edge outage) sees CSM re-set the hold within
	// seconds because old queued messages keep retrying. cPanel's
	// TailWatch::Eximstats is the authoritative source for setting
	// the hold. CSM records the hold so later retry-limit noise from
	// the held domain is not promoted to a fresh spam outbreak.
	permissionText := mailPermissionLogText(line)
	if strings.Contains(permissionText, "outgoing mail hold") {
		sender := extractMailHoldSender(permissionText)
		domain := extractDomainFromEmail(sender)
		if domain == "" {
			domain = sender // may already be a bare domain
		}

		if domain != "" {
			recordRecentOutgoingMailHold(domain)
		}

		// Alert only once per domain per hour
		dedupKey := "email_hold:" + domain
		if db := store.Global(); db != nil {
			lastAlert := db.GetMetaString(dedupKey)
			if isDedupExpired(lastAlert, time.Hour) {
				findings = append(findings, alert.Finding{
					Severity: alert.Critical,
					Check:    "email_compromised_account",
					Message:  fmt.Sprintf("Account %s is on cPanel outgoing mail hold", sender),
					Details:  truncateDaemon(line, 300),
					Mailbox:  mailboxOnly(sender),
					Domain:   domain,
					TenantID: checks.MailOwner(domain),
				})
			}
		}
	}

	// 3. Max defers/failures exceeded.
	//
	// cPanel's TailWatch::Eximstats has already throttled the domain by the
	// time exim emits this line from enforce_mail_permissions, so the line is
	// not independent evidence of an outbound spam blast: the same governor
	// trips on inbound junk, full mailboxes, and forwarder bounces. Escalate
	// to a compromise (CRITICAL + auto-hold) only when CSM's own
	// authenticated-send rate window corroborates a real outbound blast for
	// the domain. Otherwise report a deliverability event and leave the hold
	// to cPanel, so an operator who clears a false-positive hold is not
	// immediately re-held.
	if strings.Contains(permissionText, "max defers and failures per hour") {
		domain := extractEximDomain(permissionText)
		if recentOutgoingMailHold(domain) {
			return findings
		}
		if domainHasOutboundBlast(domain, cfg) {
			held := !replayTooOldToAct(logNow()) && maybeHoldOutgoingMail(cfg, domain)
			if held {
				recordRecentOutgoingMailHold(domain)
			}
			message := fmt.Sprintf("Spam outbreak: %s exceeded max defers/failures with high outbound volume", domain)
			if held {
				message += " - outgoing mail auto-suspended"
			}
			findings = append(findings, alert.Finding{
				Severity: alert.Critical,
				Check:    "email_spam_outbreak",
				Message:  message,
				Details:  truncateDaemon(line, 300),
				Domain:   domain,
				TenantID: checks.MailOwner(domain),
			})
		} else {
			findings = append(findings, alert.Finding{
				Severity: alert.High,
				Check:    "email_defer_fail_governor",
				Message:  fmt.Sprintf("%s hit the cPanel defer/fail governor; no outbound spam volume observed", domain),
				Details:  truncateDaemon(line, 300),
				Domain:   domain,
			})
		}
	}

	// 4. SMTP credentials leaked in subject - compromised account
	// Pattern: T="...host:port,user@domain,PASSWORD..." in the subject field
	if subject, ok := eximlog.Subject(line); ok {
		_, sender, _ := eximlog.Arrival(line)
		subjectLower := strings.ToLower(subject)
		// Detect credential patterns: host:port,user,password or
		// SMTP credentials in subject (common in credential stuffing attacks)
		if (strings.Contains(subject, ":587,") || strings.Contains(subject, ":465,") ||
			strings.Contains(subject, ":25,")) &&
			strings.Contains(subject, "@") {
			findings = append(findings, alert.Finding{
				Severity: alert.Critical,
				Check:    "email_credential_leak",
				Message:  fmt.Sprintf("SMTP credentials leaked in email subject from %s", sender),
				Details:  fmt.Sprintf("The email subject contains what appears to be SMTP credentials (host:port,user,password). This account is likely compromised by a bulk mail service.\nSubject: %s", truncateDaemon(subject, 100)),
				Mailbox:  mailboxOnly(sender),
				Domain:   extractDomainFromEmail(sender),
				TenantID: mailAccountOwner(extractAuthUser(line)),
			})
		}
		// Also detect common spam subject patterns
		if strings.Contains(subjectLower, "password") && strings.Contains(subjectLower, "smtp") {
			findings = append(findings, alert.Finding{
				Severity: alert.High,
				Check:    "email_credential_leak",
				Message:  fmt.Sprintf("Suspicious email subject with SMTP/password keywords from %s", sender),
				Details:  truncateDaemon(line, 300),
				Mailbox:  mailboxOnly(sender),
				Domain:   extractDomainFromEmail(sender),
				TenantID: mailAccountOwner(extractAuthUser(line)),
			})
		}
	}

	// 5. Authentication from known bulk mail services. The login and the
	// connecting host come from Exim's metadata; the subject is sender text.
	if authUser := extractAuthUser(line); authUser != "" {
		if service := bulkMailServiceHost(line); service != "" {
			findings = append(findings, alert.Finding{
				Severity:     alert.Critical,
				Check:        "email_compromised_account",
				Message:      fmt.Sprintf("Compromised email account %s authenticated from bulk mail service %s", authUser, service),
				Details:      truncateDaemon(line, 300),
				Mailbox:      mailboxOnly(authUser),
				Domain:       extractDomainFromEmail(authUser),
				TenantID:     mailAccountOwner(authUser),
				LoginAccount: authUser,
			})
		}
	}

	// 6. Dovecot auth failure - brute force indicator
	// Format: "dovecot_login authenticator failed for (HELO) [IP]:port: 535 ... (set_id=user@domain)"
	if failure := eximlog.AuthFailure(line); strings.HasPrefix(failure.Authenticator, "dovecot_") {
		ip, account := failure.ClientIP, failure.Account
		msg := "Email authentication failure"
		if account != "" {
			msg += " for " + account
		}
		if ip != "" {
			msg += " from " + ip
		}
		// cPanel-local mailboxes log set_id as a bare local part with no
		// "@domain"; treating it as a Mailbox would leave the structured
		// field empty (mailboxOnly drops bare names) and force the
		// correlator to fall back to SourceIP, splitting one targeted
		// account across many attacker IPs. Route the bare form to
		// TenantID so the incident groups by account.
		mailbox, domain, tenant := splitMailAccount(account)
		findings = append(findings, alert.Finding{
			Severity: alert.High,
			Check:    "email_auth_failure_realtime",
			Message:  msg,
			Details:  truncateDaemon(line, 300),
			SourceIP: ip,
			Mailbox:  mailbox,
			Domain:   domain,
			TenantID: tenant,
		})
	}

	// 7. DKIM signing failures
	if dkimDomain := parseDKIMFailureDomain(line); dkimDomain != "" {
		dedupKey := "dkim_fail:" + dkimDomain
		if db := store.Global(); db != nil {
			lastAlert := db.GetMetaString(dedupKey)
			if lastAlert == "" || isDedupExpired(lastAlert, 24*time.Hour) {
				findings = append(findings, alert.Finding{
					Severity:  alert.Warning,
					Check:     "email_dkim_failure",
					Message:   fmt.Sprintf("DKIM signing failed for %s - check key file and DNS TXT record", dkimDomain),
					Details:   truncateDaemon(line, 300),
					Timestamp: logNow(),
					Domain:    dkimDomain,
				})
			}
		}
	}

	// 8. SPF/DMARC outbound rejections
	if spfDomain, spfReason := parseSPFDMARCRejection(line); spfDomain != "" {
		dedupKey := "spf_reject:" + spfDomain
		if db := store.Global(); db != nil {
			lastAlert := db.GetMetaString(dedupKey)
			if lastAlert == "" || isDedupExpired(lastAlert, 24*time.Hour) {
				findings = append(findings, alert.Finding{
					Severity:  alert.High,
					Check:     "email_spf_rejection",
					Message:   fmt.Sprintf("Outbound mail from %s rejected due to SPF/DMARC failure", spfDomain),
					Details:   fmt.Sprintf("Reason: %s\n%s", spfReason, truncateDaemon(line, 200)),
					Timestamp: logNow(),
					Domain:    spfDomain,
				})
			}
		}
	}

	// These windows also drive later actions, so even one expired send
	// must stay out of them.
	if replayTooOldToAct(logNow()) {
		return findings
	}

	// 9. Outbound rate limiting for authenticated users
	if strings.Contains(line, " <= ") && strings.Contains(line, "A=dovecot_") {
		authUser := extractAuthUser(line)
		if authUser != "" {
			rateFindings := checkEmailRate(authUser, cfg)
			findings = append(findings, rateFindings...)
		}
	}

	// 10. Cloud-relay credential abuse (multiple authenticated sends from
	// distinct cloud-provider IPs for the same mailbox).
	// Use the AUTH identity (A=dovecot_*:<user>), not the envelope-from:
	// the envelope-from can be forged by the attacker, while the AUTH
	// identity is the credential actually being abused and the one we
	// must lock out.
	// On cPanel the startup scan covers a replayed line.
	if !logReplaying() || !platform.Detect().IsCPanel() {
		now := logNow()
		detection := parseCloudRelayFinding(line, cfg, now)
		detection.respond(cfg, now)
		findings = append(findings, detection.findings...)
	}

	// 11. Authenticated sender profile: country diversity, source address
	// churn and recipient fan-out judged against the mailbox's own history.
	findings = append(findings, observeEximSend(line, cfg, logNow())...)
	findings = append(findings, observeReputationOutcome(cfg, line, logNow())...)

	// The evaluator reads the log's history itself when it starts.
	if eng := PHPRelayEvaluator(); eng != nil && !logReplaying() {
		findings = append(findings, eng.parsePHPRelayAccountVolume(line, logNow())...)
	}

	return findings
}

// extractEximDomain extracts a domain from an exim log line mentioning
// "Domain X has exceeded".
func extractEximDomain(line string) string {
	idx := strings.Index(line, "Domain ")
	if idx < 0 {
		return ""
	}
	rest := line[idx+7:]
	if sp := strings.IndexByte(rest, ' '); sp > 0 {
		return rest[:sp]
	}
	return rest
}

// parseSessionNew keeps the session metadata alongside the peer from the
// record envelope. The address in the detail fields need not be the peer.
func parseSessionNew(line string) (checks.SessionRecord, string, bool) {
	r, ok := checks.ParseSessionRecord(line)
	if !ok || r.Event != "NEW" {
		return checks.SessionRecord{}, "", false
	}
	switch r.Service {
	case "cpaneld", "webmaild":
	case "cpsrvd":
		if r.Attr("app") != "cpaneld" {
			return checks.SessionRecord{}, "", false
		}
	default:
		return checks.SessionRecord{}, "", false
	}
	addr, ok := r.ClientAddr()
	return r, addr.String(), ok
}

// isInfraIPDaemon is the realtime path's infra test. It delegates to the
// checks package so the two cannot drift: an earlier copy here lacked the
// Cloudflare branch, so realtime findings carried edge addresses that the
// scan path filters, and those were exported and blocked as attackers.
func isInfraIPDaemon(ip string, infraNets []string) bool {
	return checks.IsInfraIP(ip, infraNets)
}

// mergeInfraIPs combines top-level infra IPs with firewall-specific ones,
// deduplicating entries. This allows the firewall to include additional CIDRs
// (e.g. server's own range) that need port access but shouldn't suppress alerts.
func mergeInfraIPs(topLevel, fwSpecific []string) []string {
	return firewall.MergeInfraIPs(topLevel, fwSpecific)
}

// outgoingMailHoldUsersPath is the cPanel file listing users currently
// under OUTGOING_MAIL_HOLD. Read-only; cPanel/WHM owns mutation. var
// (not const) so tests can point it at a fixture.
var outgoingMailHoldUsersPath = "/etc/outgoing_mail_hold_users"

// whmapi1HoldExec invokes `whmapi1 hold_outgoing_email user=<user>`.
// Declared as var so tests can replace it without spawning whmapi1.
var whmapi1HoldExec = func(user string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return uapiCommand(ctx, "whmapi1", "hold_outgoing_email", "user="+user, "--output=json")
}

// whmapi1ReleaseExec invokes `whmapi1 release_outgoing_email user=<user>`.
// var so tests can replace it without spawning whmapi1.
var whmapi1ReleaseExec = func(user string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return uapiCommand(ctx, "whmapi1", "release_outgoing_email", "user="+user, "--output=json")
}

// userOnOutgoingMailHold reports whether the cPanel user already appears
// in /etc/outgoing_mail_hold_users. Used to short-circuit redundant
// whmapi1 calls when exim re-emits "exceeded max defers/failures" every
// retry hour while the hold is already active.
func userOnOutgoingMailHold(user string) bool {
	held, _ := outgoingMailHoldState(user)
	return held
}

// outgoingMailHoldState reads whether cPanel holds the user's outgoing mail.
// A missing list means no account is held; any other read failure is an
// error, so a caller can tell "not held" from "cannot tell".
func outgoingMailHoldState(user string) (bool, error) {
	if user == "" {
		return false, nil
	}
	f, err := os.Open(outgoingMailHoldUsersPath)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) == user {
			return true, nil
		}
	}
	return false, scanner.Err()
}

// maybeHoldOutgoingMail holds outgoing mail for the account that owns a
// domain after sustained mail abuse. It goes through the same entry point as
// a mailbox suspension, so it honours auto-response and dry-run, is recorded,
// and can be released. It returns true only when a hold was applied or is
// already active, so callers can keep their hold-dedup bookkeeping accurate.
func maybeHoldOutgoingMail(cfg *config.Config, domainOrEmail string) bool {
	subject := domainOrEmail
	if at := strings.LastIndexByte(subject, '@'); at >= 0 {
		subject = subject[at+1:]
	}
	stopped := respondToCompromise(cfg, mailboxCompromise{
		Subject:  subject,
		Check:    "email_spam_outbreak",
		Reason:   "outbound spam blast with deferred and failed deliveries",
		Evidence: evidenceSending,
		At:       logNow(),
	})
	return stopped
}

// autoSuspendOutgoingMail calls whmapi1 to hold outgoing mail for the cPanel
// account that owns the given domain or email address. It returns true when
// the hold is applied or already active. Declared as var so tests can swap in
// a recorder without spawning whmapi1.
var autoSuspendOutgoingMail = autoSuspendOutgoingMailReal

func autoSuspendOutgoingMailReal(domainOrEmail string) bool {
	if domainOrEmail == "" {
		return false
	}
	domain := domainOrEmail
	if atIdx := strings.LastIndexByte(domain, '@'); atIdx >= 0 {
		domain = domain[atIdx+1:]
	}
	user := lookupCPanelUser(domain)
	if user == "" {
		fmt.Fprintf(os.Stderr, "[%s] auto-suspend: could not find cPanel user for domain %s\n",
			time.Now().Format("2006-01-02 15:04:05"), domain)
		return false
	}
	return holdCPanelAccount(user)
}

// holdCPanelAccount holds one cPanel account's outgoing mail. var so tests
// can swap in a recorder without spawning whmapi1.
var holdCPanelAccount = holdCPanelAccountReal

func holdCPanelAccountReal(user string) bool {
	// Skip if cPanel already lists this user as held. Re-issuing the
	// hold has no operational effect, but on a sustained exim retry
	// loop (queued bounces keep the defer/fail ratio above threshold
	// hour after hour) the redundant whmapi1 calls produce a stream
	// of "AUTO-SUSPEND" log lines that look like a fresh incident.
	if userOnOutgoingMailHold(user) {
		return true
	}
	out, err := whmapi1HoldExec(user)
	if err == nil {
		err = whmapi1ResultError(out)
	}
	rec := actionlog.Record{
		Op:      "respond.hold_outgoing_mail",
		Action:  "hold_outgoing_email",
		Target:  user,
		Account: user,
		Command: []string{"whmapi1", "hold_outgoing_email", "user=" + user, "--output=json"},
		Undo:    "whmapi1 release_outgoing_email " + mailboxShellArg("user="+user),
		Result:  actionlog.Applied,
	}
	if err != nil {
		rec.Result, rec.Error = actionlog.Failed, err.Error()
		actionlog.Write(rec)
		fmt.Fprintf(os.Stderr, "[%s] auto-suspend: whmapi1 hold_outgoing_email failed for %s: %v\n%s\n",
			time.Now().Format("2006-01-02 15:04:05"), user, err, string(out))
		return false
	}
	actionlog.Write(rec)
	fmt.Fprintf(os.Stderr, "[%s] AUTO-SUSPEND: outgoing mail held for cPanel user %s\n",
		time.Now().Format("2006-01-02 15:04:05"), user)
	return true
}

// userdomainsPath is the cPanel domain→user map file. var (not const)
// so tests can point it at a fixture under t.TempDir(). Production must
// not mutate at runtime.
var userdomainsPath = "/etc/userdomains"

// lookupCPanelUser finds the cPanel username that owns a domain.
// Reads userdomainsPath which maps "domain: user" per line.
func lookupCPanelUser(domain string) string {
	f, err := os.Open(userdomainsPath)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		d := strings.TrimSpace(parts[0])
		u := strings.TrimSpace(parts[1])
		if strings.EqualFold(d, domain) {
			return u
		}
	}
	return ""
}

// extractMailHoldSender extracts the account/domain from outgoing mail hold messages.
//
// Two formats:
//
//	"Sender user@domain has an outgoing mail hold" -> "user@domain"
//	"Domain example.com has an outgoing mail hold" -> "example.com"
func extractMailHoldSender(line string) string {
	// Try "Sender user@domain" first
	if idx := strings.Index(line, "Sender "); idx >= 0 {
		rest := line[idx+7:]
		if sp := strings.IndexByte(rest, ' '); sp > 0 {
			return rest[:sp]
		}
		return rest
	}
	// Try "Domain example.com" format
	if idx := strings.Index(line, "Domain "); idx >= 0 {
		rest := line[idx+7:]
		if sp := strings.IndexByte(rest, ' '); sp > 0 {
			return rest[:sp]
		}
		return rest
	}
	return ""
}

func recordRecentOutgoingMailHold(domain string) {
	if domain == "" {
		return
	}
	db := store.Global()
	if db == nil {
		return
	}
	_ = db.SetMetaString("email_hold_seen:"+domain, logNow().Format(time.RFC3339))
}

func recentOutgoingMailHold(domain string) bool {
	if domain == "" {
		return false
	}
	db := store.Global()
	if db == nil {
		return false
	}
	stored := db.GetMetaString("email_hold_seen:" + domain)
	return stored != "" && !isDedupExpired(stored, recentOutgoingMailHoldWindow)
}

func truncateDaemon(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// parseDKIMFailureDomain extracts domain from "DKIM: signing failed for {domain}"
func parseDKIMFailureDomain(line string) string {
	const prefix = "DKIM: signing failed for "
	idx := strings.Index(line, prefix)
	if idx < 0 {
		return ""
	}
	rest := line[idx+len(prefix):]
	end := strings.IndexAny(rest, ": \t\n")
	if end < 0 {
		return rest
	}
	return rest[:end]
}

// mailAddressRe matches a word holding a mail address. Exim and the remote
// server repeat the recipient, and dmarc@ or spf@ there is only a mailbox.
var mailAddressRe = regexp.MustCompile(`\S*@\S*`)

// parseSPFDMARCRejection extracts the sender domain and rejection reason from
// an exim ** permanent failure line. Exim names the sender there only when
// asked to, so the message's arrival is the fallback.
func parseSPFDMARCRejection(line string) (senderDomain, reason string) {
	p, text, ok := eximlog.SplitPrefix(line, time.UTC)
	if !ok {
		return "", ""
	}
	sender, reason, ok := eximlog.DeliveryFailure(text)
	if !ok || !isSPFDMARCRelated(mailAddressRe.ReplaceAllString(reason, " ")) {
		return "", ""
	}
	domain := extractDomainFromEmail(sender)
	if sender == "" {
		domain, _ = arrivalDomains.sender(p.MessageID)
	}
	if domain == "" {
		return "", ""
	}
	if len(reason) > 200 {
		reason = reason[:200]
	}
	return domain, reason
}

// isSPFDMARCRelated checks if a rejection reason is SPF/DMARC related.
// Generic 5.7.1 alone is NOT sufficient - requires explicit auth keywords.
func isSPFDMARCRelated(reason string) bool {
	if reason == "" {
		return false
	}
	lower := strings.ToLower(reason)
	for _, kw := range []string{"spf", "dmarc", "dkim"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	for _, code := range []string{"5.7.23", "5.7.25", "5.7.26"} {
		if strings.Contains(lower, code) {
			return true
		}
	}
	if strings.Contains(lower, "5.7.1") {
		if strings.Contains(lower, "authentication") || strings.Contains(lower, "ptr record") ||
			strings.Contains(lower, "sender policy") || strings.Contains(lower, "alignment") {
			return true
		}
	}
	return false
}

// isDedupExpired checks if a stored RFC3339 timestamp is older than the given duration.
func isDedupExpired(stored string, window time.Duration) bool {
	t, err := time.Parse(time.RFC3339, stored)
	if err != nil {
		return true
	}
	return logNow().Sub(t) > window
}

// --- Outbound email rate limiting ---

// rateWindow tracks send timestamps for a single authenticated user.
type rateWindow struct {
	mu                   sync.Mutex
	times                []time.Time
	warnedAt, criticalAt time.Time
}

// add appends a timestamp to the window.
func (rw *rateWindow) add(t time.Time) {
	rw.times = append(rw.times, t)
}

// countInWindow returns the number of timestamps within the window duration.
// Caller must hold rw.mu.
func (rw *rateWindow) countInWindow(now time.Time, window time.Duration) int {
	cutoff := now.Add(-window)
	count := 0
	for _, t := range rw.times {
		if t.After(cutoff) {
			count++
		}
	}
	return count
}

// prune removes timestamps older than the window duration and resets the
// alerted flag when the count drops below thresholds. Caller must hold rw.mu.
func (rw *rateWindow) prune(now time.Time, window time.Duration) {
	rw.times = pruneTimes(rw.times, now.Add(-window))
}

// emailRateWindows tracks per-user send rate windows.
var emailRateWindows sync.Map // map[string]*rateWindow

// extractAuthUser shares the Exim identity parser with scheduled mail checks.
func extractAuthUser(line string) string {
	return eximlog.AuthenticatedUser(line)
}

// bulkMailServiceHost returns the known bulk mail service named by the
// connecting host or its greeting in the arrival's H= field, or "".
func bulkMailServiceHost(line string) string {
	start, ok := eximlog.HFieldStart(line)
	if !ok {
		return ""
	}
	_, end := eximlog.HFieldClientIPAndEnd(line[start:])
	if end == 0 {
		return ""
	}
	host := strings.ToLower(line[start : start+end])
	for _, service := range []string{
		"truelist.io", "sendinblue.com", "mailspree.co",
		"bulkmailer.", "massmailsoftware.", "sendblaster.",
	} {
		if strings.Contains(host, service) {
			return service
		}
	}
	return ""
}

// isHighVolumeSender checks if a user is in the high-volume senders allowlist.
func isHighVolumeSender(user string, allowlist []string) bool {
	for _, allowed := range allowlist {
		if strings.EqualFold(user, allowed) {
			return true
		}
	}
	return false
}

// extractDomainFromEmail returns the domain part of an email address.
func extractDomainFromEmail(email string) string {
	idx := strings.LastIndexByte(email, '@')
	if idx < 0 || idx >= len(email)-1 {
		return ""
	}
	return email[idx+1:]
}

// mailboxOnly returns the input only when it looks like a full mailbox
// (contains '@'); otherwise returns "". Used by realtime emit sites that
// receive either "user@domain" or a bare domain — the bare domain belongs
// in the Domain field, not Mailbox, so the correlator does not collapse
// distinct mailboxes onto a domain key.
func mailboxOnly(s string) string {
	if strings.IndexByte(s, '@') < 0 {
		return ""
	}
	return s
}

// splitMailAccount classifies an authenticated mail account string into
// the three correlation fields. A full mailbox ("user@domain") routes to
// Mailbox + Domain. A bare local part (cPanel-style, no '@') routes to
// TenantID so the incident correlator groups by account, not by attacker
// SourceIP. An empty input returns three empty strings.
func splitMailAccount(account string) (mailbox, domain, tenant string) {
	if account == "" {
		return "", "", ""
	}
	if strings.IndexByte(account, '@') < 0 {
		return "", "", account
	}
	return account, extractDomainFromEmail(account), ""
}

// hasRecentCompromisedFinding checks if there's a recent email_compromised_account
// or email_spam_outbreak finding for the given domain (suppresses rate alerts).
func hasRecentCompromisedFinding(domain string) bool {
	emailRateSuppressed.mu.Lock()
	defer emailRateSuppressed.mu.Unlock()
	if ts, ok := emailRateSuppressed.domains[domain]; ok {
		if logNow().Sub(ts) < time.Hour {
			return true
		}
		delete(emailRateSuppressed.domains, domain)
	}
	return false
}

// emailRateSuppressed tracks domains with recent compromised/spam findings.
var emailRateSuppressed = struct {
	mu      sync.Mutex
	domains map[string]time.Time
}{domains: make(map[string]time.Time)}

// RecordCompromisedDomain marks a domain as having a recent compromised finding.
func RecordCompromisedDomain(domain string) {
	emailRateSuppressed.mu.Lock()
	defer emailRateSuppressed.mu.Unlock()
	emailRateSuppressed.domains[domain] = logNow()
}

// domainHasOutboundBlast reports whether authenticated senders under the given
// domain have produced enough outbound volume within the rate window to
// corroborate an actual spam outbreak. A cPanel defer/fail governor trip alone
// is not such evidence. Returns false when rate thresholds are unconfigured, so
// an operator who has not tuned the rate window never auto-holds on a bare
// governor line.
func domainHasOutboundBlast(domain string, cfg *config.Config) bool {
	if domain == "" || cfg == nil {
		return false
	}
	threshold := cfg.EmailProtection.RateWarnThreshold
	windowDur := time.Duration(cfg.EmailProtection.RateWindowMin) * time.Minute
	if threshold <= 0 || windowDur <= 0 {
		return false
	}
	now := logNow()
	total := 0
	emailRateWindows.Range(func(key, val any) bool {
		user, ok := key.(string)
		if !ok || !strings.EqualFold(extractDomainFromEmail(user), domain) {
			return true
		}
		rw, ok := val.(*rateWindow)
		if !ok {
			return true
		}
		rw.mu.Lock()
		total += rw.countInWindow(now, windowDur)
		rw.mu.Unlock()
		return total < threshold // stop iterating once corroborated
	})
	return total >= threshold
}

// checkEmailRate processes an outbound email for rate limiting.
// Returns findings if thresholds are exceeded.
func checkEmailRate(user string, cfg *config.Config) (findings []alert.Finding) {
	// Registered before the unlock defer so owner I/O runs after it.
	defer func() { stampMailAccountOwner(findings, user) }()
	// Guard: skip if thresholds are zero (misconfigured or disabled)
	if cfg.EmailProtection.RateWarnThreshold <= 0 || cfg.EmailProtection.RateCritThreshold <= 0 {
		return nil
	}
	if isHighVolumeSender(user, cfg.EmailProtection.HighVolumeSenders) {
		return nil
	}

	// Load or create rate window for this user
	val, _ := emailRateWindows.LoadOrStore(user, &rateWindow{})
	rw := val.(*rateWindow)

	now := logNow()
	windowDur := time.Duration(cfg.EmailProtection.RateWindowMin) * time.Minute

	rw.mu.Lock()
	defer rw.mu.Unlock()

	// Check domain suppression BEFORE adding to window - prevents
	// phantom rate inflation for suppressed domains.
	domain := extractDomainFromEmail(user)
	if domain != "" && hasRecentCompromisedFinding(domain) {
		return nil
	}

	rw.add(now)
	count := rw.countInWindow(now, windowDur)

	// Reset alerted state when count drops below warn threshold -
	// allows re-alerting on the next burst after the window slides.
	if count < cfg.EmailProtection.RateWarnThreshold {
		rw.warnedAt, rw.criticalAt = time.Time{}, time.Time{}
	}

	mailbox, domain, _ := splitMailAccount(user)
	if count >= cfg.EmailProtection.RateCritThreshold {
		if rw.criticalAt.IsZero() {
			rw.criticalAt = now
			findings = append(findings, alert.Finding{
				Severity:     alert.Critical,
				Check:        "email_rate_critical",
				Timestamp:    now,
				LoginAccount: user,
				Message:      fmt.Sprintf("Email rate CRITICAL: %s sent %d messages in %d minutes (threshold: %d)", user, count, cfg.EmailProtection.RateWindowMin, cfg.EmailProtection.RateCritThreshold),
				Details:      fmt.Sprintf("User: %s\nMessages in window: %d\nWindow: %d minutes\nThreshold: %d", user, count, cfg.EmailProtection.RateWindowMin, cfg.EmailProtection.RateCritThreshold),
				Mailbox:      mailbox,
				Domain:       domain,
			})
		}
	} else if count >= cfg.EmailProtection.RateWarnThreshold {
		if rw.warnedAt.IsZero() && rw.criticalAt.IsZero() {
			rw.warnedAt = now
			findings = append(findings, alert.Finding{
				Severity:     alert.High,
				Check:        "email_rate_warning",
				Timestamp:    now,
				LoginAccount: user,
				Message:      fmt.Sprintf("Email rate WARNING: %s sent %d messages in %d minutes (threshold: %d)", user, count, cfg.EmailProtection.RateWindowMin, cfg.EmailProtection.RateWarnThreshold),
				Details:      fmt.Sprintf("User: %s\nMessages in window: %d\nWindow: %d minutes\nThreshold: %d", user, count, cfg.EmailProtection.RateWindowMin, cfg.EmailProtection.RateWarnThreshold),
				Mailbox:      mailbox,
				Domain:       domain,
			})
		}
	}

	return findings
}

// Release just this threshold's claim. A critical drop must not forget a
// delivered warning, nor may a delayed refusal undo a later burst.
func releaseEmailRate(f alert.Finding) {
	v, ok := emailRateWindows.Load(f.LoginAccount)
	if !ok {
		return
	}
	rw := v.(*rateWindow)
	rw.mu.Lock()
	defer rw.mu.Unlock()
	claimed := &rw.warnedAt
	if f.Check == "email_rate_critical" {
		claimed = &rw.criticalAt
	}
	if claimed.Equal(f.Timestamp) {
		*claimed = time.Time{}
	}
}

// StartEmailRateEviction starts a background goroutine that prunes expired
// rate windows every 10 minutes. Same pattern as StartModSecEviction.
func StartEmailRateEviction(stopCh <-chan struct{}) {
	obs.Go("email-rate-eviction", func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case now := <-ticker.C:
				evictEmailRateWindows(now)
			}
		}
	})
}

// evictEmailRateWindows prunes all per-user rate windows and deletes empty entries.
func evictEmailRateWindows(now time.Time) {
	// Use a generous 60-minute eviction window to avoid premature deletion.
	// The actual rate window is checked during rate evaluation.
	evictWindow := 60 * time.Minute
	emailRateWindows.Range(func(key, val any) bool {
		rw := val.(*rateWindow)
		rw.mu.Lock()
		rw.prune(now, evictWindow)
		empty := len(rw.times) == 0
		if empty {
			rw.warnedAt, rw.criticalAt = time.Time{}, time.Time{}
		}
		rw.mu.Unlock()
		if empty {
			emailRateWindows.Delete(key)
		}
		return true
	})

	// Also prune the suppressed domains map
	emailRateSuppressed.mu.Lock()
	for domain, ts := range emailRateSuppressed.domains {
		if time.Since(ts) > time.Hour {
			delete(emailRateSuppressed.domains, domain)
		}
	}
	emailRateSuppressed.mu.Unlock()
}
