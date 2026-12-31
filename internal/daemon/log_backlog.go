package daemon

import (
	"cmp"
	"container/heap"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/eximlog"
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
	return logReplaying() && !freshLogTime(at)
}

func freshLogTime(at time.Time) bool {
	age := time.Since(at)
	return age >= 0 && age < admission.RootFreshness
}

// A queued finding may wait for the baseline or another mailbox response.
func expiredLogFinding(f alert.Finding) bool {
	return !f.LogReplayAt.IsZero() && !freshLogTime(f.LogReplayAt)
}

// Keep the full batch for history and notification. A held report must
// not seed a new incident or an automatic response when it finally leaves.
func currentResponseEvidence(findings []alert.Finding) []alert.Finding {
	if !slices.ContainsFunc(findings, expiredLogFinding) {
		return findings
	}
	return slices.DeleteFunc(slices.Clone(findings), expiredLogFinding)
}

// setReplayIdentity keeps an old replayed finding apart from a recent one it
// shares its key with. Batches keep the first of a key and automatic blocks
// refuse old evidence, so the old one would shield an attack still going on.
// Findings from a log any local user can write never block, and the scheduled
// scans must recognise them as the ones they build themselves.
func setReplayIdentity(f *alert.Finding, producer admission.ProducerID, at time.Time) {
	if logReplaying() {
		markReplayed(f, producer, at)
	}
}

func markReplayed(f *alert.Finding, producer admission.ProducerID, at time.Time) {
	f.LogReplayAt = at
	prefix := "backlog:"
	if !freshLogTime(at) {
		f.AutoIPResponseEvaluated = true
		prefix = "expired:"
	} else if time.Since(at) <= replayFresh {
		return
	}
	if !checkpolicy.ProducerWritableLog(producer) && !strings.HasPrefix(f.DedupKey, prefix) {
		f.DedupKey = prefix + f.Key()
	}
}

// backlogTime is when a replayed line was written, by the server's own stamp.
// A line without one, or stamped in the future, is undated.
func backlogTime(producer admission.ProducerID, line string, now time.Time) (time.Time, bool) {
	var at time.Time
	var ok bool
	switch producer {
	case checkpolicy.ProducerAccessLog:
		at, ok = checks.AccessLogTime(line)
	case checkpolicy.ProducerModSecLog:
		at, ok = modsec.ErrorLogTime(line)
	case checkpolicy.ProducerCpanelAccessLog:
		at, ok = checks.CPanelAccessLogTime(line)
	case checkpolicy.ProducerEximLog:
		at, ok = eximlog.LineTime(line, now.Location())
	case checkpolicy.ProducerMailLog, checkpolicy.ProducerFTPLog, checkpolicy.ProducerStalwartLog:
		at, ok = backlogSyslogTime(line, now, producer != checkpolicy.ProducerStalwartLog)
	default:
		at, ok = logLineTime(line, now)
	}
	if !ok || at.IsZero() || at.After(now) {
		return time.Time{}, false
	}
	switch producer {
	case checkpolicy.ProducerAccessLog, checkpolicy.ProducerCpanelAccessLog:
		if !uniqueWebTime(line, at) {
			return time.Time{}, false
		}
	case checkpolicy.ProducerEximLog:
		// In a spring-forward gap ParseInLocation silently chooses
		// another hour. An explicit offset does not have that ambiguity.
		if localLogStamp(producer, line) && !strings.HasPrefix(line, at.Format(time.DateTime)) {
			return time.Time{}, false
		}
	}
	return at, true
}

// The common access parser accepts the first request-shaped field.
// A quoted username containing a second such field cannot date a replay.
// Compare the offset as written too: time.Parse normalizes invalid minutes.
func uniqueWebTime(line string, at time.Time) bool {
	_, offset := at.Zone()
	if offset <= -86400 || offset >= 86400 {
		return false
	}
	found := false
	for {
		before, rest, ok := strings.Cut(line, "]")
		if !ok {
			return found
		}
		line = rest
		open := strings.LastIndexByte(before, '[')
		if open < 0 || !strings.HasPrefix(strings.TrimLeft(rest, " \t"), `"`) {
			continue
		}
		stamp := before[open+1:]
		if len(stamp) < len("01/02/2006:15:04:05 -0700") || stamp[len(stamp)-6] != ' ' {
			continue
		}
		if found || !strings.HasSuffix(stamp, at.Format("-0700")) {
			return false
		}
		found = true
	}
}

// A traditional syslog stamp has no year. Resolve it in the server's
// location and reject calendar and daylight-saving normalization.
func backlogSyslogTime(line string, now time.Time, traditional bool) (time.Time, bool) {
	if end := strings.IndexAny(line, " \t"); end > 0 {
		stamp := line[:end]
		if at, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
			// time.Parse accepts +24:00 and normalizes +00:60.
			if !strings.HasSuffix(stamp, "Z") && (stamp[len(stamp)-5:len(stamp)-3] >= "24" || stamp[len(stamp)-2:] >= "60") {
				return time.Time{}, false
			}
			return at, true
		}
	}
	if !traditional || len(line) <= len(time.Stamp) || (line[len(time.Stamp)] != ' ' && line[len(time.Stamp)] != '\t') {
		return time.Time{}, false
	}
	at := smtpAuthLogTime(line, now)
	return at, !at.IsZero() && at.Format(time.Stamp) == line[:len(time.Stamp)]
}

// Zone-free stamps are ambiguous when the host changed its local zone
// while stopped, or when the same wall time occurs twice during a fold.
func ambiguousLocalTime(at time.Time) bool {
	start, end := at.ZoneBounds()
	_, offset := at.Zone()
	for _, boundary := range []time.Time{start, end} {
		if boundary.IsZero() || at.Sub(boundary).Abs() > 24*time.Hour {
			continue
		}
		_, before := boundary.Add(-time.Second).Zone()
		_, after := boundary.Zone()
		if before <= after {
			continue
		}
		other := at.Add(time.Duration(before-after) * time.Second)
		if offset == after {
			other = at.Add(-time.Duration(before-after) * time.Second)
		}
		if other.Format(time.DateTime) == at.Format(time.DateTime) {
			return true
		}
	}
	return false
}

func localLogStamp(producer admission.ProducerID, line string) bool {
	switch producer {
	case checkpolicy.ProducerAccessLog, checkpolicy.ProducerCpanelAccessLog, checkpolicy.ProducerStalwartLog:
		return false
	case checkpolicy.ProducerModSecLog:
		return true
	case checkpolicy.ProducerMailLog, checkpolicy.ProducerFTPLog:
		return len(line) > 3 && line[3] == ' '
	}
	// Only the zone beside the server's timestamp counts. A later field
	// can contain arbitrary client text.
	if strings.HasPrefix(line, "[") {
		stamp, _, _ := strings.Cut(line, "]")
		return len(strings.Fields(stamp)) < 3
	}
	i := 0
	for field := range strings.FieldsSeq(line) {
		i++
		if i <= 2 {
			continue
		}
		if i == 3 && len(field) >= 3 && field[0] == '[' && field[len(field)-1] == ']' &&
			strings.Trim(field[1:len(field)-1], "0123456789") == "" {
			continue
		}
		return field[0] != '+' && field[0] != '-'
	}
	return true
}

// logPart is one file of a backlog and where to read it from.
type logPart struct {
	// following preserves the newer file's checkpoint while the last
	// writer to the renamed file is replayed.
	following *rotatedPosition
	f         *os.File
	id        logFileID
	offset    int64
	size      int64
}

// logBacklog is what a watcher has to read before it goes live.
type logBacklog struct {
	parts []logPart // oldest first; the last is the file being followed
	// handledUntil: lines dated up to here may have been handled before the
	// restart. The first later line ends the doubt, as logs grow in order.
	handledUntil   time.Time
	replacedBefore time.Time
	zoneChanged    bool
	started        time.Time
	// last is the latest time read so far, the best guess for an undated line.
	last time.Time
	// next waits for the turn of a line written at at; false means stop.
	next func(at time.Time) bool
	stop <-chan struct{}
}

// date returns the time to count line at, whether the line itself says so,
// and whether it may have been handled before the restart.
func (b *logBacklog) date(producer admission.ProducerID, line string) (at time.Time, dated, handled bool) {
	now := b.started
	if now.IsZero() {
		now = time.Now()
	}
	at, dated = backlogTime(producer, line, now)
	if dated && localLogStamp(producer, line) && (b.zoneChanged || ambiguousLocalTime(at)) {
		dated = false
	}
	if dated && at.Before(b.replacedBefore) {
		return at, true, true
	}
	if !b.handledUntil.IsZero() {
		if !dated || !at.After(b.handledUntil) {
			return at, dated, true
		}
		b.handledUntil = time.Time{}
	}
	if !dated {
		// Keep the report in sequence without lending an undated line
		// a recent timestamp, even when the previous line was fresh.
		fallback := now.Add(-admission.RootFreshness)
		if b.last.Before(fallback) {
			fallback = b.last
		}
		return fallback, false, false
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
	_, offset := pos.At.In(time.Local).Zone()
	b := &logBacklog{last: pos.At, handledUntil: pos.maybeHandledUntil(boot), started: time.Now(), zoneChanged: pos.LocalOffset != nil && *pos.LocalOffset != offset}
	if prev := pos.Previous; prev != nil && prev.sameFile(info) && prev.matches(cur.f, info) {
		// The two files traded names again while the daemon was down.
		pos.filePosition, prev.filePosition = prev.filePosition, pos.filePosition
	}
	var files []fs.FileInfo
	dir := filepath.Dir(path)
	currentMatches := pos.Offset > 0 && pos.sameFile(info) && pos.matches(cur.f, info)
	if pos.Previous != nil || !currentMatches {
		files = rotatedLogs(dir, base, info)
	}
	var previous *logPart
	if prev := pos.Previous; prev != nil {
		// Only the saved inode can still have a writer. Do not follow a
		// different log just because it repeats the same prefix.
		for i := len(files) - 1; i >= 0; i-- {
			if !prev.sameFile(files[i]) {
				continue
			}
			if part, ok := openSavedRotation(dir, files[i], prev.filePosition); ok {
				part.following = &rotatedPosition{pos.filePosition, prev.Until}
				previous = &part
			}
			// Older rotations have already been drained, even if a late
			// write left them with a newer modification time.
			files = files[i+1:]
			break
		}
	}
	if currentMatches {
		cur.offset = pos.Offset
		b.parts = []logPart{cur}
	} else {
		rotated, found := openRotatedParts(dir, files, info, pos)
		if !found && pos.matches(cur.f, info) {
			// A restored copy can have a new inode. Prefer a rotated
			// original when available, even if the new prefix repeats.
			cur.offset = pos.Offset
			found = true
		}
		if !found {
			csmlog.Warn("the log was replaced while CSM was down and its unread rest was not found", "log", path)
			// A restored prefix can contain already handled lines. Do not
			// discard the whole second containing the checkpoint or every
			// undated record up to the next usable timestamp.
			b.replacedBefore = pos.At.Truncate(time.Second)
		}
		b.parts = slices.Concat(rotated, []logPart{cur})
	}
	if previous != nil {
		b.parts = slices.Insert(b.parts, 0, *previous)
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

func rotatedLogs(dir, base string, current os.FileInfo) []fs.FileInfo {
	listing, err := os.Open(dir) // #nosec G304 -- parent of the configured log.
	if err != nil {
		csmlog.Warn("cannot look for rotated logs", "dir", dir, "err", err)
		return nil
	}
	defer listing.Close()
	// Keep memory and the number of open descriptors independent of the
	// number of domains sharing a log directory.
	var files []fs.FileInfo
	for {
		entries, err := listing.ReadDir(256)
		for _, e := range entries {
			if !isRotatedLogName(e.Name(), base) || !e.Type().IsRegular() {
				continue
			}
			info, infoErr := e.Info()
			if infoErr != nil || !info.Mode().IsRegular() || os.SameFile(info, current) {
				continue
			}
			idx, _ := slices.BinarySearchFunc(files, info, compareRotations)
			if idx == 0 && len(files) == maxRotatedLogs {
				continue
			}
			files = slices.Insert(files, idx, info)
			if len(files) > maxRotatedLogs {
				files = files[1:]
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				csmlog.Warn("cannot list rotated logs", "dir", dir, "err", err)
			}
			break
		}
	}
	return files
}

// openRotatedParts opens the rotated file pos was saved in, from pos on, and
// the ones rotated after it. current is the file now being written.
func openRotatedParts(dir string, files []fs.FileInfo, current os.FileInfo, pos logPosition) ([]logPart, bool) {
	if pos.Offset == 0 && pos.sameFile(current) {
		// Copytruncate leaves an empty checkpoint on the very same
		// inode. There is no prefix to match. Only copies written
		// after the empty file was observed can contain unread bytes.
		files = slices.DeleteFunc(files, func(f fs.FileInfo) bool { return !f.ModTime().After(pos.At) })
		return openLaterRotations(dir, files, nil), true
	}
	// Prefer the actual file over a copy with the same marker.
	exact := slices.ContainsFunc(files, pos.sameFile)
	for i := len(files) - 1; i >= 0; i-- {
		candidate := files[i]
		if exact && !pos.sameFile(candidate) {
			continue
		}
		part, ok := openSavedRotation(dir, candidate, pos.filePosition)
		if !ok {
			continue
		}
		return openLaterRotations(dir, files[i+1:], []logPart{part}), true
	}
	return nil, false
}

func openSavedRotation(dir string, candidate fs.FileInfo, pos filePosition) (logPart, bool) {
	name := filepath.Join(dir, candidate.Name())
	if isCompressedLog(name) {
		skipLogBytes(name, candidate.Size(), "the rotated log is compressed")
		return logPart{}, false
	}
	part, info, err := openLogPart(name, openRegularLog)
	if err != nil {
		return logPart{}, false
	}
	if !os.SameFile(info, candidate) || !pos.matches(part.f, info) {
		_ = part.f.Close()
		return logPart{}, false
	}
	part.offset = pos.Offset
	return part, true
}

func openLaterRotations(dir string, files []fs.FileInfo, parts []logPart) []logPart {
	seen := make(map[logFileID]bool)
	for _, p := range parts {
		seen[p.id] = true
	}
	for _, next := range files {
		name := filepath.Join(dir, next.Name())
		if isCompressedLog(name) {
			skipLogBytes(name, next.Size(), "the rotated log is compressed")
			continue
		}
		part, opened, err := openLogPart(name, openRegularLog)
		if err != nil {
			skipLogBytes(name, next.Size(), err.Error())
			continue
		}
		if !os.SameFile(next, opened) || seen[part.id] {
			_ = part.f.Close()
			continue
		}
		seen[part.id] = true
		parts = append(parts, part)
	}
	return parts
}

// Numeric rotations count backwards. Dates, including Stalwart's UTC
// days, count forwards. A writer can keep the older file open longer.
func compareRotations(a, b fs.FileInfo) int {
	x, y := rotationSuffix(a.Name()), rotationSuffix(b.Name())
	if len(x) < 8 && len(y) < 8 {
		i, e1 := strconv.Atoi(x)
		j, e2 := strconv.Atoi(y)
		if e1 == nil && e2 == nil {
			return cmp.Or(cmp.Compare(j, i), cmp.Compare(a.Name(), b.Name()))
		}
	}
	if len(x) >= 8 && len(y) >= 8 {
		return cmp.Or(cmp.Compare(x, y), cmp.Compare(a.Name(), b.Name()))
	}
	// Different naming conventions must still form a total order.
	return cmp.Compare(len(x), len(y))
}

func rotationSuffix(name string) string {
	if isCompressedLog(name) {
		name = strings.TrimSuffix(name, filepath.Ext(name))
	}
	if len(name) > 10 && name[len(name)-6] == '-' {
		return name[len(name)-10:]
	}
	return name[strings.LastIndexAny(name, ".-")+1:]
}

func isRotatedLogName(name, base string) bool {
	rest, ok := strings.CutPrefix(name, base)
	if !ok || len(rest) < 2 || (rest[0] != '.' && rest[0] != '-') {
		return false
	}
	suffix := rest[1:]
	if isCompressedLog(name) {
		suffix = strings.TrimSuffix(suffix, filepath.Ext(name))
	}
	if len(suffix) == 10 {
		_, err := time.Parse(time.DateOnly, suffix)
		return err == nil
	}
	return len(suffix) > 0 && len(suffix) <= 8 && strings.Trim(suffix, "0123456789") == ""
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
			if len(b.parts) == 1 && b.parts[0].id.same(w.fileID) && b.parts[0].offset == w.offset && b.parts[0].size == w.offset {
				b.closeFiles()
				w.savePosition()
				return
			}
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
	history *Daemon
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
		defer restore()
		defer func() { r.history, r.sources = nil, nil }()
		replayInOrder(r.sources, d.stopCh)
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

// Keep just the next record of each source in a heap. Advancing one
// busy source must not scan every other log for every line.
type replayHead struct {
	at      time.Time
	session bool
	index   int
	next    func() (time.Time, bool)
	close   func()
}

type replayHeads []*replayHead

func (h replayHeads) Len() int { return len(h) }
func (h replayHeads) Less(i, j int) bool {
	// Session timestamps have second precision. Read the other logs
	// through that second before deciding if a login followed guesses.
	if h[i].session != h[j].session && h[i].at.Unix() == h[j].at.Unix() {
		return h[j].session
	}
	return cmp.Or(h[i].at.Compare(h[j].at), cmp.Compare(h[i].index, h[j].index)) < 0
}
func (h replayHeads) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *replayHeads) Push(x any)   { *h = append(*h, x.(*replayHead)) }
func (h *replayHeads) Pop() any {
	last := len(*h) - 1
	x := (*h)[last]
	(*h)[last] = nil
	*h = (*h)[:last]
	return x
}

// replayInOrder merges the sources by the time of their lines. Each source
// keeps its own order, so a line with a forged time can only delay the log it
// is in.
func replayInOrder(sources []backlogSource, stop <-chan struct{}) {
	heads := make(replayHeads, 0, len(sources))
	defer replayClock.Store(nil)
	defer func() {
		for _, h := range heads {
			h.close()
		}
	}()
	for i, s := range sources {
		select {
		case <-stop:
			return
		default:
		}
		next, closeSource := iter.Pull(iter.Seq[time.Time](s.read))
		if at, ok := next(); ok {
			heap.Push(&heads, &replayHead{at: at, session: s.name == cpanelSessionLogPath, index: i, next: next, close: closeSource})
		}
	}
	for len(heads) > 0 {
		select {
		case <-stop:
			return
		default:
		}
		h := heads[0]
		// A late line must retain its own age. The preceding head may
		// be a newer record from this same log.
		at := h.at
		replayClock.Store(&at)
		if next, ok := h.next(); ok {
			h.at = next
			heap.Fix(&heads, 0)
		} else {
			heap.Pop(&heads)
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
			// Other sources may have kept this file waiting through a
			// truncate and regrowth since its snapshot was drained.
			if !w.offsetMarkerMatches(w.file) {
				w.offset = 0
			}
			r.StartFrom(s.path, w.file, w.offset)
		}
	case *maillog.JournalReader:
		if s.cursor != "" {
			r.StartAfter(s.cursor)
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
		s.cursor = line.Resume.Cursor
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
		if len(lines) == 0 && (err != nil || !complete) {
			if err == nil {
				csmlog.Warn("journal entry exceeds backlog limit", "log", name)
			}
			// Continuing at the saved entry would read the backlog as live.
			s.startAtJournalTail(name, units, identifiers)
			return
		}
		if !complete && len(lines) > 0 {
			csmlog.Warn("journal entries written while CSM was down were skipped; only the newest are read", "log", name,
				"from", saved.At.Format(time.RFC3339), "to", lines[0].Position.ObservedAt.Format(time.RFC3339))
		}
		s.cursor = saved.Cursor
		until := saved.maybeHandledUntil(d.logPositions.boot)
		started := time.Now()
		for _, line := range lines {
			at := line.Position.ObservedAt
			if at.After(until) && !at.After(started) {
				if !next(at) {
					return
				}
				s.pos.saveLine(line, at)
				if !consume(line) {
					return
				}
			} else {
				// Do not reconsider a future entry after the clock catches up.
				s.pos.saveLine(line, time.Now())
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
	} else if err == nil {
		s.cursor = maillog.JournalHead
		s.pos.save(logPosition{Cursor: s.cursor, At: time.Now()})
	}
}

// Journal reads, as variables for tests.
var (
	readJournalAfter = maillog.ReadJournalAfter
	readJournalTail  = maillog.ReadJournalTail
)
