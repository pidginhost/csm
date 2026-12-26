package maillog

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// MaxFileLineBytes caps a single mail-log line. Real syslog lines top
// out around 8 KB; 64 KB is generous yet bounded. Without this cap a
// malformed source could ship a multi-gigabyte "line" and turn the
// reader into an OOM vector.
const MaxFileLineBytes = 64 * 1024

// defaultGoneGrace is how long the source path must stay missing before
// the reader declares the source gone. Long enough to ride out a
// logrotate create-delay (rename old -> create new), short enough that an
// operator notices a real syslog->journald migration quickly.
const defaultGoneGrace = 90 * time.Second

// FileReader tails a single log file. It uses a 2-second polling loop
// because rsyslog/syslog-ng don't reliably trigger inotify events on
// every line written, and periodic path re-stat checks for log rotation.
//
// On context cancel the reader closes the output channel and returns.
type FileReader struct {
	path  string
	queue *Queue
	// resolve, when set, names the file to follow, so the reader moves to a
	// newer dated file when the source starts one.
	resolve func() (string, error)
	// start is an open log and the offset to read it from, set by StartFrom.
	start       *os.File
	startOffset int64

	// onGone, when set, fires once when the source path has been missing
	// continuously for goneGrace. A FileReader whose path vanishes mid-run
	// (e.g. a syslog->journald migration) otherwise tails a dead fd
	// silently; the callback lets the daemon surface a finding and mark the
	// watcher unhealthy. onRestored fires after the path returns and the
	// reader can use it again. Resolved readers also report persistent
	// failures to resolve or open their next target.
	onGone     func(error)
	onRestored func()
	goneGrace  time.Duration
	nowFn      func() time.Time

	// gone-tracking state, touched only by the single loop goroutine.
	firstMissing time.Time
	goneFired    bool
	restoreReady bool
}

// NewFileReader constructs a FileReader for the given path.
func NewFileReader(path string, queue *Queue) *FileReader {
	return &FileReader{path: path, queue: queue, goneGrace: defaultGoneGrace, nowFn: time.Now}
}

// NewResolvedFileReader constructs a FileReader that follows the file
// resolve names, such as the newest of a set of dated logs. It starts at the
// end of the file resolve names now, and moves to a file resolve later names
// only after reading the current one to its end. A resolve error is returned
// unchanged so the supervisor reports the source unavailable.
func NewResolvedFileReader(resolve func() (string, error), queue *Queue) (*FileReader, error) {
	path, err := resolve()
	if err != nil {
		return nil, err
	}
	r := NewFileReader(path, queue)
	r.resolve = resolve
	return r, nil
}

// switchTarget names the newer file a resolved reader moves to. Only a read
// that stopped, at the end of the current file or on an error, may move: the
// minute ticker can fire while the old file still holds unread lines. The
// reader moves only forward, to a name that sorts after the current one: if
// the current file is removed, an older one must not be replayed from its
// start.
func (r *FileReader) switchTarget(atEOF bool) (string, error) {
	if r.resolve == nil || !atEOF {
		return "", nil
	}
	next, err := r.resolve()
	if err != nil {
		return "", err
	}
	if filepath.Base(next) <= filepath.Base(r.path) {
		return "", nil
	}
	return next, nil
}

// StartFrom makes the first Run read f, already open at path, from offset
// instead of starting at the end of the log. The reader owns f from here. A
// reader that follows one fixed path refuses a file opened at another.
func (r *FileReader) StartFrom(path string, f *os.File, offset int64) {
	if r.resolve == nil && path != r.path {
		_ = f.Close()
		return
	}
	r.path, r.start, r.startOffset = path, f, offset
}

// SetOnGone installs a callback invoked once when the source path has been
// missing, or a resolved target unavailable, for longer than the grace period.
// Must be called before Run.
func (r *FileReader) SetOnGone(fn func(error)) { r.onGone = fn }

// SetOnRestored installs a callback invoked once after a previously-gone
// source path returns and the reader is using it again. Must be called
// before Run.
func (r *FileReader) SetOnRestored(fn func()) { r.onRestored = fn }

// recordStat advances the missing-source state from a stat or resolution result.
// It fires onGone once after the path is missing past the grace period and
// arms the restore callback when the path returns.
func (r *FileReader) recordStat(missing bool, missErr error) {
	if !missing {
		if !r.firstMissing.IsZero() && r.goneFired {
			r.restoreReady = true
		}
		r.firstMissing = time.Time{}
		return
	}
	now := r.nowFn()
	if r.firstMissing.IsZero() {
		r.firstMissing = now
	}
	if !r.goneFired && !r.restoreReady && now.Sub(r.firstMissing) >= r.goneGrace {
		r.goneFired = true
		if r.onGone != nil {
			r.onGone(missErr)
		}
	}
}

func (r *FileReader) recordRestored() {
	if !r.restoreReady {
		return
	}
	r.restoreReady = false
	r.goneFired = false
	if r.onRestored != nil {
		r.onRestored()
	}
}

// Run starts the polling loop and returns the line channel. Returns an
// error only when the path can't be opened at all; runtime errors during
// polling are best-effort logged via stderr but do not stop the reader.
func (r *FileReader) Run(ctx context.Context) (<-chan Line, error) {
	var input *mailFileInput
	var err error
	if f := r.start; f != nil {
		r.start = nil
		input, err = newMailFileInput(f, r.startOffset, io.SeekStart)
	} else {
		input, err = r.open()
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", r.path, err)
	}
	// A usable replacement retires the old source's current failure while
	// retaining its historical uncertainty and delivery loss evidence.
	r.queue.journal.outcome(false, false)
	out := r.queue.channel()
	go r.loop(ctx, out, input)
	return out, nil
}

// Temporary EOF does not finish a log record. Both its bounded prefix and
// discard state must survive until the newline or a change of file generation.
type pendingLogLine struct {
	data      strings.Builder
	truncated bool
	onRead    func(int, int, error)
}

func (p *pendingLogLine) reset() {
	p.data.Reset()
	p.truncated = false
}

func (p *pendingLogLine) read(ctx context.Context, r *bufio.Reader, maxBytes int) (string, bool, error) {
	for {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}
		chunk, err := r.ReadSlice('\n')
		if p.onRead != nil {
			p.onRead(len(chunk), r.Buffered(), err)
		}
		if len(chunk) > 0 {
			switch {
			case p.truncated:
				// drain remainder to align on next newline
			case p.data.Len()+len(chunk) <= maxBytes:
				p.data.Write(chunk)
			default:
				if room := maxBytes - p.data.Len(); room > 0 {
					p.data.Write(chunk[:room])
				}
				p.truncated = true
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return "", false, err
		}
		line, truncated := p.data.String(), p.truncated
		p.reset()
		return line, truncated, nil
	}
}

func (r *FileReader) open() (*mailFileInput, error) {
	return r.openAt(0, io.SeekEnd)
}

func (r *FileReader) openRotated() (*mailFileInput, error) {
	return r.openAt(0, io.SeekStart)
}

func (r *FileReader) openAt(offset int64, whence int) (*mailFileInput, error) {
	f, err := os.Open(r.path) // #nosec G304 -- operator-supplied log path
	if err != nil {
		return nil, err
	}
	return newMailFileInput(f, offset, whence)
}

// newMailFileInput reads f from offset; it closes f when it cannot.
func newMailFileInput(f *os.File, offset int64, whence int) (*mailFileInput, error) {
	position, seekErr := f.Seek(offset, whence)
	if seekErr != nil {
		_ = f.Close()
		return nil, seekErr
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	unframed := false
	if position > 0 {
		// Only a newline before the start offset makes the next byte a
		// record start.
		var before [1]byte
		_, err := f.ReadAt(before[:], position-1)
		if errors.Is(err, io.EOF) {
			// The file shrank after Seek. Rewind now, before it can regrow
			// past the stale offset and conceal the truncation from polling.
			position, err = f.Seek(0, io.SeekStart)
		} else if err == nil {
			unframed = before[0] != '\n'
		}
		if err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	dev, ino := fileIdentity(st)
	return &mailFileInput{file: f, reader: bufio.NewReader(f), dev: dev, ino: ino, offset: position, size: st.Size(), boundary: boundaryAt(f, position), unframed: unframed}, nil
}

// A copytruncate can regrow past the saved offset between polls.
// Compare both ends of the consumed prefix before following it further.
const markerBytes = 256

func fileMarker(f io.ReaderAt, start, n int64) string {
	if n <= 0 {
		return ""
	}
	var buf [markerBytes]byte
	if _, err := f.ReadAt(buf[:n], start); err != nil {
		return ""
	}
	hash := sha256.Sum256(buf[:n])
	return hex.EncodeToString(hash[:16])
}

// FileHead identifies the beginning of the file up to a saved position.
func FileHead(f io.ReaderAt, offset int64) string {
	return fileMarker(f, 0, min(markerBytes, offset))
}

type fileBoundary struct {
	offset     int64
	head, tail string
}

func boundaryAt(f mailLogFile, offset int64) fileBoundary {
	input, ok := f.(io.ReaderAt)
	if !ok || offset == 0 {
		return fileBoundary{}
	}
	b := fileBoundary{offset: offset, head: FileHead(input, offset)}
	if offset > markerBytes {
		b.tail = fileMarker(input, offset-markerBytes, markerBytes)
	}
	return b
}

func (r *FileReader) loop(ctx context.Context, out chan<- Line, input *mailFileInput) {
	defer close(out)
	f, reader, lastDev, lastIno, unframed := input.file, input.reader, input.dev, input.ino, input.unframed
	source := r.queue.file.attach(input, true)
	boundary := input.boundary
	sampleCtx, stopSample := context.WithCancel(ctx)
	sampleDone := make(chan struct{})
	go r.queue.file.sampleLoop(sampleCtx, sampleDone)
	normal := false
	defer func() {
		defer r.queue.file.finish()
		defer func() { r.queue.discardFile(source, bufferedMailRecords(reader)) }()
		stopSample()
		if !normal {
			r.queue.file.outcome(fileExitFault, true)
		}
		r.queue.file.operation()
		// The sampler still owns its descriptor until the last Stat returns.
		// Closing first can turn normal shutdown into a false source failure.
		<-sampleDone
		closed := false
		defer func() {
			if !closed {
				r.queue.file.outcome(fileExitFault, true)
			}
		}()
		if err := f.Close(); err != nil {
			r.queue.file.outcome(fileCloseFault, true)
		}
		closed = true
	}()

	poll := time.NewTicker(2 * time.Second)
	defer poll.Stop()
	// Safety net: re-stat once per minute even if no poll tick finds an EOF
	// (a continuously-active log), so a truncated or missing file is noticed
	// during a sustained write burst. A rotated file reaches EOF by itself.
	rotate := time.NewTicker(time.Minute)
	defer rotate.Stop()
	pending := pendingLogLine{onRead: func(n, buffered int, err error) { r.queue.file.consume(source, n, buffered, err) }}

	rewindOnTruncate := func() {
		buffered := bufferedMailRecords(reader)
		reset, err := rewindTruncatedFile(f, reader)
		if err == nil && !reset && boundary.offset > 0 && boundaryAt(f, boundary.offset) != boundary {
			if _, err = f.Seek(0, io.SeekStart); err == nil {
				reader.Reset(f)
				reset = true
			}
		}
		r.queue.file.outcome(fileCursorFault, err != nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "maillog file_reader %s rewind: %v\n", r.path, err)
		} else if reset {
			r.queue.discardFile(source, buffered)
			source = r.queue.file.attach(&mailFileInput{file: f}, false)
			boundary = fileBoundary{}
			pending.reset()
			unframed = false
		}
	}

	switchTo := func(next *mailFileInput) {
		_ = f.Close()
		r.queue.discardFile(source, bufferedMailRecords(reader))
		f, reader, lastDev, lastIno, unframed = next.file, next.reader, next.dev, next.ino, next.unframed
		source = r.queue.file.attach(next, true)
		boundary = next.boundary
		pending.reset()
		r.recordRestored()
	}

	reopenOnRotate := func(atEOF bool) {
		// A resolved source moves only after draining its old file. A stat
		// of that old file must not clear an unavailable new target either.
		if r.resolve != nil && !atEOF {
			return
		}
		path, resolveErr := r.switchTarget(atEOF)
		if resolveErr != nil {
			r.queue.file.outcome(fileOpenFault, true)
			r.recordStat(true, resolveErr)
			return
		}
		if path != "" {
			prev := r.path
			r.path = path
			next, err := r.openRotated()
			if err != nil {
				r.path = prev
				r.queue.file.outcome(fileOpenFault, true)
				r.recordStat(true, err)
				fmt.Fprintf(os.Stderr, "maillog file_reader %s open: %v\n", path, err)
				return
			}
			r.recordStat(false, nil)
			switchTo(next)
			return
		}
		st, err := os.Stat(r.path)
		if err != nil {
			// Track persistent disappearance so a source that vanishes
			// mid-run (syslog->journald migration) surfaces instead of
			// tailing a dead fd in silence.
			r.recordStat(r.resolve != nil || os.IsNotExist(err), err)
			return
		}
		r.recordStat(false, nil)
		if dev, ino := fileIdentity(st); dev == lastDev && ino == lastIno {
			r.queue.file.outcome(fileOpenFault, false)
			rewindOnTruncate()
			r.recordRestored()
			return
		}
		if !atEOF {
			// The old file can hold lines not read yet. The next poll drains
			// it and then switches.
			return
		}
		next, err := r.openRotated()
		if err != nil {
			r.queue.file.outcome(fileOpenFault, true)
			fmt.Fprintf(os.Stderr, "maillog file_reader %s reopen: %v\n", r.path, err)
			return
		}
		switchTo(next)
	}

	for {
		select {
		case <-ctx.Done():
			normal = true
			return
		case <-poll.C:
			r.queue.file.operation()
			rewindOnTruncate()
			for {
				line, truncated, err := pending.read(ctx, reader, MaxFileLineBytes)
				if err != nil {
					if ctx.Err() != nil {
						normal = true
						return
					}
					r.queue.file.outcome(fileReadFault, !errors.Is(err, io.EOF))
					// Tight rotation detection: every time the reader
					// hits EOF or any I/O error we re-stat the path so a
					// post-rotate log is picked up by the next poll tick
					// rather than waiting for the safety-net ticker.
					boundary = boundaryAt(f, r.queue.file.readAt(source))
					reopenOnRotate(true)
					break
				}
				r.queue.file.outcome(fileReadFault, false)
				// This line ends here, so the next one starts a record.
				framed := !unframed
				unframed = false
				if truncated {
					r.queue.lose()
					r.queue.file.complete(source)
					fmt.Fprintf(os.Stderr, "maillog file_reader %s: oversized line skipped at %d bytes\n", r.path, MaxFileLineBytes)
					continue
				}
				var position Position
				if framed {
					position = FilePosition(lastDev, lastIno, r.queue.file.settledAt(source), line)
				}
				offset := r.queue.file.readAt(source)
				if boundary.offset < markerBytes {
					boundary = boundaryAt(f, offset)
				}
				resume := Resume{Dev: lastDev, Ino: lastIno, Offset: offset, Head: boundary.head}
				if !r.queue.sendFile(ctx, out, Line{Source: "file", Message: line, Position: position, Resume: resume}, source) {
					normal = true
					return
				}
			}
			r.queue.file.idle()
		case <-rotate.C:
			r.queue.file.operation()
			reopenOnRotate(false)
			r.queue.file.idle()
		}
	}
}

func rewindTruncatedFile(f mailLogFile, reader *bufio.Reader) (bool, error) {
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	offset, err := f.Seek(0, io.SeekCurrent)
	if err != nil || st.Size() >= offset {
		return false, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	// Read-ahead bytes belong to the generation that was truncated. Compare
	// against the descriptor position so those bytes cannot conceal shrinkage.
	reader.Reset(f)
	return true, nil
}

// FilePosition names a file line by the file and the line's offset and bytes,
// as every reader of the file names it.
func FilePosition(dev, ino uint64, offset int64, line string) Position {
	return Position{Stream: alert.FileStream(dev, ino), Cursor: alert.RecordCursor(offset, line), ObservedAt: time.Now()}
}
