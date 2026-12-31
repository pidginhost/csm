package daemon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/maillog"
)

const (
	// logPositionDir is the directory under the state path that holds one
	// position file per log.
	logPositionDir = "log-positions"
	// logPositionBytes is the fixed size of a position file. One write that
	// never changes the size replaces the old position, without a rename or a
	// sync for every line.
	logPositionBytes = 1024
	// logPositionLag is how far a position can trail what was read when the
	// host itself went down and the last writes never reached the disk. A
	// position is synced each time it moves by half of that.
	logPositionLag = time.Minute
)

// bootIDPath names the running boot; a variable for tests. A container may
// show its host's id, which is as good here: a position is exact while the
// kernel that holds the unsynced writes keeps running.
var bootIDPath = "/proc/sys/kernel/random/boot_id"

// logPosition is how far one log was read. It is saved before the line it
// follows is handled: a line that stops the daemon is not read again, and no
// line counts twice.
type logPosition struct {
	Source string `json:"source"`
	filePosition
	Previous *rotatedPosition `json:"previous,omitempty"`
	// Cursor names a journal entry instead of a place in a file.
	Cursor string `json:"cursor,omitempty"`
	// At is the time lines had been read up to.
	At          time.Time `json:"at"`
	LocalOffset *int      `json:"local_offset,omitempty"`
	// Boot is the boot that wrote the position, Clean that the daemon had
	// stopped reading when it did.
	Boot  string `json:"boot,omitempty"`
	Clean bool   `json:"clean,omitempty"`
}

type filePosition struct {
	// Ino, Offset and the hash of the TailLen bytes before Offset name a
	// place in a file. The hash keeps log text, which can hold session
	// tokens, out of the state directory.
	Dev     uint64 `json:"dev,omitempty"`
	Head    string `json:"head,omitempty"`
	Ino     uint64 `json:"ino,omitempty"`
	Offset  int64  `json:"offset,omitempty"`
	TailLen int    `json:"tail_len,omitempty"`
	Tail    string `json:"tail,omitempty"`
}

// Both offsets belong in the same write while two writers are active.
type rotatedPosition struct {
	filePosition
	Until time.Time `json:"until"`
}

// maybeHandledUntil is the time up to which lines after the position may have
// been handled already; zero when the position is exact.
func (p logPosition) maybeHandledUntil(boot string) time.Time {
	if p.Clean || boot != "" && p.Boot == boot {
		return time.Time{}
	}
	return p.At.Add(logPositionLag)
}

// matches reports whether f holds the log the position was saved in, with the
// position still in it. A copy made by copytruncate has another inode, so
// enough matching content is proof too.
func (p filePosition) matches(f *os.File, info os.FileInfo) bool {
	sameFile := p.sameFile(info)
	if p.Offset == 0 {
		return sameFile
	}
	if p.TailLen <= 0 || p.TailLen > logWatcherOffsetMarkerBytes || int64(p.TailLen) > p.Offset || info.Size() < p.Offset {
		return false
	}
	if p.Head != "" && maillog.FileHead(f, p.Offset) != p.Head {
		return false
	}
	tail := make([]byte, p.TailLen)
	if _, err := f.ReadAt(tail, p.Offset-int64(p.TailLen)); err != nil {
		return false
	}
	return tailHash(tail) == p.Tail
}

func (p filePosition) sameFile(info os.FileInfo) bool {
	id := fileID(info)
	return id.known && id.ino == p.Ino && (p.Dev == 0 || p.Dev == id.dev)
}

func tailHash(tail []byte) string {
	sum := sha256.Sum256(tail)
	return hex.EncodeToString(sum[:16])
}

// logPositions is the directory of saved positions; nil saves nothing.
type logPositions struct {
	dir   *os.File
	boot  string
	mu    sync.Mutex
	files map[string]*logPositionFile
}

func openLogPositions(statePath string) *logPositions {
	if statePath == "" {
		return nil
	}
	dir := filepath.Join(statePath, logPositionDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		csmlog.Warn("cannot save log positions; log lines written while CSM is down will be skipped", "err", err)
		return nil
	}
	// All subsequent opens and removals are relative to this descriptor.
	// Replacing the directory between saving and cleanup cannot redirect them.
	root, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0) // #nosec G304 -- dedicated directory below the configured state path.
	if err == nil {
		err = checkPositionFile(root, true)
		if err != nil {
			_ = root.Close()
		}
	}
	if err != nil {
		csmlog.Warn("cannot use log position directory", "err", err)
		return nil
	}
	// Without a boot id every position from an unclean stop is inexact.
	boot, _ := os.ReadFile(bootIDPath)
	return &logPositions{dir: root, boot: strings.TrimSpace(string(boot)), files: make(map[string]*logPositionFile)}
}

// source returns the position file of the named log. The first call reads
// the position the previous run left.
func (p *logPositions) source(name string) *logPositionFile {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if f := p.files[name]; f != nil {
		return f
	}
	base := logPositionName(name)
	f := &logPositionFile{dir: p.dir, base: base, path: filepath.Join(p.dir.Name(), base), boot: p.boot}
	f.last.Source = name
	if saved, err := f.read(name); err == nil {
		f.saved = &saved
	} else if !errors.Is(err, fs.ErrNotExist) {
		csmlog.Warn("saved log position is unreadable; the log is read from its end", "log", name, "err", err)
	}
	p.files[name] = f
	return f
}

// logPositionName is the file name of a log's position. A name too long for
// the filesystem is hashed; the position itself names its log.
func logPositionName(source string) string {
	name := url.PathEscape(source)
	if name == "" || name == "." || name == ".." || len(name) > 200 {
		name = tailHash([]byte(source))
	}
	return name
}

func checkPositionFile(f *os.File, directory bool) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() || info.Mode().Perm()&0077 != 0 ||
		(directory && !info.IsDir()) || (!directory && (!info.Mode().IsRegular() || st.Nlink != 1)) {
		return errors.New("unsafe log position owner, mode or link")
	}
	return nil
}

func (p *logPositionFile) open(flags int) (*os.File, error) {
	fd, err := unix.Openat(int(p.dir.Fd()), p.base, flags|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p.path) // #nosec G115 -- successful open returns a non-negative file descriptor.
	if err := checkPositionFile(f, false); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func (pf *logPositionFile) read(source string) (logPosition, error) {
	var p logPosition
	f, err := pf.open(os.O_RDONLY)
	if err != nil {
		return p, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, logPositionBytes+1))
	if err != nil {
		return p, err
	}
	if len(data) != logPositionBytes {
		return p, errors.New("damaged")
	}
	data, _, _ = bytes.Cut(data, []byte("\n"))
	sum, body, ok := bytes.Cut(bytes.TrimRight(data, " \n"), []byte(" "))
	if !ok || string(sum) != positionSum(body) {
		return p, errors.New("damaged")
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return p, err
	}
	if p.Source != source || p.At.IsZero() ||
		(p.Cursor == "" && !p.valid()) ||
		(p.Cursor != "" && (p.Offset != 0 || p.Ino != 0 || p.Previous != nil)) ||
		(p.Previous != nil && (!p.Previous.valid() || p.Previous.Until.IsZero())) {
		return p, errors.New("does not describe this log")
	}
	return p, nil
}

func (p filePosition) valid() bool {
	return p.Ino != 0 && p.TailLen >= 0 && p.TailLen <= logWatcherOffsetMarkerBytes && int64(p.TailLen) <= p.Offset &&
		(p.Offset == 0 || p.TailLen > 0 && len(p.Tail) == 32)
}

func positionSum(body []byte) string { return fmt.Sprintf("%08x", crc32.ChecksumIEEE(body)) }

// dropUnused removes the positions of logs this run does not read. Resuming
// one after a run without it would replay an arbitrarily old backlog.
func (p *logPositions) dropUnused() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	used := make(map[string]bool, len(p.files))
	for name := range p.files {
		used[logPositionName(name)] = true
	}
	entries, err := p.dir.ReadDir(-1)
	if err != nil {
		csmlog.Warn("cannot list saved log positions", "err", err)
		return
	}
	for _, e := range entries {
		if used[e.Name()] || !e.Type().IsRegular() {
			continue
		}
		name, err := url.PathUnescape(e.Name())
		if err != nil {
			name = e.Name()
		}
		csmlog.Info("saved log position dropped; the log is not read now", "log", name)
		if err := unix.Unlinkat(int(p.dir.Fd()), e.Name(), 0); err != nil {
			csmlog.Warn("cannot remove unused log position", "log", name, "err", err)
		}
	}
}

// close marks every position exact. The log readers must have stopped.
func (p *logPositions) close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, f := range p.files {
		f.close()
	}
	_ = p.dir.Close()
}

// logPositionFile saves one log's position. A nil one saves nothing.
type logPositionFile struct {
	dir        *os.File
	base       string
	path, boot string
	mu         sync.Mutex
	saved      *logPosition // what the previous run left, until taken
	last       logPosition
	f          *os.File
	synced     time.Time // At of the last position known to be on disk
	syncTime   time.Time // elapsed time, independent of replay timestamps
	retryAfter time.Time
	closed     bool
}

// take returns the previous run's position, once.
func (p *logPositionFile) take() (logPosition, bool) {
	if p == nil {
		return logPosition{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	saved := p.saved
	p.saved = nil
	if saved == nil {
		return logPosition{}, false
	}
	return *saved, true
}

// saveFile records that the file with inode ino was read to offset, up to
// time at. read is what was read last, at least its end.
func (p *logPositionFile) saveFile(ino uint64, offset int64, read string, at time.Time) {
	if p == nil {
		return
	}
	p.saveOffset(logFileID{ino: ino}, offset, read, "", at)
}

func (p *logPositionFile) saveOffset(id logFileID, offset int64, read, head string, at time.Time) {
	p.save(logPosition{filePosition: markFile(id, offset, read, head), At: at})
}

func markFile(id logFileID, offset int64, read, head string) filePosition {
	tail := []byte(read[max(0, len(read)-logWatcherOffsetMarkerBytes):])
	return filePosition{Dev: id.dev, Ino: id.ino, Head: head, Offset: offset, TailLen: len(tail), Tail: tailHash(tail)}
}

// atFile reports whether the last saved position is this one.
func (p *logPositionFile) atFile(id logFileID, offset int64, marker []byte, paired bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.last.At.IsZero() && p.last.Cursor == "" && (p.last.Previous != nil) == paired &&
		p.last.Dev == id.dev && p.last.Ino == id.ino && p.last.Offset == offset &&
		p.last.TailLen <= len(marker) && p.last.Tail == tailHash(marker[len(marker)-p.last.TailLen:])
}

// saveLine records a mail or journal reader's line as read, up to time at.
func (p *logPositionFile) saveLine(line maillog.Line, at time.Time) {
	switch {
	case p == nil:
	case line.Resume.Cursor != "":
		p.save(logPosition{Cursor: line.Resume.Cursor, At: at})
	case line.Resume.Offset > 0:
		p.saveOffset(logFileID{dev: line.Resume.Dev, ino: line.Resume.Ino}, line.Resume.Offset, line.Message, line.Resume.Head, at)
	}
}

func (p *logPositionFile) save(pos logPosition) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || time.Now().Before(p.retryAfter) {
		return
	}
	pos.Source, pos.Boot = p.last.Source, p.boot
	_, offset := pos.At.In(time.Local).Zone()
	pos.LocalOffset = &offset
	if err := p.write(pos); err != nil {
		// A position that no longer moves would replay handled lines. With
		// none, the next start reads the log from its end.
		p.retryAfter = time.Now().Add(logPositionLag)
		p.synced = time.Time{}
		if p.f != nil {
			// Invalidate in place too, in case removal fails.
			_ = p.f.Truncate(0)
			_ = p.f.Close()
			p.f = nil
		}
		if removeErr := unix.Unlinkat(int(p.dir.Fd()), p.base, 0); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
			csmlog.Warn("cannot invalidate stale log position", "log", pos.Source, "err", removeErr)
		}
		csmlog.Warn("cannot save the log position; lines written while CSM is down will be skipped", "log", pos.Source, "err", err)
		return
	}
	p.last = pos
}

func (p *logPositionFile) write(pos logPosition) error {
	body, err := json.Marshal(pos)
	if err != nil {
		return err
	}
	record := append([]byte(positionSum(body)+" "), body...)
	if len(record) >= logPositionBytes {
		return errors.New("position does not fit its file")
	}
	// End the checksummed record explicitly. A shorter update need not
	// overwrite the unused space in the preallocated file.
	record = append(record, '\n')
	if p.f == nil {
		if p.f, err = p.open(os.O_RDWR | os.O_CREATE); err != nil {
			return err
		}
		if err = p.f.Truncate(logPositionBytes); err != nil {
			return err
		}
	}
	if _, err = p.f.WriteAt(record, 0); err != nil {
		return err
	}
	// The first one also replaces the previous run's, which may claim to be
	// exact and would no longer be.
	if !pos.Clean && !p.synced.IsZero() {
		elapsed := pos.At.Sub(p.synced).Abs()
		// A second of replay can cover days of log timestamps.
		if logReplaying() {
			elapsed = time.Since(p.syncTime)
		}
		if elapsed <= logPositionLag/2 {
			return nil
		}
	}
	if err = p.f.Sync(); err != nil {
		return err
	}
	p.synced, p.syncTime = pos.At, time.Now()
	return nil
}

func (p *logPositionFile) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if p.f == nil {
		return
	}
	p.last.Clean = true
	if err := p.write(p.last); err != nil {
		csmlog.Warn("cannot save the final log position", "log", p.last.Source, "err", err)
	}
	_ = p.f.Close()
	p.f = nil
}
