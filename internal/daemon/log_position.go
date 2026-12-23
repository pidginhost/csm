package daemon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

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
	// logPositionUnique is how many bytes before the position must agree to
	// recognise a log by its content alone, when its inode differs.
	logPositionUnique = 40
	// logPositionLag is how far a position can trail what was read when the
	// host itself went down and the last writes never reached the disk. A
	// position is synced each time it moves by half of that.
	// shortcut: positions are not synced during a replay, so a host that goes
	// down in those seconds repeats lines; sync per batch if that shows up.
	logPositionLag = time.Minute
)

// bootIDPath names the running boot; a variable for tests.
var bootIDPath = "/proc/sys/kernel/random/boot_id"

// logPosition is how far one log was read. It is saved before the line it
// follows is handled: a line that stops the daemon is not read again, and no
// line counts twice.
type logPosition struct {
	Source string `json:"source"`
	// Ino, Offset and the hash of the TailLen bytes before Offset name a
	// place in a file. The hash keeps log text, which can hold session
	// tokens, out of the state directory.
	Ino     uint64 `json:"ino,omitempty"`
	Offset  int64  `json:"offset,omitempty"`
	TailLen int    `json:"tail_len,omitempty"`
	Tail    string `json:"tail,omitempty"`
	// Cursor names a journal entry instead of a place in a file.
	Cursor string `json:"cursor,omitempty"`
	// At is the time lines had been read up to.
	At time.Time `json:"at"`
	// Boot is the boot that wrote the position, Clean that the daemon had
	// stopped reading when it did.
	Boot  string `json:"boot,omitempty"`
	Clean bool   `json:"clean,omitempty"`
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
func (p logPosition) matches(f *os.File, info os.FileInfo) bool {
	sameFile := fileID(info).ino == p.Ino
	if p.Offset == 0 {
		return sameFile
	}
	if p.TailLen <= 0 || p.TailLen > logWatcherOffsetMarkerBytes || int64(p.TailLen) > p.Offset || info.Size() < p.Offset {
		return false
	}
	if !sameFile && p.TailLen < logPositionUnique {
		return false
	}
	tail := make([]byte, p.TailLen)
	if _, err := f.ReadAt(tail, p.Offset-int64(p.TailLen)); err != nil {
		return false
	}
	return tailHash(tail) == p.Tail
}

func tailHash(tail []byte) string {
	sum := sha256.Sum256(tail)
	return hex.EncodeToString(sum[:16])
}

// logPositions is the directory of saved positions; nil saves nothing.
type logPositions struct {
	dir, boot string
	mu        sync.Mutex
	files     map[string]*logPositionFile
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
	// Without a boot id every position from an unclean stop is inexact.
	boot, _ := os.ReadFile(bootIDPath)
	return &logPositions{dir: dir, boot: strings.TrimSpace(string(boot)), files: make(map[string]*logPositionFile)}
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
	f := &logPositionFile{path: filepath.Join(p.dir, logPositionName(name)), boot: p.boot}
	f.last.Source = name
	if saved, err := readLogPosition(f.path, name); err == nil {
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
	if len(name) > 200 {
		name = tailHash([]byte(source))
	}
	return name
}

func readLogPosition(path, source string) (logPosition, error) {
	var p logPosition
	data, err := os.ReadFile(path) // #nosec G304 -- a name built by logPositionName inside the private state directory.
	if err != nil {
		return p, err
	}
	sum, body, ok := bytes.Cut(bytes.TrimRight(data, " \n"), []byte(" "))
	if !ok || len(data) != logPositionBytes || string(sum) != positionSum(body) {
		return p, errors.New("damaged")
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return p, err
	}
	if p.Source != source || p.Offset < 0 {
		return p, errors.New("does not describe this log")
	}
	return p, nil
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
	entries, err := os.ReadDir(p.dir)
	if err != nil {
		csmlog.Warn("cannot list saved log positions", "err", err)
		return
	}
	for _, e := range entries {
		if used[e.Name()] {
			continue
		}
		name, err := url.PathUnescape(e.Name())
		if err != nil {
			name = e.Name()
		}
		csmlog.Info("saved log position dropped; the log is not read now", "log", name)
		_ = os.Remove(filepath.Join(p.dir, e.Name()))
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
}

// logPositionFile saves one log's position. A nil one saves nothing.
type logPositionFile struct {
	path, boot string
	mu         sync.Mutex
	saved      *logPosition // what the previous run left, until taken
	last       logPosition
	f          *os.File
	synced     time.Time // At of the last position known to be on disk
	failed     bool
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
	tail := []byte(read[max(0, len(read)-logWatcherOffsetMarkerBytes):])
	p.save(logPosition{Ino: ino, Offset: offset, TailLen: len(tail), Tail: tailHash(tail), At: at})
}

// atFile reports whether the last saved position is this one.
func (p *logPositionFile) atFile(ino uint64, offset int64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.last.At.IsZero() && p.last.Cursor == "" && p.last.Ino == ino && p.last.Offset == offset
}

// saveLine records a mail or journal reader's line as read, up to time at.
func (p *logPositionFile) saveLine(line maillog.Line, at time.Time) {
	switch {
	case p == nil:
	case line.Resume.Cursor != "":
		p.save(logPosition{Cursor: line.Resume.Cursor, At: at})
	case line.Resume.Offset > 0:
		p.saveFile(line.Resume.Ino, line.Resume.Offset, line.Message, at)
	}
}

func (p *logPositionFile) save(pos logPosition) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed {
		return
	}
	pos.Source, pos.Boot = p.last.Source, p.boot
	if err := p.write(pos); err != nil {
		// A position that no longer moves would replay handled lines. With
		// none, the next start reads the log from its end.
		p.failed = true
		if p.f != nil {
			_ = p.f.Close()
			p.f = nil
		}
		_ = os.Remove(p.path)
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
	record = append(record, bytes.Repeat([]byte(" "), logPositionBytes-len(record))...)
	if p.f == nil {
		// #nosec G304 -- a name built by logPositionName inside the private state directory.
		if p.f, err = os.OpenFile(p.path, os.O_RDWR|os.O_CREATE, 0o600); err != nil {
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
	if !p.synced.IsZero() && (logReplaying() || pos.At.Sub(p.synced) <= logPositionLag/2) {
		return nil
	}
	p.synced = pos.At
	return p.f.Sync()
}

func (p *logPositionFile) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.f == nil {
		return
	}
	p.last.Clean = true
	if err := p.write(p.last); err != nil {
		csmlog.Warn("cannot save the final log position", "log", p.last.Source, "err", err)
	}
	_ = p.f.Close()
	p.f = nil
	// Nothing may move the position after it was declared exact.
	p.failed = true
}
