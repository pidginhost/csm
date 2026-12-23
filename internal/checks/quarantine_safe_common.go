package checks

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/quarantinefs"
)

type quarantineCompletedWarning struct {
	message string
	// The item is in quarantine, but its original path needs another look,
	// so the operator gets an error and the finding stays open.
	keepOpen bool
}

func (w *quarantineCompletedWarning) Error() string {
	return w.message
}

func completedQuarantineWarning(err error) (string, bool) {
	var warning *quarantineCompletedWarning
	if !errors.As(err, &warning) {
		return "", false
	}
	return warning.Error(), true
}

func quarantineKeepsFindingOpen(err error) bool {
	var warning *quarantineCompletedWarning
	return errors.As(err, &warning) && warning.keepOpen
}

// sameContentShape verifies that two stats describe a file with the same
// size and modification time. Used as a defence-in-depth check after
// sameFileIdentity passes, because inode reuse on tmpfs / ext4 lets an
// attacker recreate a file under the same path with a fresh ino that
// happens to match the freed slot.
func sameContentShape(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return false
	}
	if a.Size() != b.Size() {
		return false
	}
	return a.ModTime().Equal(b.ModTime())
}

// copyQuarantineFileByFD copies the already-open source into qPath. The copy
// is created by the daemon (root-owned, 0600), so unlike a hard link it is
// never writable through any name the account still holds.
// It stops at the verified size, so a file that keeps growing cannot keep the
// copy running.
func copyQuarantineFileByFD(src *os.File, qPath string, metadata []byte, size int64) error {
	return quarantinefs.Store(qPath, io.NewSectionReader(src, 0, size), metadata, 0600)
}

// requireScannedHead checks that the file still starts with the bytes the
// detector scanned. Stat identity cannot see a rewrite within one timestamp
// tick, and the detector reads only a leading window of the file.
func requireScannedHead(fd *os.File, head []byte) error {
	if len(head) == 0 {
		return refuseFileResponse(errors.New("no scanned content to compare"))
	}
	current := make([]byte, len(head))
	if _, err := fd.ReadAt(current, 0); err != nil {
		if errors.Is(err, io.EOF) {
			return refuseFileResponse(errChangedSinceScan)
		}
		return fmt.Errorf("read scanned window: %w", err)
	}
	if !bytes.Equal(current, head) {
		return refuseFileResponse(errChangedSinceScan)
	}
	return nil
}

// requireScannedContent checks that f has the size and digest in scanned, a
// content identity. Other content is a refusal, a failed read is not.
func requireScannedContent(f *os.File, scanned string) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	// Device, inode, size and digest.
	parts := strings.Split(scanned, ":")
	changed := refuseFileResponse(errChangedSinceScan)
	if len(parts) != 4 || parts[2] != strconv.FormatInt(info.Size(), 10) {
		return changed
	}
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(f, 0, info.Size()))
	if err != nil {
		return err
	}
	if n != info.Size() || fmt.Sprintf("%x", h.Sum(nil)) != parts[3] {
		return changed
	}
	return nil
}

func sameFileAndSize(a, b os.FileInfo) bool {
	return sameFileIdentity(a, b) && a.Size() == b.Size()
}

func readResponseWindow(path string, expected os.FileInfo, limit int64) ([]byte, error) {
	target, err := openCleanTarget(path)
	if err != nil {
		return nil, fileResponseSourceError(err)
	}
	defer target.Close()
	if expected != nil && !sameFileAndSize(expected, target.Info) {
		return nil, refuseFileResponse(errChangedSinceScan)
	}
	return io.ReadAll(io.LimitReader(target.File, limit))
}

// readJudgedContent reads a file once, so the bytes that are judged are the
// ones the identity names. Both are empty for a file that is too large. An
// automatic response calls it only after its admission.
func readJudgedContent(path string, info os.FileInfo) ([]byte, string, error) {
	if !info.Mode().IsRegular() || !CanFingerprintContent(info.Size()) {
		return nil, "", nil
	}
	data, err := readResponseWindow(path, info, info.Size()+1)
	if err != nil {
		return nil, "", err
	}
	if int64(len(data)) != info.Size() {
		return nil, "", refuseFileResponse(errChangedSinceScan)
	}
	return data, contentIdentity(info, hashBytes(data)), nil
}

// scannedEventIdentity names the content behind a detector's descriptor. data
// is what the detector read, from the start of the file.
func scannedEventIdentity(fd int, data []byte, scanned os.FileInfo) (string, error) {
	if !CanFingerprintContent(scanned.Size()) {
		return "", nil
	}
	head := int64(len(data))
	if head > scanned.Size() {
		return "", refuseFileResponse(errChangedSinceScan)
	}
	if head == scanned.Size() {
		return contentIdentity(scanned, hashBytes(data)), nil
	}
	if fd < 0 {
		return "", nil
	}
	f, err := dupFile(fd, "event")
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	return readFileIdentity(f, scanned, data)
}

// requireEventHead checks that the file behind a detector's descriptor still
// starts with data.
func requireEventHead(fd int, data []byte) error {
	if fd < 0 {
		return nil
	}
	f, err := dupFile(fd, "event")
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return requireScannedHead(f, data)
}

func dupFile(fd int, name string) (*os.File, error) {
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(dup), name), nil
}

func checkQuarantineRecord(qPath string, expected []byte) error {
	file, err := realOS{}.openRegularFile(qPath+".meta", unix.O_NOFOLLOW)
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(len(expected))+1))
	if err != nil {
		return err
	}
	if !bytes.Equal(data, expected) {
		return errors.New("quarantine record changed")
	}
	return nil
}

// Refresh only the record written by this move. Keep its exact bytes for
// the last check before removal.
func refreshQuarantineRecord(qPath string, recorded, info os.FileInfo, data []byte) ([]byte, error) {
	was, now := quarantineMetadata("", recorded, ""), quarantineMetadata("", info, "")
	if was.Mode == now.Mode && was.Owner == now.Owner && was.Group == now.Group && was.OriginalModTime.Equal(now.OriginalModTime) {
		return data, nil
	}
	if err := checkQuarantineRecord(qPath, data); err != nil {
		return nil, err
	}
	var meta QuarantineMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, err
	}
	meta.Mode, meta.Owner, meta.Group, meta.OriginalModTime = now.Mode, now.Owner, now.Group, now.OriginalModTime
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return nil, err
	}
	return data, atomicio.AtomicWrite(qPath+".meta", 0600, data)
}

// quarantineFreeSpace returns the bytes that root can still write to the
// filesystem of dir. A missing dir will be created on that of its parent. A
// filesystem that reports no size has no limit.
var quarantineFreeSpace = func(dir string) (uint64, error) {
	var fs unix.Statfs_t
	err := unix.Statfs(dir, &fs)
	for errors.Is(err, os.ErrNotExist) && dir != filepath.Dir(dir) {
		dir = filepath.Dir(dir)
		err = unix.Statfs(dir, &fs)
	}
	if err == nil && fs.Blocks == 0 {
		return math.MaxUint64, nil
	}
	return fs.Bfree * uint64(fs.Bsize), err // #nosec G115 -- the kernel reports a positive block size.
}

// Test hooks fail a transaction at the two durability boundaries without
// replacing the descriptor-relative operations used in production.
var quarantineBeforeLease = func(string) error { return nil }
var quarantineBeforeCapturedUnlink = func(string) error { return nil }
var quarantineBeforeSourceSync = func(string) error { return nil }

// quarantineAfterCapturedRead runs after each read of the captured source.
var quarantineAfterCapturedRead = func() {}

// removeQuarantinedSource removes the detected name once the content sits in
// quarantine. Production Linux capture binds the final identity check and
// unlink to a private descriptor-relative name. A replacement at the original
// name is left alone and the caller is told what completed.
func removeQuarantinedSource(path, qPath string, original os.FileInfo) error {
	return removeQuarantinedSourceMode(path, qPath, original, false)
}

func removeQuarantinedSourceMode(path, qPath string, original os.FileInfo, requireVersion bool) error {
	return removeQuarantinedSourcePlatform(path, qPath, original, requireVersion)
}

func discardUntrustworthyQuarantineCopy(qPath string, cause error) error {
	if err := discardQuarantineCopy(qPath); err != nil {
		return fmt.Errorf("%v; discard quarantine copy: %w", cause, err)
	}
	return refuseFileResponse(cause)
}

func discardQuarantineCopy(qPath string) error {
	if err := os.Remove(qPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Remove(qPath + ".meta"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return quarantinefs.SyncDir(filepath.Dir(qPath))
}
