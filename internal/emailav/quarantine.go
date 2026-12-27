package emailav

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/mailfwd/quarantine"
	"github.com/pidginhost/csm/internal/quarantinefs"
	"github.com/pidginhost/csm/internal/safepath"
)

type movedFile struct {
	src string
	dst string
}

// vars so tests can force EXDEV and source swaps without depending on
// the host filesystem layout.
var (
	moveFileRename               = renameSpoolFile
	moveFileAfterCrossDeviceCopy = func(string, string) error { return nil }
	moveFileSyncDir              = quarantinefs.SyncDir
	syncQuarantineRoot           = quarantinefs.SyncDir
)

// QuarantineEnvelope holds the email envelope info for quarantine metadata.
type QuarantineEnvelope struct {
	From      string
	To        []string
	Subject   string
	Direction string
}

// QuarantineMetadata is the JSON sidecar written with quarantined messages.
// Subject is stored as the message carried it and read as
// quarantine.CleanSubject leaves it.
type QuarantineMetadata struct {
	MessageID        string    `json:"message_id"`
	Direction        string    `json:"direction"`
	From             string    `json:"from"`
	To               []string  `json:"to"`
	Subject          string    `json:"subject"`
	QuarantinedAt    time.Time `json:"quarantined_at"`
	OriginalSpoolDir string    `json:"original_spool_dir"`
	Findings         []Finding `json:"findings"`
	PartialScan      bool      `json:"partial_scan"`
	EnginesUsed      []string  `json:"engines_used"`
	// Size is the -D file's size, taken with stat whenever the entry is
	// read; the value stored in the sidecar is never used.
	Size int64 `json:"size"`
}

// Quarantine manages the per-message email quarantine directory.
type Quarantine struct {
	baseDir          string // e.g. /opt/csm/quarantine/email
	allowedSpoolDirs []string
	// claimMu keeps an entry that is being created from being taken for one
	// that a crash left unfinished.
	claimMu sync.Mutex
}

// NewQuarantine creates a quarantine manager for the given base directory.
func NewQuarantine(baseDir string) *Quarantine {
	return &Quarantine{
		baseDir:          baseDir,
		allowedSpoolDirs: []string{"/var/spool/exim/input", "/var/spool/exim4/input"},
	}
}

// QuarantineMessage moves spool files into a per-message quarantine directory
// and writes metadata.json.
func (q *Quarantine) QuarantineMessage(msgID, spoolDir string, result *ScanResult, env QuarantineEnvelope) error {
	msgID, err := cleanQuarantineMessageID(msgID)
	if err != nil {
		return err
	}
	msgDir := filepath.Join(q.baseDir, msgID)
	meta := QuarantineMetadata{
		MessageID:        msgID,
		Direction:        env.Direction,
		From:             env.From,
		To:               env.To,
		Subject:          env.Subject,
		QuarantinedAt:    time.Now(),
		OriginalSpoolDir: spoolDir,
		Findings:         result.Findings,
		PartialScan:      result.PartialExtraction,
		EnginesUsed:      result.EnginesUsed,
	}

	metaData, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling metadata: %w", err)
	}

	if err := quarantinefs.EnsureDir(q.baseDir, 0700); err != nil {
		return fmt.Errorf("creating quarantine root: %w", err)
	}
	if err := q.claimEntry(msgDir, metaData); err != nil {
		return err
	}

	var moved []movedFile
	for _, suffix := range []string{"-H", "-D"} {
		src := filepath.Join(spoolDir, msgID+suffix)
		dst := filepath.Join(msgDir, msgID+suffix)
		if err := moveFile(src, dst); err != nil {
			var partial *partialSpoolMove
			if errors.As(err, &partial) {
				return fmt.Errorf("quarantine partly applied; recovery files and metadata retained at %s: %w", msgDir, err)
			}
			if !os.IsNotExist(err) {
				rollbackErr := rollbackMovedFiles(moved)
				if rollbackErr != nil {
					return fmt.Errorf("moving spool file %s: %w (rollback failed, recovery files retained at %s: %v)", suffix, err, msgDir, rollbackErr)
				}
				_ = os.RemoveAll(msgDir)
				return fmt.Errorf("moving spool file %s: %w", suffix, err)
			}
			continue
		}
		moved = append(moved, movedFile{src: src, dst: dst})
	}
	if len(moved) == 0 {
		_ = os.RemoveAll(msgDir)
		return fmt.Errorf("no spool files found for %s", msgID)
	}

	return nil
}

// claimEntry creates the entry's directory with its metadata. It takes over an
// empty directory left by a crash; any content may be recovery evidence.
func (q *Quarantine) claimEntry(msgDir string, metaData []byte) error {
	q.claimMu.Lock()
	defer q.claimMu.Unlock()
	err := os.Mkdir(msgDir, 0700)
	if os.IsExist(err) && os.Remove(msgDir) == nil {
		err = os.Mkdir(msgDir, 0700)
	}
	if err != nil {
		return fmt.Errorf("creating quarantine dir: %w", err)
	}
	if err := syncQuarantineRoot(q.baseDir); err != nil {
		_ = os.Remove(msgDir)
		return fmt.Errorf("syncing quarantine root: %w", err)
	}
	metaPath := filepath.Join(msgDir, "metadata.json")
	if err := quarantinefs.WriteExclusive(metaPath, bytes.NewReader(metaData), 0600); err != nil {
		_ = os.RemoveAll(msgDir)
		return fmt.Errorf("writing metadata before moving spool files: %w", err)
	}
	return nil
}

// removeUnfinished removes an entry without readable metadata that is older
// than cutoff. An entry that holds a message file stays for the operator.
func (q *Quarantine) removeUnfinished(msgID string, cutoff time.Time) (bool, error) {
	q.claimMu.Lock()
	defer q.claimMu.Unlock()
	msgDir := filepath.Join(q.baseDir, msgID)
	info, err := os.Lstat(msgDir)
	if err != nil || !info.ModTime().Before(cutoff) {
		return false, nil
	}
	files, err := os.ReadDir(msgDir)
	if err != nil {
		return false, err
	}
	for _, file := range files {
		if strings.HasSuffix(file.Name(), "-H") || strings.HasSuffix(file.Name(), "-D") {
			return false, nil
		}
	}
	if err := os.RemoveAll(msgDir); err != nil {
		return false, err
	}
	return true, nil
}

// ListMessages returns all quarantined email messages.
func (q *Quarantine) ListMessages() ([]QuarantineMetadata, error) {
	entries, err := os.ReadDir(q.baseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading quarantine dir: %w", err)
	}

	var msgs []QuarantineMetadata
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		meta, err := q.readMetadata(entry.Name())
		if err != nil {
			continue
		}
		msgs = append(msgs, *meta)
	}
	return msgs, nil
}

// GetMessage returns the metadata for a single quarantined message.
func (q *Quarantine) GetMessage(msgID string) (*QuarantineMetadata, error) {
	msgID, err := cleanQuarantineMessageID(msgID)
	if err != nil {
		return nil, err
	}
	return q.readMetadata(msgID)
}

// ReleaseMessage moves spool files back to the original spool directory
// and removes the quarantine directory.
func (q *Quarantine) ReleaseMessage(msgID string) error {
	msgID, err := cleanQuarantineMessageID(msgID)
	if err != nil {
		return err
	}
	meta, err := q.readMetadata(msgID)
	if err != nil {
		return fmt.Errorf("reading metadata: %w", err)
	}
	spoolDir, err := q.validateReleaseSpoolDir(meta.OriginalSpoolDir, msgID)
	if err != nil {
		return err
	}

	msgDir := filepath.Join(q.baseDir, msgID)
	// Exim can open the message as soon as it is back, so the record goes first.
	if err := q.recordRelease(msgID, filepath.Join(msgDir, msgID+"-D")); err != nil {
		return fmt.Errorf("recording release: %w", err)
	}
	// The queue header makes the message visible to Exim; restore its body first.
	for _, suffix := range []string{"-D", "-H"} {
		src := filepath.Join(msgDir, msgID+suffix)
		dst := filepath.Join(spoolDir, msgID+suffix)
		if err := moveFile(src, dst); err != nil {
			// If source doesn't exist, skip (partial quarantine)
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("moving %s back to spool: %w", suffix, err)
		}
	}

	if err := os.RemoveAll(msgDir); err != nil {
		return fmt.Errorf("message released but quarantine cleanup failed: %w", err)
	}
	return quarantinefs.SyncDir(q.baseDir)
}

// releasedDirName holds one record per released message: a file named after
// its ID with the SHA-256 of its body. No message ID starts with a dot.
const releasedDirName = ".released"

// recordRelease stores that an operator released this body. A body that is
// already back in the spool was recorded by the release that moved it.
func (q *Quarantine) recordRelease(msgID, bodyPath string) error {
	// #nosec G304 -- bodyPath is a validated message ID under baseDir.
	body, err := os.Open(bodyPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	digest, err := bodyDigest(body)
	if err != nil {
		return err
	}
	dir := filepath.Join(q.baseDir, releasedDirName)
	if err := quarantinefs.EnsureDir(dir, 0700); err != nil {
		return err
	}
	path := filepath.Join(dir, msgID)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return quarantinefs.WriteExclusive(path, strings.NewReader(digest), 0600)
}

// Released reports whether an operator released this message with exactly
// this body. It leaves the file offset of body alone.
func (q *Quarantine) Released(msgID string, body *os.File) bool {
	msgID, err := cleanQuarantineMessageID(msgID)
	if err != nil {
		return false
	}
	// #nosec G304 -- msgID is restricted to a single path segment under baseDir.
	want, err := os.ReadFile(filepath.Join(q.baseDir, releasedDirName, msgID))
	if err != nil {
		return false
	}
	got, err := bodyDigest(body)
	return err == nil && got == string(want)
}

func bodyDigest(body *os.File) (string, error) {
	info, err := body.Stat()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(body, 0, info.Size())); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// cleanReleased removes release records older than cutoff. An entry that still
// exists needs its record: finishing its release cannot write a new one.
func (q *Quarantine) cleanReleased(cutoff time.Time) error {
	dir := filepath.Join(q.baseDir, releasedDirName)
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var errs []error
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || !info.ModTime().Before(cutoff) {
			continue
		}
		if _, err := os.Lstat(filepath.Join(q.baseDir, entry.Name())); err == nil {
			continue
		}
		if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// checkBodyNotQueued fails while an entry holds the header of a message whose
// body is in the queue. A release or quarantine that stopped halfway leaves
// that, and the header exists nowhere else.
func (q *Quarantine) checkBodyNotQueued(msgID, spoolDir string) error {
	if _, err := os.Lstat(filepath.Join(q.baseDir, msgID, msgID+"-H")); os.IsNotExist(err) {
		return nil
	}
	body := filepath.Join(spoolDir, msgID+"-D")
	_, err := os.Lstat(body)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("its body is still in the mail queue at %s; release the message again or delete it", body)
}

// DeleteMessage permanently removes a quarantined message. Unlike
// ReleaseMessage it does not require metadata: deleting an orphaned or
// partially-written entry is a legitimate cleanup operation.
func (q *Quarantine) DeleteMessage(msgID string) error {
	msgID, err := cleanQuarantineMessageID(msgID)
	if err != nil {
		return err
	}
	msgDir := filepath.Join(q.baseDir, msgID)
	return os.RemoveAll(msgDir)
}

// CleanExpired removes quarantine directories and release records older than
// maxAge. It keeps and reports an entry with the only header of a queued body.
// Returns the number of directories cleaned.
func (q *Quarantine) CleanExpired(maxAge time.Duration) (int, error) {
	entries, err := os.ReadDir(q.baseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}

	cleaned := 0
	cutoff := time.Now().Add(-maxAge)
	errs := []error{q.cleanReleased(cutoff)}
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == releasedDirName {
			continue
		}
		meta, err := q.readMetadata(entry.Name())
		if err != nil {
			removed, err := q.removeUnfinished(entry.Name(), cutoff)
			if err != nil {
				errs = append(errs, fmt.Errorf("removing unfinished entry %s: %w", entry.Name(), err))
			}
			if removed {
				cleaned++
			}
			continue
		}
		if meta.QuarantinedAt.Before(cutoff) {
			// Keep sweeping past a stuck entry, but report it: a silent
			// failure here leaves the quarantine growing while the sweep
			// claims success.
			if err := q.checkBodyNotQueued(entry.Name(), meta.OriginalSpoolDir); err != nil {
				errs = append(errs, fmt.Errorf("keeping expired entry %s: %w", entry.Name(), err))
				continue
			}
			if err := os.RemoveAll(filepath.Join(q.baseDir, entry.Name())); err != nil {
				errs = append(errs, fmt.Errorf("removing expired entry %s: %w", entry.Name(), err))
				continue
			}
			cleaned++
		}
	}
	return cleaned, errors.Join(errs...)
}

func (q *Quarantine) readMetadata(msgID string) (*QuarantineMetadata, error) {
	msgID, err := cleanQuarantineMessageID(msgID)
	if err != nil {
		return nil, err
	}
	metaPath := filepath.Join(q.baseDir, msgID, "metadata.json")
	// #nosec G304 -- msgID is restricted to a single path segment under baseDir.
	data, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, err
	}
	var meta QuarantineMetadata
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, err
	}
	meta.Subject = quarantine.CleanSubject(meta.Subject)
	meta.Size = 0
	if info, err := os.Lstat(filepath.Join(q.baseDir, msgID, msgID+"-D")); err == nil && info.Mode().IsRegular() {
		meta.Size = info.Size()
	}
	return &meta, nil
}

func cleanQuarantineMessageID(msgID string) (string, error) {
	if msgID == "" {
		return "", fmt.Errorf("message id is required")
	}
	if strings.HasPrefix(msgID, ".") || strings.ContainsAny(msgID, `/\`) {
		return "", fmt.Errorf("invalid message id")
	}
	if filepath.Base(msgID) != msgID {
		return "", fmt.Errorf("invalid message id")
	}
	return msgID, nil
}

// moveFile renames src to dst, falling back to a fd-bound copy when
// rename fails (cross-device or other EXDEV-style errors). Callers
// construct dst by filepath.Join under the quarantine base dir
// (config-owned) plus a validated single-segment identifier.
//
// The cross-device path opens src with O_NOFOLLOW, copies content
// from the open fd into a freshly-created dst, and unlinks src by the
// path only after verifying the path still names the same inode. An
// attacker who swaps src for a symlink or replaces the file
// mid-copy is rejected.
func moveFile(src, dst string) error {
	if err := quarantinefs.SyncFilePath(src); err != nil {
		return err
	}
	if err := moveFileRename(src, dst); err == nil {
		return syncSpoolMove(src, dst)
	} else if !errors.Is(err, syscall.EXDEV) {
		// Non-EXDEV rename errors are not a cross-device condition;
		// surface them directly so the caller does not silently
		// fall back to copy semantics for permission or path errors.
		return err
	}
	// #nosec G304 -- src is mail queue path from scanner walk;
	// O_NOFOLLOW plus the identity check below catch symlink swaps.
	fd, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("opening cross-device source: %w", err)
	}
	defer fd.Close()

	srcInfo, err := fd.Stat()
	if err != nil {
		return fmt.Errorf("stat cross-device source: %w", err)
	}
	if !srcInfo.Mode().IsRegular() {
		return fmt.Errorf("refusing cross-device copy of non-regular %s", src)
	}
	// #nosec G304 G306 -- dst is constructed under the quarantine baseDir;
	// 0600 keeps the copy private.
	dstFile, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("creating cross-device destination: %w", err)
	}
	removeDst := true
	defer func() {
		if removeDst {
			_ = os.Remove(dst)
		}
	}()
	if _, copyErr := io.Copy(dstFile, fd); copyErr != nil {
		_ = dstFile.Close()
		return fmt.Errorf("cross-device copy body: %w", copyErr)
	}
	stat := srcInfo.Sys().(*syscall.Stat_t)
	if ownerErr := dstFile.Chown(int(stat.Uid), int(stat.Gid)); ownerErr != nil {
		_ = dstFile.Close()
		return fmt.Errorf("cross-device ownership: %w", ownerErr)
	}
	// Chown can clear special mode bits, so permissions follow ownership.
	if modeErr := dstFile.Chmod(srcInfo.Mode()); modeErr != nil {
		_ = dstFile.Close()
		return fmt.Errorf("cross-device permissions: %w", modeErr)
	}
	if timeErr := safepath.SetModTime(dstFile, srcInfo.ModTime()); timeErr != nil {
		_ = dstFile.Close()
		return fmt.Errorf("cross-device modification time: %w", timeErr)
	}
	if syncErr := dstFile.Sync(); syncErr != nil {
		_ = dstFile.Close()
		return fmt.Errorf("cross-device sync: %w", syncErr)
	}
	if closeErr := dstFile.Close(); closeErr != nil {
		return fmt.Errorf("cross-device close: %w", closeErr)
	}
	if hookErr := moveFileAfterCrossDeviceCopy(src, dst); hookErr != nil {
		return fmt.Errorf("cross-device post-copy check: %w", hookErr)
	}
	pathInfo, err := os.Lstat(src)
	if err != nil {
		return fmt.Errorf("stat cross-device source path: %w", err)
	}
	if !sameUnixInode(srcInfo, pathInfo) {
		return fmt.Errorf("cross-device source %s changed during copy", src)
	}
	if err := moveFileSyncDir(filepath.Dir(dst)); err != nil {
		return fmt.Errorf("syncing cross-device destination: %w", err)
	}
	if err := os.Remove(src); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing cross-device source: %w", err)
	}
	removeDst = false
	if err := moveFileSyncDir(filepath.Dir(src)); err != nil {
		return &partialSpoolMove{src: src, dst: dst, cause: err}
	}
	return nil
}

type partialSpoolMove struct {
	src, dst string
	cause    error
}

func (e *partialSpoolMove) Error() string {
	return fmt.Sprintf("moved %s to %s, but directory sync failed; inspect both paths before retrying: %v", e.src, e.dst, e.cause)
}

func (e *partialSpoolMove) Unwrap() error { return e.cause }

func syncSpoolMove(src, dst string) error {
	for _, dir := range []string{filepath.Dir(dst), filepath.Dir(src)} {
		if err := moveFileSyncDir(dir); err != nil {
			return &partialSpoolMove{src: src, dst: dst, cause: err}
		}
	}
	return nil
}

func renameSpoolFile(src, dst string) error {
	source, err := safepath.OpenDir(filepath.Dir(src))
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	destination, err := safepath.OpenDir(filepath.Dir(dst))
	if err != nil {
		return err
	}
	defer func() { _ = destination.Close() }()
	return source.RenameTo(filepath.Base(src), destination, filepath.Base(dst))
}

// sameUnixInode compares two FileInfos via underlying syscall.Stat_t so
// the cross-device move can verify the source path still names the
// same inode it opened. Falls back to false if either Sys() does not
// expose Stat_t (e.g. non-Linux builds).
func sameUnixInode(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return false
	}
	if os.SameFile(a, b) {
		return true
	}
	as, aok := a.Sys().(*syscall.Stat_t)
	bs, bok := b.Sys().(*syscall.Stat_t)
	return aok && bok && as.Dev == bs.Dev && as.Ino == bs.Ino
}

func rollbackMovedFiles(moved []movedFile) error {
	for i := len(moved) - 1; i >= 0; i-- {
		if err := moveFile(moved[i].dst, moved[i].src); err != nil {
			return err
		}
	}
	return nil
}

func (q *Quarantine) validateReleaseSpoolDir(spoolDir, msgID string) (string, error) {
	cleanDir := filepath.Clean(spoolDir)
	if cleanDir == "" || !filepath.IsAbs(cleanDir) {
		return "", fmt.Errorf("invalid original spool directory")
	}
	// Fail closed when the supplied path will not resolve. The previous
	// behaviour fell back to the unresolved literal, which let a path
	// that does not currently exist on disk still match an allowed-list
	// entry that also does not exist (e.g. on a host where only one of
	// the default exim spool defaults is installed). A release that
	// targets a path we cannot resolve cannot have its identity
	// confirmed, so it must not proceed.
	resolvedDir, err := filepath.EvalSymlinks(cleanDir)
	if err != nil {
		return "", fmt.Errorf("resolving original spool directory %q: %w", cleanDir, err)
	}

	for _, allowed := range q.allowedSpoolDirs {
		cleanAllowed := filepath.Clean(allowed)
		// Allowed entries are operator-config trusted defaults; the
		// shipped list intentionally covers both exim and exim4, so a
		// host that only has one of them must silently skip the
		// non-installed entry rather than falling back to the literal
		// (which would silently widen the trust boundary). The input
		// path was already required to resolve above, so a missing
		// allowed entry can never alias the resolved input.
		resolvedAllowed, err := filepath.EvalSymlinks(cleanAllowed)
		if err != nil {
			continue
		}
		if resolvedDir == resolvedAllowed {
			return resolvedDir, nil
		}
		// With split_spool_directory (the cPanel default) Exim keeps the
		// message in a hash subdirectory named after the sixth character
		// of its ID, and looks for it nowhere else under that root.
		if len(msgID) > 5 && resolvedDir == filepath.Join(resolvedAllowed, msgID[5:6]) {
			return resolvedDir, nil
		}
	}

	return "", fmt.Errorf("original spool directory is not trusted: %s", cleanDir)
}
