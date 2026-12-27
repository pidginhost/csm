package emailav

import (
	"bufio"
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

	"github.com/pidginhost/csm/internal/atomicio"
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

// Keep recovery data private to the on-disk sidecar. A crash can strand
// the body in the queue before the quarantine finishes moving it.
type quarantineEntry struct {
	QuarantineMetadata
	Digest  string `json:"spool_digest,omitempty"`
	pending bool
}

// Quarantine manages the per-message email quarantine directory.
type Quarantine struct {
	baseDir          string // e.g. /opt/csm/quarantine/email
	allowedSpoolDirs []string
	// A transfer and a retention sweep must never own the same message.
	// Other messages can proceed while one is waiting for disk.
	busy sync.Map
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
	if _, busy := q.busy.LoadOrStore(msgID, struct{}{}); busy {
		return fmt.Errorf("quarantine entry %s is busy", msgID)
	}
	defer q.busy.Delete(msgID)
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

	queued := filepath.Join(spoolDir, msgID)
	digest, err := releaseDigest(queued+"-H", queued+"-D")
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("reading spool files: %w", err)
	}
	metaData, err := json.MarshalIndent(quarantineEntry{QuarantineMetadata: meta, Digest: digest}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling metadata: %w", err)
	}

	if err := quarantinefs.EnsureDir(q.baseDir, 0700); err != nil {
		return fmt.Errorf("creating quarantine root: %w", err)
	}
	if err := q.claimEntry(msgDir, metaData, digest != ""); err != nil {
		return err
	}

	// A previous release of this ID must not keep a new quarantine alive.
	if err := os.Remove(filepath.Join(q.baseDir, releasedDirName, msgID)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("retiring earlier release: %w", err)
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
			// A missing file after both were verified is a failed move.
			if digest != "" || !os.IsNotExist(err) {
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
// empty directory or a lone sidecar left before either queue file moved.
func (q *Quarantine) claimEntry(msgDir string, metaData []byte, complete bool) error {
	err := os.Mkdir(msgDir, 0700)
	if os.IsExist(err) && complete {
		info, statErr := os.Lstat(msgDir)
		if statErr != nil || !info.IsDir() {
			return fmt.Errorf("cannot reuse quarantine entry %s", msgDir)
		}
		files, readErr := os.ReadDir(msgDir)
		if readErr != nil {
			return readErr
		}
		if len(files) == 0 {
			err = nil
		} else if len(files) == 1 && (files[0].Name() == "metadata.json" || files[0].Name() == pendingMetadata) && files[0].Type().IsRegular() {
			err = os.Remove(filepath.Join(msgDir, files[0].Name()))
		}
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
	msgDir := filepath.Join(q.baseDir, msgID)
	info, err := os.Lstat(msgDir)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if !info.ModTime().Before(cutoff) {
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
		msgs = append(msgs, meta.QuarantineMetadata)
	}
	return msgs, nil
}

// GetMessage returns the metadata for a single quarantined message.
func (q *Quarantine) GetMessage(msgID string) (*QuarantineMetadata, error) {
	msgID, err := cleanQuarantineMessageID(msgID)
	if err != nil {
		return nil, err
	}
	meta, err := q.readMetadata(msgID)
	if err != nil {
		return nil, err
	}
	return &meta.QuarantineMetadata, nil
}

// ReleaseMessage moves spool files back to the original spool directory
// and removes the quarantine directory.
func (q *Quarantine) ReleaseMessage(msgID string) error {
	msgID, err := cleanQuarantineMessageID(msgID)
	if err != nil {
		return err
	}
	if _, busy := q.busy.LoadOrStore(msgID, struct{}{}); busy {
		return fmt.Errorf("quarantine entry %s is busy", msgID)
	}
	defer q.busy.Delete(msgID)
	meta, err := q.readMetadata(msgID)
	if err != nil {
		return fmt.Errorf("reading metadata: %w", err)
	}
	spoolDir, err := q.validateReleaseSpoolDir(meta.OriginalSpoolDir, msgID)
	if err != nil {
		return err
	}

	msgDir := filepath.Join(q.baseDir, msgID)
	// Retention must see the operator's intent even if the release record
	// cannot be written. Renaming the sidecar needs no second copy.
	pending := filepath.Join(msgDir, pendingMetadata)
	if !meta.pending {
		if err := renameSpoolFile(filepath.Join(msgDir, "metadata.json"), pending); err != nil {
			return fmt.Errorf("marking release pending: %w", err)
		}
	}
	if err := quarantinefs.SyncDir(msgDir); err != nil {
		return fmt.Errorf("syncing pending release: %w", err)
	}
	held, queued := filepath.Join(msgDir, msgID), filepath.Join(spoolDir, msgID)
	if err := q.restoreSpoolFiles(msgID, held, queued, meta.Digest); err != nil {
		return fmt.Errorf("releasing %s (recovery files at %s): %w", msgID, msgDir, err)
	}
	// Never recursively delete a directory that may still hold evidence.
	if err := os.Remove(pending); err != nil {
		return err
	}
	if err := os.Remove(msgDir); err != nil {
		return err
	}
	return quarantinefs.SyncDir(q.baseDir)
}

// The two fixed-length digests bind the operator's decision to the body and
// to the message headers that determine how it is decoded. The envelope lines
// before them are left out: Exim rewrites those after every deferred delivery.
const (
	releasedDirName = ".released"
	pendingMetadata = "releasing.json"
)

func (q *Quarantine) restoreSpoolFiles(id, held, queued, original string) error {
	dir := filepath.Join(q.baseDir, releasedDirName)
	record := filepath.Join(dir, id)
	if _, err := os.Lstat(queued + "-D"); err == nil {
		return resumeRelease(record, held, queued, original)
	} else if !os.IsNotExist(err) {
		return err
	}
	// A collision must not join the released body to another header.
	if _, err := os.Lstat(queued + "-H"); err == nil {
		return fmt.Errorf("queue header already exists: %s-H", queued)
	} else if !os.IsNotExist(err) {
		return err
	}
	digest, err := releaseDigest(held+"-H", held+"-D")
	if err != nil {
		return err
	}
	if original != "" && original != digest {
		return errors.New("quarantine files differ from original message")
	}
	if err := recordRelease(record, digest); err != nil {
		return err
	}
	if err := moveFile(held+"-D", queued+"-D"); err != nil {
		return err
	}
	return moveFile(held+"-H", queued+"-H")
}

func recordRelease(path, digest string) error {
	if err := quarantinefs.EnsureDir(filepath.Dir(path), 0700); err != nil {
		return err
	}
	// A retry must renew the decision without exposing an empty or torn
	// record to the watcher or losing a previous decision on write failure.
	return atomicio.AtomicWrite(path, 0600, []byte(digest))
}

// After a failed sync either name may already be in the queue. An interrupted
// cross-device move can also leave a second copy in quarantine. Verify every
// copy against the original decision before removing any of them.
func resumeRelease(record, held, queued, original string) error {
	// #nosec G304 -- record is under the private release directory.
	want, recordErr := os.ReadFile(record)
	if recordErr != nil && !os.IsNotExist(recordErr) {
		return recordErr
	}
	header := queued + "-H"
	if _, err := os.Lstat(header); os.IsNotExist(err) {
		header = held + "-H"
	}
	digest, err := releaseDigest(header, queued+"-D")
	if err != nil {
		return err
	}
	if original != "" && original != digest {
		return errors.New("queued files differ from original message")
	}
	if os.IsNotExist(recordErr) {
		// An interrupted quarantine has no decision yet. The held header
		// can also still be in the queue after a cross-device copy.
		if _, err := os.Lstat(held + "-H"); err != nil || original == "" {
			return errors.New("no recorded release or quarantined header")
		}
	} else if digest != string(want) {
		return errors.New("queued message differs from the recorded release")
	}
	var duplicates []string
	for _, suffix := range []string{"-D", "-H"} {
		src := held + suffix
		if src == header {
			break
		}
		if _, err := os.Lstat(src); os.IsNotExist(err) {
			continue
		}
		h, d := header, queued+"-D"
		if suffix == "-D" {
			d = src
		} else {
			h = src
		}
		copyDigest, err := releaseDigest(h, d)
		if err != nil {
			return err
		}
		if copyDigest != digest {
			return errors.New("quarantine copy differs from the recorded release")
		}
		duplicates = append(duplicates, src)
	}
	if err := quarantinefs.SyncDir(filepath.Dir(queued)); err != nil {
		return err
	}
	if err := recordRelease(record, digest); err != nil {
		return err
	}
	for _, src := range duplicates {
		if err := os.Remove(src); err != nil {
			return err
		}
	}
	if err := quarantinefs.SyncDir(filepath.Dir(held)); err != nil {
		return err
	}
	if header == held+"-H" {
		return moveFile(header, queued+"-H")
	}
	return nil
}

func releaseDigest(headerPath, bodyPath string) (string, error) {
	// #nosec G304 -- validated queue or quarantine path, no symlinks.
	body, err := os.OpenFile(bodyPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = body.Close() }()
	return messageDigest(headerPath, body)
}

// Released checks the open event body without changing its shared offset.
func (q *Quarantine) Released(msgID, headerPath string, body *os.File) bool {
	msgID, err := cleanQuarantineMessageID(msgID)
	if err != nil {
		return false
	}
	// #nosec G304 -- msgID is a single path segment under baseDir.
	want, err := os.ReadFile(filepath.Join(q.baseDir, releasedDirName, msgID))
	if err != nil {
		return false
	}
	got, err := messageDigest(headerPath, body)
	return err == nil && got == string(want)
}

// messageHeaderOffset follows the spool parser's blank line after the
// first two fixed lines. A long envelope never needs to fit in memory.
// Zero means the file had no separator.
func messageHeaderOffset(content io.Reader) (int64, error) {
	r := bufio.NewReader(content)
	var offset, lineSize int64
	lines := 0
	for {
		line, err := r.ReadSlice('\n')
		n := int64(len(line))
		offset += n
		lineSize += n
		switch err {
		case bufio.ErrBufferFull:
			continue
		case io.EOF:
			return 0, nil
		case nil:
			if lines >= 2 && (lineSize == 1 || lineSize == 2 && line[0] == '\r') {
				return offset, nil
			}
			lines++
			lineSize = 0
		default:
			return 0, err
		}
	}
}

func messageDigest(headerPath string, body *os.File) (string, error) {
	// #nosec G304 -- the spool header must be a regular file, never a link or FIFO.
	header, err := os.OpenFile(headerPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = header.Close() }()
	var digest strings.Builder
	for i, file := range []*os.File{header, body} {
		info, err := file.Stat()
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", errors.New("non-regular spool file")
		}
		h := sha256.New()
		content := io.NewSectionReader(file, 0, info.Size())
		var skipped int64
		if i == 0 {
			skipped, err = messageHeaderOffset(content)
			if err != nil {
				return "", err
			}
			if skipped == 0 {
				// Unframed bytes must never match those same bytes
				// interpreted as the headers of a framed message.
				digest.WriteString("raw:")
			}
			content = io.NewSectionReader(file, skipped, info.Size()-skipped)
		}
		n, err := io.Copy(h, content)
		if err != nil {
			return "", err
		}
		n += skipped
		after, err := file.Stat()
		if err != nil {
			return "", err
		}
		if n != info.Size() || n != after.Size() || !info.ModTime().Equal(after.ModTime()) {
			return "", errors.New("spool file changed during release check")
		}
		digest.WriteString(hex.EncodeToString(h.Sum(nil)))
	}
	return digest.String(), nil
}

// cleanReleased removes release records older than cutoff. An entry that still
// exists needs its record to verify the queue files on a retry.
func (q *Quarantine) cleanReleased(cutoff time.Time) error {
	dir := filepath.Join(q.baseDir, releasedDirName)
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var errs []error
	for _, entry := range entries {
		id := entry.Name()
		if _, busy := q.busy.LoadOrStore(id, struct{}{}); busy {
			continue
		}
		path := filepath.Join(dir, id)
		info, statErr := os.Lstat(path)
		if statErr == nil && info.ModTime().Before(cutoff) {
			if _, err := os.Lstat(filepath.Join(q.baseDir, id)); os.IsNotExist(err) {
				if err := os.Remove(path); err != nil {
					errs = append(errs, err)
				}
			}
		}
		q.busy.Delete(id)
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
	if _, err := os.Lstat(filepath.Join(q.baseDir, releasedDirName, msgID)); err == nil {
		return errors.New("release unfinished, retry release or delete the message")
	} else if !os.IsNotExist(err) {
		return err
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
	if _, busy := q.busy.LoadOrStore(msgID, struct{}{}); busy {
		return fmt.Errorf("quarantine entry %s is busy", msgID)
	}
	defer q.busy.Delete(msgID)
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
		id := entry.Name()
		if _, busy := q.busy.LoadOrStore(id, struct{}{}); busy {
			continue
		}
		removed, err := q.cleanEntry(id, cutoff)
		q.busy.Delete(id)
		if err != nil {
			errs = append(errs, fmt.Errorf("keeping expired entry %s: %w", id, err))
		}
		if removed {
			cleaned++
		}
	}
	return cleaned, errors.Join(errs...)
}

func (q *Quarantine) cleanEntry(id string, cutoff time.Time) (bool, error) {
	meta, err := q.readMetadata(id)
	if err != nil {
		return q.removeUnfinished(id, cutoff)
	}
	if !meta.QuarantinedAt.Before(cutoff) {
		return false, nil
	}
	if meta.pending {
		// Once both moves finished, a crash can leave just the sidecar.
		for _, suffix := range []string{"-D", "-H"} {
			if _, err = os.Lstat(filepath.Join(q.baseDir, id, id+suffix)); !os.IsNotExist(err) {
				return false, errors.New("release unfinished, retry release or delete the message")
			}
		}
	}
	if err = q.checkBodyNotQueued(id, meta.OriginalSpoolDir); err != nil {
		return false, err
	}
	err = os.RemoveAll(filepath.Join(q.baseDir, id))
	return err == nil, err
}

func (q *Quarantine) readMetadata(msgID string) (*quarantineEntry, error) {
	msgID, err := cleanQuarantineMessageID(msgID)
	if err != nil {
		return nil, err
	}
	metaPath := filepath.Join(q.baseDir, msgID, "metadata.json")
	// #nosec G304 -- msgID is restricted to a single path segment under baseDir.
	data, err := os.ReadFile(metaPath)
	var meta quarantineEntry
	if os.IsNotExist(err) {
		// #nosec G304 -- same private entry, renamed before a release.
		data, err = os.ReadFile(filepath.Join(q.baseDir, msgID, pendingMetadata))
		meta.pending = true
	}
	if err != nil {
		return nil, err
	}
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
	// Exim treats the final -H name as ready for delivery. Publish only a
	// complete, synced copy, with the same no-replace semantics as rename.
	dstFile, err := os.CreateTemp(filepath.Dir(dst), ".csm-spool-*")
	if err != nil {
		return fmt.Errorf("creating cross-device destination: %w", err)
	}
	tmp := dstFile.Name()
	defer func() { _ = os.Remove(tmp) }()
	copied, copyErr := io.Copy(dstFile, io.LimitReader(fd, srcInfo.Size()+1))
	if copyErr != nil {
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
	dstInfo, statErr := dstFile.Stat()
	if statErr != nil {
		_ = dstFile.Close()
		return fmt.Errorf("stat cross-device destination: %w", statErr)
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
	if copied != srcInfo.Size() || !sameSpoolFile(srcInfo, pathInfo) {
		return fmt.Errorf("cross-device source %s changed during copy", src)
	}
	if err = renameSpoolFile(tmp, dst); err != nil {
		return fmt.Errorf("publishing cross-device destination: %w", err)
	}
	if err = moveFileSyncDir(filepath.Dir(dst)); err != nil {
		return &partialSpoolMove{src: src, dst: dst, cause: err}
	}
	// The directory sync can block while either name changes.
	published, err := os.Lstat(dst)
	if err != nil || !sameSpoolFile(dstInfo, published) {
		return &partialSpoolMove{src: src, dst: dst, cause: errors.New("destination changed after publication")}
	}
	pathInfo, err = os.Lstat(src)
	if err != nil || !sameSpoolFile(srcInfo, pathInfo) {
		return &partialSpoolMove{src: src, dst: dst, cause: errors.New("source changed after publication")}
	}
	if err := os.Remove(src); err != nil && !os.IsNotExist(err) {
		return &partialSpoolMove{src: src, dst: dst, cause: err}
	}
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
	return fmt.Sprintf("moved %s to %s, but cleanup or directory sync failed; inspect both paths before retrying: %v", e.src, e.dst, e.cause)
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

func sameSpoolFile(before, after os.FileInfo) bool {
	return sameUnixInode(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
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
