//go:build linux

package checks

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/safepath"
)

// var so Linux tests can interleave a source-path mutation after the verified
// fd is open without racing the test process itself.
var quarantineCopyByFD = copyQuarantineFileByFD

// quarantineFileTOCTOUSafe moves a single regular file into quarantine in
// a way that defends against the classic detect-then-quarantine race: an
// attacker who controls the directory can swap a legitimate file in
// between Lstat and Rename, tricking CSM into moving the wrong file out
// of the user's home. The defence:
//
//  1. Open the path with O_RDONLY|O_NOFOLLOW. Symlinks are refused at
//     the kernel level; the fd is bound to the inode that existed at
//     open time.
//  2. Fstat the fd and verify it still matches the inode we detected
//     earlier (sameFileIdentity). A late swap loses here.
//  3. Compare the content with the judged content. Realtime PHP response also
//     takes an exclusive Linux file lease, so nobody can write before the
//     removal. Linux never grants it while any other process has the file
//     open or is executing it, and a later open breaks it. Without a lease
//     the copy and the source are compared again right before the unlink. A
//     caller that needs the lease and has no content identity is refused.
//  4. Copy from that verified fd into a private, independent quarantine
//     inode. A hardlink is never used: the account could add another name
//     after the initial fstat and keep the quarantine inode writable.
//     Persist the copy, metadata, and quarantine directory before unlinking.
//  5. Atomically move the source name into a private directory on the same
//     filesystem, validate the captured inode, and unlink only that private
//     name. A replacement created at the original name is left alone.
//
// Returns nil on success. Errors describe what failed; callers should
// not retry blindly because a failure usually means the file moved.
func quarantineFileTOCTOUSafe(path, qPath string, originalInfo os.FileInfo, metadata []byte) error {
	return quarantineFileTOCTOUSafeMode(path, qPath, originalInfo, metadata, false, -1, nil, "")
}

func quarantineFileVersionedTOCTOUSafe(path, qPath string, originalInfo os.FileInfo, metadata, scannedHead []byte) error {
	return quarantineFileVersionedTOCTOUSafeFD(path, qPath, originalInfo, metadata, -1, scannedHead, "")
}

func quarantineFileVersionedTOCTOUSafeFD(path, qPath string, originalInfo os.FileInfo, metadata []byte, sourceFD int, scannedHead []byte, scanned string) error {
	return quarantineFileTOCTOUSafeMode(path, qPath, originalInfo, metadata, true, sourceFD, func(fd *os.File) error {
		return requireScannedHead(fd, scannedHead)
	}, scanned)
}

func quarantineFileTOCTOUSafeMode(path, qPath string, originalInfo os.FileInfo, metadata []byte, requireVersion bool, sourceFD int, verifyContent func(*os.File) error, scanned string) error {
	if originalInfo == nil {
		return fmt.Errorf("quarantine: missing original stat")
	}
	if originalInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("quarantine: refused symlink at %s", path)
	}

	// Pin the source directory before opening the file. Later capture uses the
	// same descriptor, so renaming a tenant-controlled parent cannot redirect
	// the unlink transaction to a different directory.
	source, err := safepath.OpenDirNoFollow(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("quarantine: open source directory for %s: %w", path, fileResponseSourceError(err))
	}
	defer func() { _ = source.Close() }()
	return quarantineFileIn(source, nil, path, qPath, originalInfo, metadata, requireVersion, sourceFD, verifyContent, scanned)
}

// quarantineSiteFile takes the file from the site directory the caller
// pinned and checked. With scannedHead it asks for the version that was read.
func quarantineSiteFile(pin *sitePin, path, qPath string, originalInfo os.FileInfo, metadata, scannedHead []byte, scanned string) error {
	var verify func(*os.File) error
	if scannedHead != nil {
		verify = func(fd *os.File) error { return requireScannedHead(fd, scannedHead) }
	}
	return quarantineFileIn(pin.parent, pin, path, qPath, originalInfo, metadata, scannedHead != nil, -1, verify, scanned)
}

// scanned is the content identity of the judged bytes. With it, content alone
// decides. Without it, the file version must be the one the caller saw.
func quarantineFileIn(source *safepath.Dir, pin *sitePin, path, qPath string, originalInfo os.FileInfo, metadata []byte, requireVersion bool, sourceFD int, verifyContent func(*os.File) error, scanned string) error {
	fd, err := openQuarantineSource(source, filepath.Base(path), sourceFD)
	if err != nil {
		return fmt.Errorf("quarantine: open %s: %w", path, fileResponseSourceError(err))
	}
	defer fd.Close()

	// Re-stat the open fd and confirm the inode matches what we
	// detected. The race window between Lstat and OpenFile is narrow
	// but real - an attacker who hits it gets caught here.
	cur, err := fd.Stat()
	if err != nil {
		return fmt.Errorf("quarantine: fstat %s: %w", path, err)
	}
	if !sameFileIdentity(cur, originalInfo) {
		return refuseChangedFile(fmt.Errorf("quarantine: file at %s changed between detection and quarantine (TOCTOU)", path))
	}
	// Defence against inode reuse: on busy tmpfs / ext4 mounts the kernel
	// can hand out the freed inode to whatever the attacker wrote next.
	// A matching inode is necessary but not sufficient; also require the
	// content shape (size + mtime) to match what the detector recorded, or
	// compare the content below.
	if scanned == "" && (!sameContentShape(cur, originalInfo) || requireVersion && !SameFileVersion(cur, originalInfo)) {
		return refuseChangedFile(fmt.Errorf("quarantine: file at %s changed between detection and quarantine (TOCTOU, inode reused)", path))
	}
	// Refuse to quarantine a non-regular file (block, char, socket,
	// FIFO). The detector only flags regular files, so a non-regular
	// shape at this point means someone is trying to move CSM at a
	// device node or pipe.
	if !cur.Mode().IsRegular() {
		return refuseFileResponse(fmt.Errorf("quarantine: refusing non-regular file at %s (mode=%v)", path, cur.Mode()))
	}
	if scanned != "" && !strings.HasPrefix(scanned, scanIdentityPrefix(originalInfo)) {
		return refuseFileResponse(errChangedSinceScan)
	}
	if prepareErr := quarantineBeforeLease(path); prepareErr != nil {
		return fmt.Errorf("quarantine: prepare stable content for %s: %w", path, prepareErr)
	}
	var leased *os.File
	if requireVersion {
		leaseErr := acquireQuarantineLease(fd)
		if leaseErr == nil {
			defer releaseQuarantineLease(fd)
			leased = fd
		} else if scanned == "" {
			return refuseFileResponse(fmt.Errorf("quarantine: cannot hold stable content for %s while another descriptor is open: %w", path, leaseErr))
		}
	}
	if verifyContent != nil {
		if contentErr := verifyContent(fd); contentErr != nil {
			return fmt.Errorf("quarantine: file at %s changed before atomic capture: %w", path, contentErr)
		}
	}
	if scanned != "" {
		if err = requireScannedContent(fd, scanned); err != nil {
			return fmt.Errorf("quarantine: %w", err)
		}
	}
	stable, err := fd.Stat()
	if err != nil {
		return fmt.Errorf("quarantine: fstat stable source %s: %w", path, err)
	}
	evidence := quarantineEvidence{fd: fd, leased: leased, recorded: originalInfo, scanned: scanned, metadata: metadata}
	if !requireVersion {
		evidence.verifyWindow = verifyContent
	}
	if !evidence.matchesSource(stable, originalInfo, requireVersion) {
		return refuseChangedFile(fmt.Errorf("quarantine: file at %s changed before atomic capture", path))
	}
	cur = stable

	// Always create an independent root-owned copy. Checking st_nlink before a
	// hardlink is not sufficient: the account can add another name after the
	// check and retain write access to the inode placed in quarantine.
	if err = quarantineCopyByFD(fd, qPath, metadata, cur.Size()); err != nil {
		return fmt.Errorf("quarantine: copy %s -> %s: %w", path, qPath, err)
	}

	// Every later exit can retain this copy for recovery, including a
	// refusal before the source name can be captured.
	evidence.saved, err = verifyQuarantineCopy(qPath, scanned, originalInfo.Size(), evidence.verifyWindow)
	if errors.Is(err, errFileResponseRefused) {
		return discardUntrustworthyQuarantineCopy(qPath, err)
	}
	if err != nil {
		return fmt.Errorf("quarantine: verify recovery copy at %s: %w", qPath, err)
	}
	if _, err = evidence.refreshRecord(qPath); err != nil {
		return fmt.Errorf("quarantine: check recovery copy at %s: %w", qPath, err)
	}
	err = removeQuarantinedSourcePinned(source, pin, path, qPath, cur, requireVersion, evidence)
	if err != nil {
		return err
	}
	remaining, err := fd.Stat()
	if err != nil {
		return &quarantineCompletedWarning{message: fmt.Sprintf("quarantine: copied %s to %s and removed that name, but could not count surviving hard links: %v", path, qPath, err)}
	}
	if links := fileLinkCount(remaining); links > 0 {
		return &quarantineCompletedWarning{message: fmt.Sprintf("quarantine: copied %s to %s and removed that name, but at least %d other hard link(s) to the same content remain reachable elsewhere", path, qPath, links)}
	}
	return nil
}

func removeQuarantinedSourcePlatform(path, qPath string, original os.FileInfo, requireVersion bool) error {
	source, err := safepath.OpenDirNoFollow(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("quarantine: open source directory for %s: %w", path, fileResponseSourceError(err))
	}
	defer func() { _ = source.Close() }()
	fd, err := source.OpenFile(filepath.Base(path), os.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("quarantine: open %s: %w", path, fileResponseSourceError(err))
	}
	defer fd.Close()
	opened, err := fd.Stat()
	if err != nil {
		return fmt.Errorf("quarantine: fstat %s: %w", path, err)
	}
	if !sameFileIdentity(opened, original) {
		return refuseFileResponse(fmt.Errorf("quarantine: source at %s was replaced before stable-content removal; the detected content is kept at %s and the replacement was left in place", path, qPath))
	}
	versionChanged := !SameFileVersion(opened, original)
	if !sameContentShape(opened, original) || versionChanged && (requireVersion || fileLinkCount(opened) <= 1) {
		return discardUntrustworthyQuarantineCopy(qPath, fmt.Errorf("quarantine: source changed before stable-content removal %s", path))
	}
	var leased *os.File
	if requireVersion {
		if err = acquireQuarantineLease(fd); err != nil {
			return refuseFileResponse(fmt.Errorf("quarantine: cannot hold stable content for %s while another descriptor is open: %w", path, err))
		}
		defer releaseQuarantineLease(fd)
		leased = fd
	}
	// This caller has already stored the copy and its record.
	saved, err := verifyQuarantineCopy(qPath, "", original.Size(), nil)
	if err != nil {
		return err
	}
	record, err := realOS{}.openRegularFile(qPath+".meta", unix.O_NOFOLLOW)
	if err != nil {
		return err
	}
	defer record.Close()
	metadata, err := readOwnedFile(record)
	if err != nil {
		return err
	}
	evidence := quarantineEvidence{fd: fd, leased: leased, recorded: original, saved: saved, metadata: metadata}
	return removeQuarantinedSourcePinned(source, nil, path, qPath, original, requireVersion, evidence)
}

type quarantineEvidence struct {
	fd, leased   *os.File
	recorded     os.FileInfo // Source attributes in the restore record.
	scanned      string
	verifyWindow func(*os.File) error // Large signature matches have no full digest.
	metadata     []byte               // Exact record written alongside the copy.
	saved        os.FileInfo          // Version of the verified private copy.
}

func (e quarantineEvidence) matchesSource(current, original os.FileInfo, requireVersion bool) bool {
	if e.scanned != "" {
		return current.Size() == original.Size()
	}
	if !sameContentShape(current, original) {
		return false
	}
	// A signature also checks the scanned bytes. Generic moves can accept
	// a new hard link because the surviving name keeps the inode recoverable.
	return e.verifyWindow != nil || !requireVersion && fileLinkCount(current) > 1 || SameFileVersion(current, original)
}

// removeQuarantinedSourcePinned atomically captures the live directory entry
// into a private same-filesystem directory before checking and removing it.
// Validation and unlink therefore operate on one name that tenant writers
// cannot swap between syscalls.
func removeQuarantinedSourcePinned(source *safepath.Dir, pin *sitePin, path, qPath string, original os.FileInfo, requireVersion bool, evidence quarantineEvidence) error {
	scanned := evidence.scanned
	sourceName := filepath.Base(path)
	if err := pin.inPlace(path); err != nil {
		return fmt.Errorf("quarantine: %w; recovery copy retained at %s", err, qPath)
	}
	currentParent, err := safepath.OpenDirNoFollow(filepath.Dir(path))
	if err != nil {
		return refuseChangedFile(fmt.Errorf("quarantine: source parent changed before atomic capture %s; recovery copy retained at %s: %w", path, qPath, err))
	}
	sameParent, compareErr := source.SameFile(currentParent)
	_ = currentParent.Close()
	if compareErr != nil {
		return refuseChangedFile(fmt.Errorf("quarantine: source parent changed before atomic capture %s; recovery copy retained at %s: %v", path, qPath, compareErr))
	}
	if !sameParent {
		return refuseChangedFile(fmt.Errorf("quarantine: source parent changed before atomic capture %s; recovery copy retained at %s", path, qPath))
	}
	beforeCapture, err := source.Lstat(sourceName)
	if err != nil {
		if os.IsNotExist(err) {
			return evidence.acceptMissingSource(source, qPath)
		}
		return fmt.Errorf("quarantine: stat source before atomic capture %s; recovery copy retained at %s: %w", path, qPath, fileResponseSourceError(err))
	}
	if beforeCapture.Mode()&os.ModeSymlink != 0 || !sameFileIdentity(beforeCapture, original) {
		return refuseChangedFile(fmt.Errorf("quarantine: source at %s was replaced before atomic capture; the detected content is kept at %s and the replacement was left in place", path, qPath))
	}
	if !evidence.matchesSource(beforeCapture, original, requireVersion) {
		return discardUntrustworthyQuarantineCopy(qPath, errChangedSinceScan)
	}
	if leaseErr := requireQuarantineLease(evidence.leased); leaseErr != nil && scanned == "" {
		return discardUntrustworthyQuarantineCopy(qPath, fmt.Errorf("quarantine: stable content lease broke before atomic capture %s: %w", path, leaseErr))
	}

	stage, stageName, err := source.CreatePrivateTemp()
	if err != nil {
		return fmt.Errorf("quarantine: create private source capture for %s: %w", path, err)
	}
	keepStage := false
	defer func() {
		_ = stage.Close()
		if !keepStage {
			_ = source.RemoveDir(stageName)
		}
	}()

	const capturedName = "captured"
	if err := source.RenameTo(sourceName, stage, capturedName); err != nil {
		if os.IsNotExist(err) {
			return evidence.acceptMissingSource(source, qPath)
		}
		return fmt.Errorf("quarantine: capture source before unlink %s; recovery copy retained at %s: %w", path, qPath, fileResponseSourceError(err))
	}

	captured, statErr := stage.Lstat(capturedName)
	identityOK := statErr == nil && captured.Mode()&os.ModeSymlink == 0 && sameFileIdentity(captured, original)
	shapeOK := identityOK && (scanned != "" || sameContentShape(captured, original))
	if !shapeOK {
		cause := fmt.Errorf("quarantine: source at %s was replaced before atomic capture", path)
		if identityOK {
			cause = fmt.Errorf("quarantine: source changed before atomic capture %s", path)
		}
		if err := restoreCapturedSource(stage, capturedName, source, sourceName); err != nil {
			recovery, preserveErr := preserveDisplacedSource(stage, capturedName, qPath, path, captured)
			if preserveErr != nil {
				keepStage = true
				kept := fmt.Errorf("%w; displaced entry retained in private source directory %s after rollback failed: %v", cause, stageName, errors.Join(err, preserveErr))
				if errors.Is(err, os.ErrExist) && errors.Is(preserveErr, errFileResponseRefused) {
					return refuseChangedFile(kept)
				}
				return kept
			}
			if syncErr := source.Sync(); syncErr != nil {
				return fmt.Errorf("%w; displaced entry retained at %s but source directory sync failed: %v", cause, recovery, syncErr)
			}
			return refuseChangedFile(fmt.Errorf("%w; displaced entry retained at %s because the source name was recreated", cause, recovery))
		}
		if syncErr := errors.Join(stage.Sync(), source.Sync()); syncErr != nil {
			return fmt.Errorf("%w; restored source sync failed: %v", cause, syncErr)
		}
		if identityOK {
			return discardUntrustworthyQuarantineCopy(qPath, refuseChangedFile(cause))
		}
		return refuseChangedFile(fmt.Errorf("%w; the detected content is kept at %s and the replacement was restored", cause, qPath))
	}

	unlinkErr := quarantineBeforeCapturedUnlink(path)
	if unlinkErr == nil {
		unlinkErr = pin.inPlace(path)
	}
	if unlinkErr != nil {
		if rollbackErr := restoreCapturedSource(stage, capturedName, source, sourceName); rollbackErr != nil {
			keepStage = true
			return fmt.Errorf("quarantine: unlink source %s failed; captured source retained in private directory %s and recovery copy retained at %s: %w", path, stageName, qPath, errors.Join(unlinkErr, rollbackErr))
		}
		if syncErr := errors.Join(stage.Sync(), source.Sync()); syncErr != nil {
			return fmt.Errorf("quarantine: unlink source %s failed and restored source sync failed; recovery copy retained at %s: %w", path, qPath, errors.Join(unlinkErr, syncErr))
		}
		return fmt.Errorf("quarantine: unlink source %s; recovery copy retained at %s: %w", path, qPath, unlinkErr)
	}
	if err := evidence.proveCapturedSource(stage, capturedName, captured, qPath, pin, path); err != nil {
		cause := fmt.Errorf("quarantine: verify captured source before unlink %s: %w", path, err)
		refused := errors.Is(err, errFileResponseRefused)
		if rollbackErr := restoreCapturedSource(stage, capturedName, source, sourceName); rollbackErr != nil {
			keepStage = true
			kept := fmt.Errorf("%w; captured source retained in private directory %s and recovery copy retained at %s", cause, stageName, qPath)
			if refused && errors.Is(rollbackErr, os.ErrExist) {
				return fmt.Errorf("%w: %v", kept, rollbackErr)
			}
			return fmt.Errorf("%v: %w", kept, rollbackErr)
		}
		if syncErr := errors.Join(stage.Sync(), source.Sync()); syncErr != nil {
			return fmt.Errorf("%v; restored source sync failed and recovery copy retained at %s: %v", cause, qPath, syncErr)
		}
		if !refused {
			return errors.Join(cause, discardQuarantineCopy(qPath))
		}
		return discardUntrustworthyQuarantineCopy(qPath, cause)
	}
	if err := stage.Remove(capturedName); err != nil {
		keepStage = true
		return fmt.Errorf("quarantine: unlink captured source %s; private source retained in %s and recovery copy retained at %s: %w", path, stageName, qPath, err)
	}
	if err := stage.Sync(); err != nil {
		return fmt.Errorf("quarantine: source removal is not durable inside private capture; recovery copy retained at %s: %w", qPath, err)
	}
	if err := quarantineBeforeSourceSync(filepath.Dir(path)); err != nil {
		return fmt.Errorf("quarantine: source removal is not durable; recovery copy retained at %s, inspect original path %s before retrying: %w", qPath, path, err)
	}
	if err := source.Sync(); err != nil {
		return fmt.Errorf("quarantine: source removal is not durable; recovery copy retained at %s, inspect original path %s before retrying: %w", qPath, path, err)
	}
	if _, err := source.Lstat(sourceName); err == nil || !os.IsNotExist(err) {
		return &quarantineCompletedWarning{message: fmt.Sprintf("quarantine: removed the captured file at %s, but another entry now occupies that name; recovery copy retained at %s", path, qPath)}
	}
	return nil
}

// acceptMissingSource ends a move whose source name is gone after the copy.
func (e quarantineEvidence) acceptMissingSource(source *safepath.Dir, qPath string) error {
	if _, err := e.refreshRecord(qPath); err != nil {
		return fmt.Errorf("quarantine: source vanished; check recovery copy at %s: %w", qPath, err)
	}
	if err := e.checkRecovery(qPath); err != nil {
		return fmt.Errorf("quarantine: source vanished; check recovery copy at %s: %w", qPath, err)
	}
	if err := source.Sync(); err != nil {
		return fmt.Errorf("quarantine: source vanished but removal is not durable; recovery copy retained at %s: %w", qPath, err)
	}
	return nil
}

func verifyQuarantineCopy(qPath, scanned string, size int64, verifyContent func(*os.File) error) (os.FileInfo, error) {
	info, err := os.Lstat(qPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("quarantine copy is not a regular file")
	}
	if info.Size() != size {
		return nil, refuseFileResponse(errChangedSinceScan)
	}
	if scanned == "" && verifyContent == nil {
		return info, nil
	}
	saved, err := os.OpenFile(qPath, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0) // #nosec G304 -- CSM's own copy in its private quarantine directory.
	if err != nil {
		return nil, err
	}
	defer func() { _ = saved.Close() }()
	if scanned != "" {
		return info, requireScannedContent(saved, scanned)
	}
	return info, verifyContent(saved)
}

func (e *quarantineEvidence) refreshRecord(qPath string) (os.FileInfo, error) {
	info, err := e.fd.Stat()
	if err != nil {
		return nil, err
	}
	if e.metadata, err = refreshQuarantineRecord(qPath, e.recorded, info, e.metadata); err != nil {
		return nil, fmt.Errorf("update quarantine record: %w", err)
	}
	e.recorded = info
	return info, nil
}

func (e quarantineEvidence) checkRecovery(qPath string) error {
	current, err := os.Lstat(qPath)
	if err != nil {
		return err
	}
	if !SameFileVersion(e.saved, current) {
		return errors.New("quarantine copy changed")
	}
	return checkQuarantineRecord(qPath, e.metadata)
}

// proveCapturedSource checks the captured file against the verified copy.
func (e quarantineEvidence) proveCapturedSource(stage *safepath.Dir, name string, captured os.FileInfo, qPath string, pin *sitePin, path string) error {
	// Persist changed attributes before the last source read.
	for attempt := range 3 {
		// Attribute changes alone must not block removal. On the final
		// retry, a lease can distinguish those from a concurrent writer.
		if attempt == 2 && e.leased == nil && acquireQuarantineLease(e.fd) == nil {
			defer releaseQuarantineLease(e.fd)
			e.leased = e.fd
		}
		before, err := e.refreshRecord(qPath)
		if err != nil {
			return err
		}
		switch {
		case e.verifyWindow != nil:
			if !sameContentShape(before, captured) {
				return refuseFileResponse(errChangedSinceScan)
			}
			if err = e.verifyWindow(e.fd); err != nil {
				return err
			}
		case e.scanned == "":
			if err = validateCapturedQuarantineSource(stage, name, captured, e.leased); err != nil {
				return refuseFileResponse(err)
			}
			return e.checkRecovery(qPath)
		default:
			// The lease alone does not prove the content.
			if err = requireScannedContent(e.fd, e.scanned); err != nil {
				return err
			}
		}
		quarantineAfterCapturedRead()
		// The read can outlive a site change. Check the recovery record and
		// site before the final stat so writes during those checks count too.
		if err = e.checkRecovery(qPath); err != nil {
			return err
		}
		if err = pin.inPlace(path); err != nil {
			return err
		}
		after, err := e.fd.Stat()
		if err != nil {
			return err
		}
		if SameFileVersion(before, after) || attempt == 2 && e.leased != nil && requireQuarantineLease(e.leased) == nil {
			return nil
		}
	}
	return refuseFileResponse(errChangedSinceScan)
}

func validateCapturedQuarantineSource(stage *safepath.Dir, name string, captured os.FileInfo, leased *os.File) error {
	if leased != nil {
		return requireQuarantineLease(leased)
	}
	// Moving a name into a private directory does not revoke existing writers.
	// Compare against the post-rename stat because rename itself changes ctime.
	current, err := stage.Lstat(name)
	if err != nil {
		return err
	}
	if !SameFileVersion(current, captured) {
		return errors.New("source changed after atomic capture")
	}
	return nil
}

func openQuarantineSource(source *safepath.Dir, name string, sourceFD int) (*os.File, error) {
	if sourceFD < 0 {
		return source.OpenFile(name, os.O_RDONLY, 0)
	}
	return dupFile(sourceFD, name)
}

func acquireQuarantineLease(file *os.File) error {
	_, err := unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_WRLCK)
	return err
}

func requireQuarantineLease(file *os.File) error {
	if file == nil {
		return nil
	}
	lease, err := unix.FcntlInt(file.Fd(), unix.F_GETLEASE, 0)
	if err != nil {
		return err
	}
	if lease != unix.F_WRLCK {
		return errors.New("exclusive lease is no longer held")
	}
	return nil
}

func releaseQuarantineLease(file *os.File) {
	_, _ = unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_UNLCK)
}

func restoreCapturedSource(stage *safepath.Dir, capturedName string, source *safepath.Dir, sourceName string) error {
	return stage.RenameTo(capturedName, source, sourceName)
}

func preserveDisplacedSource(stage *safepath.Dir, capturedName, qPath, path string, info os.FileInfo) (string, error) {
	if info == nil || !info.Mode().IsRegular() {
		return "", refuseFileResponse(errors.New("displaced entry is not a regular file"))
	}
	file, err := stage.OpenFile(capturedName, os.O_RDONLY, 0)
	if err != nil {
		return "", fileResponseSourceError(err)
	}
	defer file.Close()
	meta := quarantineMetadata(path, info, "Source replacement preserved during quarantine race")
	// The replaced file's record names the site both came from. If it cannot
	// be read, the replacement is still kept, and its restore gets no site.
	var replaced QuarantineMeta
	if data, readErr := os.ReadFile(qPath + ".meta"); readErr == nil && json.Unmarshal(data, &replaced) == nil { // #nosec G304 -- CSM's own record in its private quarantine directory.
		meta.Site = replaced.Site
	}
	metadata, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return "", err
	}
	recovery := newQuarantinePath(filepath.Dir(qPath), path+".displaced")
	if err := copyQuarantineFileByFD(file, recovery, metadata, info.Size()); err != nil {
		return "", err
	}
	if err := validateCapturedQuarantineSource(stage, capturedName, info, nil); err != nil {
		return "", discardUntrustworthyQuarantineCopy(recovery, err)
	}
	if err := stage.Remove(capturedName); err != nil {
		return recovery, err
	}
	if err := stage.Sync(); err != nil {
		return recovery, err
	}
	return recovery, nil
}

// fileLinkCount returns the inode's link count, or 1 when the stat carries
// no platform data.
func fileLinkCount(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink) // #nosec G115 -- link count, never negative.
	}
	return 1
}
