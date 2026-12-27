package webui

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/quarantinefs"
	"github.com/pidginhost/csm/internal/safepath"
)

// apiQuarantineRestore restores a quarantined file to its original location.
// POST /api/v1/quarantine-restore  body: {"id": "filename"}
// forgetRemovedFile lets restore tests observe the ledger update.
var forgetRemovedFile = checks.ForgetRemovedFile

func (s *Server) apiQuarantineRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSONBodyLimited(w, r, 16*1024, &req); err != nil || req.ID == "" {
		writeJSONError(w, "ID is required", http.StatusBadRequest)
		return
	}

	entry, err := resolveQuarantineEntry(req.ID)
	if err != nil {
		writeJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.resumeQuarantinedSpoolMessage(w, r, entry) {
		return
	}
	if !quarantineEntryDeletable(entry) {
		writeJSONError(w, "Quarantine entry not found", http.StatusNotFound)
		return
	}

	metaData, err := checks.ReadAccountFile(entry.MetaPath)
	if err != nil {
		writeJSONError(w, "Quarantine entry not found", http.StatusNotFound)
		return
	}

	var meta checks.QuarantineMeta
	if unmarshalErr := json.Unmarshal(metaData, &meta); unmarshalErr != nil {
		writeJSONError(w, "Invalid metadata", http.StatusInternalServerError)
		return
	}

	if meta.SpoolDir != "" {
		s.restoreQuarantinedSpoolMessage(w, r, entry, meta)
		return
	}

	roots, rootErr := quarantineRootsForConfig(s.cfg)
	restorePath, err := validateQuarantineRestorePath(meta.OriginalPath, roots)
	// A found site checks the recorded destination exactly as saved.
	outside := err
	inSite := errors.Is(err, errOutsideRestoreRoots) && meta.RestoreAction == "" &&
		filepath.Clean(meta.OriginalPath) == meta.OriginalPath
	if inSite {
		restorePath, err = meta.OriginalPath, nil
	}
	if err != nil {
		writeJSONError(w, errors.Join(err, rootErr).Error(), http.StatusBadRequest)
		return
	}
	if quarantineRestoreAfterValidateForTest != nil {
		quarantineRestoreAfterValidateForTest(restorePath)
	}
	var target *safepath.Target
	if inSite {
		site := checks.SiteTarget{Actions: checks.NewSiteActions(r.Context(), s.liveCfg()), Binding: meta.Site}
		target, err = site.OpenRestoreTarget(restorePath, outside)
	} else {
		target, err = openQuarantineRestoreTarget(restorePath, roots, meta.RestoreAction == "")
	}
	if errors.Is(err, errOutsideRestoreRoots) {
		writeJSONError(w, errors.Join(err, rootErr).Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		writeJSONError(w, fmt.Sprintf("Cannot open restore destination: %v", err), http.StatusConflict)
		return
	}
	defer target.Close()

	// Check if quarantined item is a directory or file
	quarInfo, err := os.Lstat(entry.ItemPath)
	if err != nil {
		writeJSONError(w, fmt.Sprintf("Cannot stat quarantined file: %v", err), http.StatusInternalServerError)
		return
	}
	if quarInfo.Mode()&os.ModeSymlink != 0 {
		writeJSONError(w, "Cannot restore symlink quarantine entry", http.StatusInternalServerError)
		return
	}

	// Parse original mode from metadata (format: "-rw-r--r--" or "drwxr-xr-x")
	restoredMode := os.FileMode(0644)
	if meta.Mode != "" && len(meta.Mode) >= 10 {
		restoredMode = parseModeString(meta.Mode)
	}

	// Before the write: the restore must not read as the removed file
	// coming back.
	forgetRemovedFile(restorePath)

	if meta.RestoreAction != "" {
		if filepath.Clean(filepath.Dir(entry.ItemPath)) != filepath.Join(quarantineDir, "pre_clean") {
			writeJSONError(w, "Virtual-patch backups must come from pre_clean", http.StatusBadRequest)
			return
		}
		if quarInfo.IsDir() {
			writeJSONError(w, "Invalid virtual-patch backup", http.StatusInternalServerError)
			return
		}
		if err := checks.RestoreVirtualPatchBackup(entry.ItemPath, target, meta); err != nil {
			if errors.Is(err, checks.ErrVirtualPatchRestoreConflict) {
				writeJSONError(w, err.Error(), http.StatusConflict)
				return
			}
			writeJSONError(w, fmt.Sprintf("Cannot restore virtual-patch backup: %v", err), http.StatusInternalServerError)
			return
		}
		if err := removeRestoredQuarantineEvidence(entry.ItemPath, entry.MetaPath); err != nil {
			writeJSONError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.auditLog(r, "restore", restorePath, "virtual-patch restore")
		writeOK(w, map[string]interface{}{
			"path":    restorePath,
			"warning": "Virtual-patch reverted. Re-scan recommended.",
		})
		return
	}

	if err := target.Check(); err != nil {
		writeJSONError(w, err.Error(), http.StatusConflict)
		return
	}

	result := map[string]interface{}{
		"path":    restorePath,
		"warning": "File restored to original location. Re-scan recommended.",
	}
	if quarInfo.IsDir() {
		// Copying a large directory can outlast the server's WriteTimeout.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(longRequestTimeout))
		notKept, err := restoreQuarantineDirectory(entry.ItemPath, target, restoredMode, meta)
		if err != nil {
			writeJSONError(w, fmt.Sprintf("Cannot restore directory: %v", err), http.StatusConflict)
			return
		}
		if notKept != "" {
			result["not_kept"] = notKept
		}
	} else {
		if err := restoreQuarantineFile(entry.ItemPath, restorePath, target, restoredMode, meta); err != nil {
			writeRestoreError(w, err)
			return
		}
	}

	if err := removeRestoredQuarantineEvidence(entry.ItemPath, entry.MetaPath); err != nil {
		writeJSONError(w, err.Error(), http.StatusInternalServerError)
		return
	}

	s.auditLog(r, "restore", restorePath, "quarantine restore")
	writeOK(w, result)
}

// restoreStatusError carries the HTTP status a restore failure answers with.
type restoreStatusError struct {
	status int
	msg    string
}

func (e restoreStatusError) Error() string { return e.msg }

func restoreFailed(status int, format string, args ...any) error {
	return restoreStatusError{status: status, msg: fmt.Sprintf(format, args...)}
}

func writeRestoreError(w http.ResponseWriter, err error) {
	var statusErr restoreStatusError
	if errors.As(err, &statusErr) {
		writeJSONError(w, statusErr.msg, statusErr.status)
		return
	}
	writeJSONError(w, err.Error(), http.StatusInternalServerError)
}

// restoreQuarantineFile copies a quarantined regular file to target with
// its recorded owner, mode and modification time. The destination must not
// exist; on failure nothing is left at target and the quarantine copy stays.
func restoreQuarantineFile(itemPath, restorePath string, target *safepath.Target, restoredMode os.FileMode, meta checks.QuarantineMeta) error {
	// #nosec G304 -- itemPath comes from resolveQuarantineEntry under the operator-owned quarantine directory.
	src, readErr := os.Open(itemPath)
	if readErr != nil {
		return restoreFailed(http.StatusInternalServerError, "Cannot read quarantined file: %v", readErr)
	}
	defer src.Close()
	// Allocate cleanup space before creating the destination. A copy may
	// fail because the filesystem is full, when mkdir can fail as well.
	stage, stageName, stageErr := target.Parent.CreatePrivateTemp()
	if stageErr != nil {
		return restoreFailed(http.StatusInternalServerError, "Cannot stage restored file: %v", stageErr)
	}
	defer func() {
		_ = stage.Close()
		_ = target.Parent.RemoveDir(stageName)
	}()
	const stagedName = "restore"
	dst, createErr := stage.OpenFile(stagedName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if createErr != nil {
		return restoreFailed(http.StatusInternalServerError, "Cannot create restored file: %v", createErr)
	}
	// Even a failed first stat can be cleaned safely inside this private
	// directory; no tenant can substitute a different file under its name.
	defer func() { _ = stage.Remove(stagedName) }()
	defer dst.Close()
	createdInfo, statErr := statQuarantineCreatedFile(dst)
	if statErr != nil {
		return restoreFailed(http.StatusInternalServerError, "Cannot stat restored file: %v", statErr)
	}
	// Keep the inode pinned after dst.Close, preventing inode reuse from
	// making a foreign file pass cleanup's identity check.
	guard, guardErr := stage.OpenFile(stagedName, os.O_RDONLY, 0)
	if guardErr != nil {
		return restoreFailed(http.StatusInternalServerError, "Cannot pin restored file; quarantine retained")
	}
	defer guard.Close()
	if err := target.Check(); err != nil {
		return restoreFailed(http.StatusConflict, "Cannot restore - destination changed during restore")
	}
	if err := stage.RenameTo(stagedName, target.Parent, target.Name); err != nil {
		return restoreFailed(http.StatusConflict, "Cannot restore - file already exists at original path: %v", err)
	}
	keepDestination := false
	defer func() {
		if !keepDestination {
			if err := discardQuarantineRestore(target, createdInfo, stage, stageName, nil); err != nil {
				log.Printf("webui: restore cleanup failed: %v", err)
			}
		}
	}()
	if quarantineRestoreAfterCreateForTest != nil {
		quarantineRestoreAfterCreateForTest(restorePath)
	}
	if _, err := ensureOpenFileStillAtTarget(dst, target); err != nil {
		_ = src.Close()
		return restoreFailed(http.StatusConflict, "Cannot restore - destination changed during restore")
	}
	_, copyErr := io.Copy(dst, src)
	if closeErr := src.Close(); copyErr == nil && closeErr != nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		return restoreFailed(http.StatusInternalServerError, "Cannot write restored file: %v", copyErr)
	}
	if quarantineRestoreBeforeFinalizeForTest != nil {
		quarantineRestoreBeforeFinalizeForTest(restorePath)
	}
	if _, err := ensureOpenFileStillAtTarget(dst, target); err != nil {
		return restoreFailed(http.StatusConflict, "Cannot restore - destination changed during restore")
	}
	if err := dst.Chown(meta.Owner, meta.Group); err != nil {
		return restoreFailed(http.StatusInternalServerError, "Cannot restore file ownership; quarantine retained: %v", err)
	}
	if err := dst.Chmod(restoredMode); err != nil {
		return restoreFailed(http.StatusInternalServerError, "Cannot restore file mode: %v", err)
	}
	if !meta.OriginalModTime.IsZero() {
		if err := restoreQuarantineModTime(dst, meta.OriginalModTime); err != nil {
			return restoreFailed(http.StatusInternalServerError, "Cannot restore modification time; quarantine retained: %v", err)
		}
	}
	restoredInfo, err := ensureOpenFileStillAtTarget(dst, target)
	if err != nil {
		return restoreFailed(http.StatusConflict, "Cannot restore - destination changed during restore")
	}
	if err := syncQuarantineRestoredFile(dst); err != nil {
		return restoreFailed(http.StatusInternalServerError, "Restored file could not be synced; quarantine retained: %v", err)
	}
	if err := dst.Close(); err != nil {
		return restoreFailed(http.StatusInternalServerError, "Cannot write restored file: %v", err)
	}
	if err := ensureTargetStillNamesInfo(target, restoredInfo); err != nil {
		return restoreFailed(http.StatusConflict, "Cannot restore - destination changed during restore")
	}
	if err := syncQuarantineRestoredParent(target.Parent); err != nil {
		return restoreFailed(http.StatusInternalServerError, "Restored directory could not be synced; quarantine retained: %v", err)
	}
	if err := ensureTargetStillNamesInfo(target, restoredInfo); err != nil {
		return restoreFailed(http.StatusConflict, "Cannot restore - destination changed during restore")
	}
	keepDestination = true
	return nil
}

// quarantineRestoreAfterCreateForTest lets race tests replace the path
// after O_EXCL creation; nil in production.
var quarantineRestoreAfterCreateForTest func(string)

var quarantineRestoreAfterValidateForTest func(string)

var quarantineRestoreBeforeFinalizeForTest func(string)

var quarantineRestoreBeforeDiscardForTest func()

var syncQuarantineRestoredFile = (*os.File).Sync
var statQuarantineCreatedFile = (*os.File).Stat
var syncQuarantineRestoredParent = (*safepath.Dir).Sync
var syncRestoredCopy = (*safepath.Dir).SyncTree
var removeRestoredQuarantineEvidence = quarantinefs.RemoveEvidence
var restoreQuarantineModTime = safepath.SetModTime
var chmodRestoredDirectory = (*os.File).Chmod

// Isolate the name before testing its inode: checking and then unlinking in
// a tenant-writable parent would allow a replacement between those operations.
// Cleanup uses the pinned parent even if its original pathname was renamed.
func discardQuarantineRestore(target *safepath.Target, want os.FileInfo, stage *safepath.Dir, stageName string, tree *safepath.TreeCopy) error {
	if quarantineRestoreBeforeDiscardForTest != nil {
		quarantineRestoreBeforeDiscardForTest()
	}
	const name = "discard"
	if err := target.Parent.RenameTo(target.Name, stage, name); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	got, statErr := stage.Stat(name)
	if statErr != nil || !os.SameFile(want, got) {
		if err := stage.RenameTo(name, target.Parent, target.Name); err != nil {
			return fmt.Errorf("destination changed; displaced entry retained in %s: %w", stageName, err)
		}
		return nil
	}
	if tree != nil {
		if left, err := tree.Remove(stage, name); left > 0 || err != nil {
			return errors.Join(fmt.Errorf("restore changed during rollback, %d entries retained in %s/%s", left, stageName, name), err, target.Parent.Sync())
		}
	} else if err := stage.Remove(name); err != nil {
		return err
	}
	return target.Parent.Sync()
}

func ensureOpenFileStillAtTarget(f *os.File, target *safepath.Target) (os.FileInfo, error) {
	fileInfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("cannot stat restored file handle: %w", err)
	}
	if err := ensureTargetStillNamesInfo(target, fileInfo); err != nil {
		return nil, err
	}
	return fileInfo, nil
}

func ensureTargetStillNamesInfo(target *safepath.Target, fileInfo os.FileInfo) error {
	if err := target.Check(); err != nil {
		return err
	}
	pathInfo, err := target.Parent.Stat(target.Name)
	if err != nil {
		return fmt.Errorf("cannot stat restored file path: %w", err)
	}
	if !os.SameFile(fileInfo, pathInfo) {
		return fmt.Errorf("restore destination changed during restore")
	}
	return nil
}

func openQuarantineRestoreTarget(path string, roots []string, createParents bool) (*safepath.Target, error) {
	var root string
	for _, base := range roots {
		if isPathUnder(path, base) && len(base) > len(root) {
			root = base
		}
	}
	if root == "" {
		return nil, fmt.Errorf("restore path is outside the allowed restore roots")
	}
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return nil, err
	}
	return safepath.OpenTarget(root, relative, createParents)
}

func appendRestoreLoss(previous, current string) string {
	if previous == "" {
		return current
	}
	if current == "" {
		return previous
	}
	return previous + ", " + current
}

func restoreQuarantineDirectory(path string, target *safepath.Target, mode os.FileMode, meta checks.QuarantineMeta) (string, error) {
	// Quarantine is daemon-owned. Both sides of the rename still use pinned
	// parents so destination swaps cannot redirect the transaction.
	source, err := safepath.OpenDir(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer func() { _ = source.Close() }()
	name := filepath.Base(path)
	dir, err := source.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("quarantine entry is no longer a directory")
	}
	// The service sees both directories as separate mounts.
	sameMount := source.SameMount(target.Parent)
	if sameMount {
		if err := quarantinefs.SyncTree(path, info); err != nil {
			return "", err
		}
	}
	if err := dir.Chown(meta.Owner, meta.Group); err != nil {
		return "", err
	}
	special := mode & (os.ModeSetuid | os.ModeSetgid)
	modeErr := chmodRestoredDirectory(dir, mode)
	if special != 0 && errors.Is(modeErr, os.ErrPermission) {
		// The service sandbox refuses these two bits.
		meta.NotKept = appendRestoreLoss(meta.NotKept, "setuid or setgid permission on the directory")
		modeErr = chmodRestoredDirectory(dir, mode&^special)
	}
	if modeErr != nil {
		return "", modeErr
	}
	if !meta.OriginalModTime.IsZero() {
		if err := restoreQuarantineModTime(dir, meta.OriginalModTime); err != nil {
			return "", err
		}
	}
	if err := syncQuarantineRestoredFile(dir); err != nil {
		return "", err
	}
	if err := dir.Close(); err != nil {
		return "", err
	}
	if err := target.Check(); err != nil {
		return "", err
	}
	var moveErr error = unix.EXDEV
	if sameMount {
		moveErr = source.RenameTo(name, target.Parent, target.Name)
	}
	// Overlay filesystems and project quotas refuse a rename within a mount.
	if errors.Is(moveErr, unix.EXDEV) {
		return copyRestoredDirectory(source, name, target, meta)
	}
	if moveErr != nil {
		return "", moveErr
	}
	if quarantineRestoreAfterDirectoryMoveForTest != nil {
		quarantineRestoreAfterDirectoryMoveForTest()
	}
	rollback := func(cause error) error {
		if rollbackErr := rollbackQuarantineDirectory(source, name, target, info); rollbackErr != nil {
			return fmt.Errorf("%w; restoring quarantine entry failed: %v", cause, rollbackErr)
		}
		if target.CheckRoot != nil {
			if syncErr := errors.Join(source.Sync(), target.Parent.Sync()); syncErr != nil {
				return fmt.Errorf("%w; quarantine entry restored but rollback sync failed: %v", cause, syncErr)
			}
		}
		return cause
	}
	if err := ensureTargetStillNamesInfo(target, info); err != nil {
		return "", rollback(err)
	}
	if err := syncQuarantineRestoredParent(target.Parent); err != nil {
		return "", fmt.Errorf("directory moved to restore destination but sync failed; quarantine metadata retained: %w", err)
	}
	if err := source.Sync(); err != nil {
		return "", fmt.Errorf("directory restored but quarantine removal is not durable; metadata retained: %w", err)
	}
	// A site can change during either sync. A refusal at this point must
	// leave the directory with its quarantine record just like an early one.
	finalErr := ensureTargetStillNamesInfo(target, info)
	if finalErr != nil && target.CheckRoot != nil {
		return "", rollback(finalErr)
	}
	return meta.NotKept, finalErr
}

// copyRestoredDirectory restores a directory to another mount. The account
// cannot reach the copy until it is complete, and the quarantine keeps its own
// until the restored one is on disk.
func copyRestoredDirectory(source *safepath.Dir, name string, target *safepath.Target, meta checks.QuarantineMeta) (notKept string, err error) {
	stage, stageName, err := target.Parent.CreatePrivateTemp()
	if err != nil {
		return "", err
	}
	defer func() {
		if removeErr := stage.RemoveAll(safepath.StagedTree); removeErr != nil {
			err = errors.Join(err, fmt.Errorf("incomplete copy retained in %s: %w", stageName, removeErr))
		}
		_ = stage.Close()
		_ = target.Parent.RemoveDir(stageName)
	}()
	// The entry passed the limits when it was taken, or was moved whole.
	var tree safepath.TreeCopy
	if err = tree.Copy(source, name, stage, safepath.StagedTree); err != nil {
		return "", err
	}
	if left := tree.Missed(); left > 0 {
		return "", fmt.Errorf("%d quarantined entries could not be read or are too large for the destination", left)
	}
	if err = syncRestoredCopy(stage, safepath.StagedTree); err != nil {
		return "", fmt.Errorf("syncing the restored directory: %w", err)
	}
	rollback, err := stage.TrackTree(safepath.StagedTree)
	if err != nil {
		return "", err
	}
	copied, err := stage.Stat(safepath.StagedTree)
	if err != nil {
		return "", err
	}
	if err = target.Check(); err != nil {
		return "", err
	}
	if err = stage.RenameTo(safepath.StagedTree, target.Parent, target.Name); err != nil {
		return "", err
	}
	if quarantineRestoreAfterDirectoryMoveForTest != nil {
		quarantineRestoreAfterDirectoryMoveForTest()
	}
	err = ensureTargetStillNamesInfo(target, copied)
	if err == nil {
		err = syncQuarantineRestoredParent(target.Parent)
	}
	// A site can change during the sync.
	if err == nil {
		err = ensureTargetStillNamesInfo(target, copied)
	}
	if err != nil {
		return "", errors.Join(err, discardQuarantineRestore(target, copied, stage, stageName, rollback))
	}
	// A directory originally moved by rename can still have open writers.
	// Retain anything that arrived or changed while restoring the copy.
	if left, removeErr := tree.Remove(source, name); left > 0 || removeErr != nil {
		return "", errors.Join(fmt.Errorf("directory restored, but %d quarantine entries remain, metadata retained", left), removeErr)
	}
	return appendRestoreLoss(meta.NotKept, tree.NotKept()), nil
}

var quarantineRestoreAfterDirectoryMoveForTest func()

// Rollback must identify the isolated inode, not a name a tenant can replace
// between validation and rename. Foreign entries go back without overwriting.
func rollbackQuarantineDirectory(source *safepath.Dir, name string, target *safepath.Target, want os.FileInfo) error {
	stage, stageName, err := source.CreatePrivateTemp()
	if err != nil {
		return err
	}
	defer func() {
		_ = stage.Close()
		_ = source.RemoveDir(stageName)
	}()
	const displaced = "displaced"
	if err := target.Parent.RenameTo(target.Name, stage, displaced); err != nil {
		return err
	}
	got, statErr := stage.Stat(displaced)
	if statErr != nil || !os.SameFile(want, got) {
		if err := stage.RenameTo(displaced, target.Parent, target.Name); err != nil {
			return fmt.Errorf("destination changed; displaced entry retained in %s: %w", stageName, err)
		}
		return fmt.Errorf("destination changed; quarantine directory was moved by another writer")
	}
	if err := stage.RenameTo(displaced, source, name); err != nil {
		return fmt.Errorf("quarantine directory retained in %s: %w", stageName, err)
	}
	return nil
}
