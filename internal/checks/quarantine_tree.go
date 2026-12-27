package checks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/quarantinefs"
	"github.com/pidginhost/csm/internal/safepath"
)

// A move between mounts copies every file while an operator waits. Vars so
// tests can lower them.
var (
	quarantineTreeMaxEntries       = 100_000
	quarantineTreeMaxBytes   int64 = 10 << 30
)

var syncQuarantineCopy = (*safepath.Dir).SyncTree

// quarantineTreeCopied runs after the first copy, while the source is live.
var quarantineTreeCopied = func(string) {}

// quarantineTreeCaptured runs once the source is in a private directory.
var quarantineTreeCaptured = func(string) {}

// copyQuarantineDirectory is the directory move for a quarantine on another
// mount. It copies the live tree, takes the name away from the account in one
// rename, copies what changed until then, and deletes only what has a copy.
// Until that deletion every failure puts the original back.
func copyQuarantineDirectory(source, quarantine *safepath.Dir, path, qPath string, info os.FileInfo, metadata []byte, inPlace func() error) (err error) {
	sourceName, name := filepath.Base(path), filepath.Base(qPath)
	tree := safepath.TreeCopy{MaxEntries: quarantineTreeMaxEntries, MaxBytes: quarantineTreeMaxBytes}
	size, err := tree.Measure(source, sourceName)
	if err != nil {
		return refuseUnmovableTree(err)
	}
	if free, freeErr := quarantineFreeSpace(filepath.Dir(qPath)); freeErr == nil && uint64(size) > free { // #nosec G115 -- a sum of block counts.
		return fmt.Errorf("not enough free space to quarantine the directory: it has %d MiB, and %s has %d MiB free. Nothing was moved", size>>20, filepath.Dir(qPath), free>>20)
	}

	// The API discovers entries by their sidecars. Keep both names private
	// until the last copy is durable and publish without replacing evidence.
	pending, pendingName, err := quarantine.CreatePrivateTemp()
	if err != nil {
		return fmt.Errorf("staging the quarantine copy: %w", err)
	}
	pendingPath := filepath.Join(filepath.Dir(qPath), pendingName, name)
	copyPath := pendingPath
	keepCopy := false
	defer func() {
		if !keepCopy {
			if copyPath == qPath {
				err = errors.Join(err, quarantine.RemoveAll(name))
			}
			err = errors.Join(err, discardQuarantineTree(pending, name, pendingPath))
		}
		_ = pending.Close()
		if !keepCopy || copyPath == qPath {
			if cleanupErr := quarantine.RemoveDir(pendingName); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("removing quarantine staging directory: %w", cleanupErr))
			}
		}
	}()
	if err = tree.Copy(source, sourceName, pending, name); err != nil {
		return refuseUnmovableTree(err)
	}
	if err = quarantinefs.WriteExclusive(pendingPath+".meta", bytes.NewReader(metadata), 0600); err != nil {
		return fmt.Errorf("writing quarantine directory metadata: %w", err)
	}
	quarantineTreeCopied(path)

	if inPlace != nil {
		if err = inPlace(); err != nil {
			return err
		}
	}
	stage, stageName, err := source.CreatePrivateTemp()
	if err != nil {
		return fmt.Errorf("creating a private directory next to %s: %w", path, err)
	}
	stagePath := filepath.Join(filepath.Dir(path), stageName)
	keepStage := false
	defer func() {
		_ = stage.Close()
		if !keepStage {
			_ = source.RemoveDir(stageName)
		}
	}()
	if err = renameQuarantineDirectory(source, sourceName, stage, safepath.StagedTree); err != nil {
		return fmt.Errorf("moving quarantine directory: %w", fileResponseSourceError(err))
	}
	putBack := func(cause error) error {
		if backErr := stage.RenameTo(safepath.StagedTree, source, sourceName); backErr != nil {
			keepStage, keepCopy = true, true
			return fmt.Errorf("%w; the directory is retained in %s and a copy of the checked one at %s: %w", cause, stagePath, copyPath, backErr)
		}
		if syncErr := errors.Join(stage.Sync(), source.Sync()); syncErr != nil {
			return fmt.Errorf("%w; the original name is back but its sync failed: %w", cause, syncErr)
		}
		return cause
	}
	captured, statErr := stage.Stat(safepath.StagedTree)
	if statErr != nil || !os.SameFile(captured, info) {
		return putBack(refuseChangedFile(errors.New("quarantine directory changed during capture; original name restored")))
	}
	if inPlace != nil {
		if err = inPlace(); err != nil {
			return putBack(fmt.Errorf("%w. Restored the original name in the checked directory", err))
		}
	}
	quarantineTreeCaptured(filepath.Join(stagePath, safepath.StagedTree))

	// No path of the account leads here now. A process that already had the
	// tree open can still write; what it changes after this copy stays.
	if err = tree.Copy(stage, safepath.StagedTree, pending, name); err != nil {
		return putBack(refuseUnmovableTree(err))
	}
	metadata, err = refreshQuarantineRecord(pendingPath, info, captured, metadata)
	if err != nil {
		return putBack(err)
	}
	if err = recordQuarantineLoss(pendingPath, metadata, tree.NotKept()); err != nil {
		return putBack(err)
	}
	if err = syncQuarantineCopy(pending, name); err != nil {
		return putBack(fmt.Errorf("syncing the quarantine copy: %w", err))
	}
	if err = pending.RenameTo(name, quarantine, name); err != nil {
		return putBack(fmt.Errorf("publishing quarantine directory: %w", err))
	}
	copyPath = qPath
	if err = syncQuarantineDirectory(quarantine); err != nil {
		return putBack(fmt.Errorf("syncing the quarantine directory: %w", err))
	}
	// The name must be gone for good before the first file is deleted.
	if err = errors.Join(stage.Sync(), syncQuarantineDirectory(source)); err != nil {
		return putBack(fmt.Errorf("syncing the original location: %w", err))
	}

	if err = pending.RenameTo(name+".meta", quarantine, name+".meta"); err != nil {
		return putBack(fmt.Errorf("publishing quarantine record: %w", err))
	}
	keepCopy = true
	if err = quarantine.Sync(); err != nil {
		return putBack(fmt.Errorf("syncing the quarantine record at %s: %w", qPath, err))
	}
	left, removeErr := tree.Remove(stage, safepath.StagedTree)
	if left > 0 {
		keepStage = true
		message := fmt.Sprintf("directory quarantined at %s, but %d entries changed during the move, could not be read or are too large for the quarantine. They are offline in %s. Review them there", qPath, left, stagePath)
		if removeErr != nil {
			message += ": " + removeErr.Error()
		}
		return &quarantineCompletedWarning{message: message, keepOpen: true}
	}
	if err = source.RemoveDir(stageName); err == nil || errors.Is(err, os.ErrNotExist) {
		err = source.Sync()
	}
	if err != nil {
		return &quarantineCompletedWarning{message: fmt.Sprintf("directory quarantined at %s, but %s could not be cleaned up: %v", qPath, stagePath, err)}
	}
	warning := quarantineTreeWarning(tree.OutsideLinks(), tree.NotKept())
	if _, statErr := source.Lstat(sourceName); !errors.Is(statErr, os.ErrNotExist) {
		message := fmt.Sprintf("directory quarantined at %s, but cannot confirm removal of %s. Check the original path", qPath, path)
		if warning != nil {
			message += ". Warning: " + warning.Error()
		}
		return &quarantineCompletedWarning{message: message, keepOpen: true}
	}
	return warning
}

func quarantineTreeWarning(links int, notKept string) error {
	var message string
	if links > 0 {
		message = fmt.Sprintf("%d files of the directory have other hard links that remain reachable elsewhere", links)
	}
	if notKept != "" {
		if message != "" {
			message += "; "
		}
		message += "not kept: " + notKept
	}
	if message == "" {
		return nil
	}
	return &quarantineCompletedWarning{message: message}
}

func refuseUnmovableTree(err error) error {
	if errors.Is(err, safepath.ErrTreeLimit) || errors.Is(err, safepath.ErrTreeMount) {
		return refuseFileResponse(fmt.Errorf("%w. Nothing was moved. Move or remove the directory by hand", err))
	}
	return fmt.Errorf("copying quarantine directory: %w", fileResponseSourceError(err))
}

// recordQuarantineLoss keeps what the copy lacks for whoever restores it.
func recordQuarantineLoss(qPath string, metadata []byte, notKept string) error {
	if notKept == "" {
		return nil
	}
	if err := checkQuarantineRecord(qPath, metadata); err != nil {
		return err
	}
	var meta QuarantineMeta
	if err := json.Unmarshal(metadata, &meta); err != nil {
		return err
	}
	meta.NotKept = notKept
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return atomicio.AtomicWrite(qPath+".meta", 0600, data)
}

func discardQuarantineTree(quarantine *safepath.Dir, name, qPath string) error {
	err := quarantine.RemoveAll(name)
	if err == nil {
		if err = os.Remove(qPath + ".meta"); errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	}
	if err != nil {
		return fmt.Errorf("discarding the incomplete quarantine copy at %s: %w", qPath, err)
	}
	return nil
}
