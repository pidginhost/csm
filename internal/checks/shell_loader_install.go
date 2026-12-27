package checks

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/pidginhost/csm/internal/safepath"
)

type pinnedReplacement struct {
	target            *cleanTarget
	root              string
	original, cleaned []byte
}

var exchangeLoaderFile = (*safepath.Dir).ExchangeTo

// Stage outside the tenant's writable directory. In the cron spool the
// only visible staging entry is a hidden, private directory. Keep both
// sides of the exchange until we know which live entry it displaced.
func (c *loaderCleanup) install() error {
	root, err := safepath.OpenDirNoFollow(c.root)
	if err != nil {
		return fileResponseSourceError(err)
	}
	defer func() { _ = root.Close() }()
	info, err := root.Info()
	if err != nil {
		return err
	}
	uid, _, err := ownerFromInfo(info)
	if err != nil {
		return err
	}
	if uid != os.Geteuid() || info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0 {
		return refuseFileResponse(errors.New("staging parent is not protected"))
	}
	return c.installIn(root)
}

// An exchange captures the exact entry displaced by the rename. Keep it
// private until its identity and contents match the durable backup.
func (c *pinnedReplacement) installIn(root *safepath.Dir) error {
	t := c.target
	stage, name, err := root.CreatePrivateTemp()
	if err != nil {
		return err
	}
	defer func() { _ = stage.Close() }()
	// RemoveDir only succeeds when all recovery entries have been handled.
	defer func() { _ = root.RemoveDir(name) }()
	const staged = "replacement"
	displaced := false
	defer func() {
		if !displaced {
			_ = stage.Remove(staged)
		}
	}()
	prepared, err := c.stageReplacement(stage, staged)
	if err != nil {
		return err
	}

	if t.pin != nil {
		cleanAfterTempCreated(filepath.Join(c.root, name, staged))
	}
	if err = t.pin.inPlace(t.Path); err != nil {
		return err
	}
	parent, err := safepath.OpenDirNoFollow(filepath.Dir(t.Path))
	if err != nil {
		return fileResponseSourceError(err)
	}
	same, err := parent.SameFile(t.Dir)
	_ = parent.Close()
	if err != nil {
		return err
	}
	if !same {
		return refuseFileResponse(errors.New("parent changed before cleaning"))
	}
	current, err := t.Dir.Stat(t.Name)
	if err != nil {
		return fileResponseSourceError(err)
	}
	if !sameCleanFileState(current, t.Info) {
		return refuseFileResponse(errors.New("file changed before cleaning"))
	}
	// A hard link changes ctime. Pinned cleaners can compare the backed-up
	// bytes now and again on the displaced inode after exchange.
	if fileResponseIdentity(current) != fileResponseIdentity(t.Info) && (t.pin == nil || !c.snapshotMatches(t.Dir, t.Name, t.Info, c.original)) {
		return refuseFileResponse(errors.New("file changed before cleaning"))
	}
	if err = exchangeLoaderFile(stage, staged, t.Dir, t.Name); err != nil {
		if errors.Is(err, syscall.EXDEV) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOSYS) {
			return refuseFileResponse(fmt.Errorf("filesystem cannot exchange the file safely: %w", err))
		}
		return fileResponseSourceError(err)
	}
	displaced = true
	// Rename updates ctime. Compare the captured inode, attributes and
	// bytes to the backed-up version, including same-size rewrites.
	matched := c.snapshotMatches(stage, staged, t.Info, c.original)
	locationErr := t.pin.stillAt(t.Path, prepared)
	if matched && locationErr == nil {
		if err = syncCleanParent(t.Dir); err != nil {
			t.installed, t.replacementInfo = true, prepared
			return err
		}
		// A writer can still reach the original through another name or
		// descriptor while the directory sync waits for storage.
		if t.pin != nil {
			matched = c.snapshotMatches(stage, staged, t.Info, c.original)
		}
	}
	if matched && locationErr == nil {
		t.installed, t.replacementInfo = true, prepared
		if err = stage.Remove(staged); err != nil {
			return err
		}
		if err = stage.Sync(); err != nil {
			return err
		}
		if t.pin != nil && !c.snapshotMatches(t.Dir, t.Name, prepared, c.cleaned) {
			return outsideChange{errors.New("replacement installed, but the file changed during the fix. Check the file at that path")}
		}
		if err = t.pin.stillAt(t.Path, prepared); err != nil {
			moved := fmt.Errorf("replacement installed, but %v. Check the file at that path", err)
			if causedOutside(err) {
				return outsideChange{moved}
			}
			return moved
		}
		return nil
	}
	recovery := filepath.Join(c.root, name)
	if locationErr != nil {
		recovery = name + " in the checked directory"
	}
	rollbackErr := c.restoreConcurrentEdit(stage, staged, recovery, prepared)
	if locationErr != nil {
		rollbackErr = fmt.Errorf("%v. Rollback: %w", locationErr, rollbackErr)
	}
	if syncErr := errors.Join(stage.Sync(), root.Sync()); syncErr != nil {
		return fmt.Errorf("%v; sync recovery in %s: %w", rollbackErr, recovery, syncErr)
	}
	return rollbackErr
}

func (c *pinnedReplacement) stageReplacement(stage *safepath.Dir, name string) (os.FileInfo, error) {
	tmp, err := stage.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	defer tmp.Close()
	if _, err = tmp.Write(c.cleaned); err != nil {
		return nil, err
	}
	if err = tmp.Chown(c.target.UID, c.target.GID); err != nil {
		return nil, err
	}
	if err = tmp.Chmod(c.target.Info.Mode().Perm()); err != nil {
		return nil, err
	}
	if err = preserveLoaderAccess(c.target.File, tmp); err != nil {
		return nil, err
	}
	if err = tmp.Sync(); err != nil {
		return nil, err
	}
	info, err := tmp.Stat()
	if err != nil {
		return nil, err
	}
	return info, tmp.Close()
}

// Compare the version on either side of the read since another process
// may still hold a writable descriptor, even for the captured entry.
func (c *pinnedReplacement) snapshotMatches(stage *safepath.Dir, name string, expected os.FileInfo, content []byte) bool {
	before, err := stage.Stat(name)
	if err != nil || !sameCleanFileState(before, expected) {
		return false
	}
	file, err := stage.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer file.Close()
	if c.target.pin != nil {
		// The installed name is visible during the final verification.
		opened, statErr := file.Stat()
		if statErr != nil || !sameCleanFileState(opened, before) {
			return false
		}
		// INI files have a different read limit. Compare exactly the
		// bytes already admitted by the caller.
		if before.Size() != int64(len(content)) || len(content) != 0 && requireScannedHead(file, content) != nil {
			return false
		}
	} else {
		data, ok, readErr := readHtaccessFileBounded(file)
		if readErr != nil || !ok || !bytes.Equal(data, content) {
			return false
		}
	}
	after, err := file.Stat()
	return err == nil && sameCleanFileState(before, after) && fileResponseIdentity(before) == fileResponseIdentity(after)
}

func (c *pinnedReplacement) restoreConcurrentEdit(stage *safepath.Dir, staged, recovery string, prepared os.FileInfo) error {
	t := c.target
	// Preserve every intervening entry. A rollback must never replace a
	// second edit between an identity check and the restoring rename.
	if err := t.Dir.RenameTo(t.Name, stage, "live"); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("cannot capture changed file for rollback; recovery in %s: %w", recovery, err)
	}
	restore := staged
	live, err := stage.Stat("live")
	if !os.IsNotExist(err) && (err != nil || !c.snapshotMatches(stage, "live", prepared, c.cleaned)) {
		restore = "live"
	}
	if err := stage.RenameTo(restore, t.Dir, t.Name); err != nil {
		return fmt.Errorf("cannot restore concurrent edit; recovery in %s: %w", recovery, err)
	}
	if err := t.Dir.Sync(); err != nil {
		return fmt.Errorf("sync rollback; recovery in %s: %w", recovery, err)
	}
	if restore == "live" {
		return outsideChange{fmt.Errorf("concurrent edit restored; earlier entry retained in %s", recovery)}
	}
	// The installed file was briefly visible. Retain its inode when it
	// could still have a writer, and report where it can be recovered.
	if live != nil {
		t.entryKept = true
		return refuseFileResponse(fmt.Errorf("concurrent edit restored; exchanged file retained in %s", recovery))
	}
	return refuseFileResponse(errors.New("file changed during cleaning"))
}
