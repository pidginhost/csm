package checks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/quarantinefs"
	"github.com/pidginhost/csm/internal/safepath"
)

// quarantineTarget moves a file or directory into quarantine and records the
// action. It is the single point every quarantine passes through, which is why
// the action record is taken here rather than at each caller.
func quarantineTarget(path, qPath string, info os.FileInfo, metadata QuarantineMeta) (err error) {
	return quarantineScannedTarget(path, qPath, info, metadata, "")
}

// quarantineScannedTarget moves the file only with the content scanned names.
func quarantineScannedTarget(path, qPath string, info os.FileInfo, metadata QuarantineMeta, scanned string) error {
	return quarantineTargetWith(path, qPath, info, metadata, func(path, qPath string, info os.FileInfo, data []byte) error {
		return quarantineTargetFn(path, qPath, info, data, scanned)
	})
}

func quarantineVersionedTargetFD(path, qPath string, info os.FileInfo, metadata QuarantineMeta, sourceFD int, scannedHead []byte, scanned string) (err error) {
	return quarantineTargetWith(path, qPath, info, metadata, func(path, qPath string, info os.FileInfo, data []byte) error {
		return quarantineFileVersionedTOCTOUSafeFD(path, qPath, info, data, sourceFD, scannedHead, scanned)
	})
}

func quarantineTargetWith(path, qPath string, info os.FileInfo, metadata QuarantineMeta, move func(string, string, os.FileInfo, []byte) error) (err error) {
	existed := actionlog.Metadata(qPath).Exists
	defer func() { recordQuarantineAction(path, qPath, metadata, info, existed, err) }()
	if err = refuseJailTarget(path); err != nil {
		return err
	}
	data, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding quarantine metadata: %w", err)
	}
	if err = quarantinefs.EnsureDir(filepath.Dir(qPath), 0700); err != nil {
		return err
	}
	err = move(path, qPath, info, data)
	_, completed := completedQuarantineWarning(err)
	// A refused manual action is not evidence of malware. Successful moves
	// retain the stat from before capture; mail spool entries are excluded.
	if (err == nil || completed) && info.Mode().IsRegular() && metadata.SpoolDir == "" {
		companionSweeps.add(path, info, time.Now())
	}
	return err
}

// quarantineTargetFn performs the move. It is indirected so the action record
// can be tested against a failing move without a read-only filesystem.
var quarantineTargetFn = func(path, qPath string, info os.FileInfo, data []byte, scanned string) error {
	if info.IsDir() {
		return quarantineDirectory(path, qPath, info, data)
	}
	return quarantineFileTOCTOUSafeMode(path, qPath, info, data, false, -1, nil, scanned)
}

// recordQuarantineAction writes the unified action record for one quarantine.
// The digest of the removed content is the evidence a reviewer needs: it
// distinguishes "this exact file left the account" from "something was moved".
func recordQuarantineAction(path, qPath string, metadata QuarantineMeta, info os.FileInfo, existed bool, err error) {
	rec := actionlog.Record{
		Op:        "respond.quarantine_file",
		Actor:     actionlog.DefaultActor(),
		Target:    path,
		Reason:    metadata.Reason,
		FindingID: metadata.FindingID,
		Before:    actionlog.FromInfo(info),
		After:     actionlog.Metadata(path),
		Result:    actionlog.Applied,
	}
	// Hash the retained copy only after capture, never a tenant-controlled
	// source before the security action. Oversized copies remain unhashed.
	if !existed {
		retained := actionlog.Stat(qPath)
		if retained.Exists {
			rec.Before.Digest = retained.Digest
			rec.RecoveryPath = qPath
		}
	}
	if err != nil {
		rec.Result = actionlog.Failed
		rec.Error = err.Error()
		if _, completed := completedQuarantineWarning(err); completed {
			rec.Result = actionlog.Applied
		} else if errors.Is(err, errFileResponseRefused) {
			rec.Result = actionlog.Refused
		}
	}
	// Audit hashing can omit a digest; a successful removal still rearms
	// alerts. Mail spool entries are not files a tenant can write back.
	if rec.Result == actionlog.Applied && info.Mode().IsRegular() && metadata.SpoolDir == "" {
		rememberRemovedFile(path, rec.Before.Digest, rec.Before.Size, "quarantine")
	}
	actionlog.Write(rec)
}

var storeQuarantineBackup = func(path string, content []byte, metadata QuarantineMeta, mode os.FileMode) error {
	data, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding quarantine metadata: %w", err)
	}
	return quarantinefs.Store(path, bytes.NewReader(content), data, mode)
}

var syncQuarantineTree = quarantinefs.SyncTree
var syncQuarantineDirectory = (*safepath.Dir).Sync
var renameQuarantineDirectory = (*safepath.Dir).RenameTo

func quarantineDirectory(path, qPath string, expected os.FileInfo, metadata []byte) error {
	source, err := safepath.OpenDirNoFollow(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	return quarantineDirectoryIn(source, path, qPath, expected, metadata, nil)
}

// quarantineDirectoryIn moves a directory out of source. inPlace, when set,
// can still refuse right before the move.
func quarantineDirectoryIn(source *safepath.Dir, path, qPath string, expected os.FileInfo, metadata []byte, inPlace func() error) error {
	quarantine, err := safepath.OpenDir(filepath.Dir(qPath))
	if err != nil {
		return err
	}
	defer func() { _ = quarantine.Close() }()
	sourceName, name := filepath.Base(path), filepath.Base(qPath)
	dir, err := source.OpenFile(sourceName, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, expected) {
		return errors.New("quarantine directory changed before capture")
	}
	// The service sees the account and quarantine directories as separate
	// mounts, even on one filesystem.
	if !source.SameMount(quarantine) {
		return copyQuarantineDirectory(source, quarantine, path, qPath, info, metadata, inPlace)
	}
	if err := syncQuarantineTree(path, info); err != nil {
		return fmt.Errorf("syncing quarantine directory: %w", err)
	}
	if err := dir.Close(); err != nil {
		return fmt.Errorf("closing quarantine directory before move: %w", err)
	}
	if err := quarantinefs.WriteExclusive(qPath+".meta", bytes.NewReader(metadata), 0600); err != nil {
		return fmt.Errorf("writing quarantine directory metadata: %w", err)
	}
	if inPlace != nil {
		if err := inPlace(); err != nil {
			return errors.Join(err, os.Remove(qPath+".meta"))
		}
	}
	moveErr := renameQuarantineDirectory(source, sourceName, quarantine, name)
	// Overlay filesystems and project quotas refuse a rename within a mount.
	if errors.Is(moveErr, unix.EXDEV) {
		if err := os.Remove(qPath + ".meta"); err != nil {
			return err
		}
		return copyQuarantineDirectory(source, quarantine, path, qPath, info, metadata, inPlace)
	}
	if moveErr != nil {
		return errors.Join(fmt.Errorf("moving quarantine directory: %w", moveErr), os.Remove(qPath+".meta"))
	}
	got, statErr := quarantine.Stat(name)
	var locationErr error
	if inPlace != nil {
		locationErr = inPlace()
	}
	if statErr != nil || !os.SameFile(got, info) || locationErr != nil {
		if rollbackErr := quarantine.RenameTo(name, source, sourceName); rollbackErr != nil {
			return fmt.Errorf("quarantine directory changed during capture; displaced directory retained at %s: %w", qPath, rollbackErr)
		}
		if syncErr := errors.Join(source.Sync(), quarantine.Sync()); syncErr != nil {
			return fmt.Errorf("quarantine directory changed; rollback sync failed, inspect %s and %s: %w", path, qPath, syncErr)
		}
		if removeErr := os.Remove(qPath + ".meta"); removeErr != nil {
			return fmt.Errorf("quarantine directory changed; original name restored but metadata retained at %s: %w", qPath+".meta", removeErr)
		}
		if locationErr != nil {
			return fmt.Errorf("%w. Restored the original name in the checked directory", locationErr)
		}
		return errors.New("quarantine directory changed during capture; original name restored")
	}
	if err := syncQuarantineDirectory(quarantine); err != nil {
		return fmt.Errorf("quarantine directory moved to %s, but destination sync failed; inspect both %s and %s before retrying: %w", qPath, path, qPath, err)
	}
	if err := syncQuarantineDirectory(source); err != nil {
		return fmt.Errorf("quarantine directory retained at %s, but source removal is not durable; inspect %s before retrying: %w", qPath, path, err)
	}
	return nil
}
