package checks

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
)

// A queued finding can outlive its removal record or the bytes it reported.
// Only a current removal and a stable read authorize repeating the response.
func restoredFileResponseInfo(path, key string, expected os.FileInfo) (RemovedFile, os.FileInfo) {
	removed, ok := RemovedFileAt(path)
	if !ok || removed.SHA256 == "" || key != removed.RestoreKey() {
		return RemovedFile{}, nil
	}
	target, err := openCleanTarget(path)
	if err != nil {
		return RemovedFile{}, nil
	}
	defer target.Close()
	if target.Info.Size() != removed.Size || !sameFileAndSize(expected, target.Info) {
		return RemovedFile{}, nil
	}
	if contentErr := requireRemovedContent(target.File, removed); contentErr != nil {
		return RemovedFile{}, nil
	}
	return removed, target.Info
}

func requireRemovedContent(file *os.File, removed RemovedFile) error {
	if err := requireRemoval(removed); err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(file, 0, removed.Size)); err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Size() != removed.Size || hex.EncodeToString(h.Sum(nil)) != removed.SHA256 {
		return refuseFileResponse(errors.New("content differs from the removed bytes"))
	}
	return nil
}

func requireRemoval(removed RemovedFile) error {
	if current, ok := RemovedFileAt(removed.Path); !ok || current != removed {
		return refuseFileResponse(errors.New("removal evidence changed"))
	}
	return nil
}

func quarantineRestoredTarget(path, qPath string, info os.FileInfo, metadata QuarantineMeta, removed RemovedFile, scanned string) error {
	return quarantineTargetWith(path, qPath, info, metadata, func(path, qPath string, info os.FileInfo, data []byte) error {
		return quarantineFileTOCTOUSafeMode(path, qPath, info, data, true, -1, func(file *os.File) error {
			if scanned == "" {
				return requireRemovedContent(file, removed)
			}
			return requireRemoval(removed)
		}, scanned)
	})
}
