package checks

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
)

const maxCMSConfigBytes = 1 << 20

var errCMSConfigTooLarge = errors.New("CMS configuration exceeds the read limit")

func readCMSConfig(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := cmsConfigFolder(path)
	if err != nil {
		return nil, err
	}
	check := func(os.FileInfo) error { return nil }
	if dir == "" {
		return readCMSConfigIf(ctx, path, check)
	}
	return readCMSConfigIn(ctx, dir, path, check)
}

// readCMSConfigIf reads a file whose opened object passes check.
func readCMSConfigIf(ctx context.Context, path string, check func(os.FileInfo) error) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := openTenantRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readOpenedCMSConfig(ctx, file, check)
}

// readCMSConfigIn reads a file from its real folder. A link swapped in for any
// part of that folder is refused.
func readCMSConfigIn(ctx context.Context, folder, path string, check func(os.FileInfo) error) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := openTenantDirectory(folder)
	if errors.Is(err, os.ErrNotExist) {
		// The folder existed when we resolved it.
		return nil, errFileChanged
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	file, err := dir.open(filepath.Base(path))
	var data []byte
	if err == nil {
		defer file.Close()
		data, err = readOpenedCMSConfig(ctx, file, check)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, cmsConfigPathError(path, err)
	}
	// A release link can switch while the old directory stays open.
	// Even a missing file matters when it selects a legacy configuration.
	opened, statErr := dir.Stat()
	if statErr != nil {
		return nil, statErr
	}
	current, statErr := currentCMSConfigFolder(path, folder)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if statErr != nil || !sameFileIdentity(opened, current) {
		return nil, errFileChanged
	}
	return data, cmsConfigPathError(path, err)
}

// A replacement link can reach the same directory through another
// account. Check the route again before comparing the two directories.
func currentCMSConfigFolder(path, folder string) (os.FileInfo, error) {
	if _, production := osFS.(realOS); !production {
		return osFS.Stat(filepath.Dir(path))
	}
	resolved, err := cmsConfigFolder(path)
	if err != nil || resolved != folder {
		return nil, errFileChanged
	}
	dir, err := openTenantDirectory(resolved)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	return dir.Stat()
}

// Descriptor-relative operations name only the basename. Coverage follows the
// original site path, and only an open can report a file lease.
func cmsConfigPathError(path string, err error) error {
	if pe, ok := err.(*os.PathError); ok {
		op := pe.Op
		if op == "openat" {
			op = "open"
		}
		return &os.PathError{Op: op, Path: path, Err: pe.Err}
	}
	return err
}

func readOpenedCMSConfig(ctx context.Context, file *os.File, check func(os.FileInfo) error) ([]byte, error) {
	before, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errNonRegularFile
	}
	if err = check(before); err != nil {
		return nil, err
	}
	if before.Size() > maxCMSConfigBytes {
		return nil, errCMSConfigTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(cmsConfigReader{ctx: ctx, file: file}, maxCMSConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if len(data) > maxCMSConfigBytes {
		return nil, errCMSConfigTooLarge
	}
	after, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !sameCMSEntry(before, after) || int64(len(data)) != before.Size() {
		return nil, errFileChanged
	}
	return data, nil
}

type cmsConfigReader struct {
	ctx  context.Context
	file *os.File
}

func (r cmsConfigReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.file.Read(p)
}
