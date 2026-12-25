package checks

import (
	"context"
	"errors"
	"io"
	"os"
)

const maxCMSConfigBytes = 1 << 20

var errCMSConfigTooLarge = errors.New("CMS configuration exceeds the read limit")

func readCMSConfig(ctx context.Context, path string) ([]byte, error) {
	return readCMSConfigIf(ctx, path, func(os.FileInfo) error { return nil })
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

func readOpenedCMSConfig(ctx context.Context, file *os.File, check func(os.FileInfo) error) ([]byte, error) {
	before, err := file.Stat()
	if err != nil {
		return nil, err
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
