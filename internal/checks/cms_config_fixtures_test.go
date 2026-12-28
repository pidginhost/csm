package checks

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Descriptor readers need real regular files while discovery and query tests
// retain their logical account paths.
type cmsConfigFixtureOS struct {
	OS
	dir     string
	parents sync.Map
}

// These fixtures describe files through Glob. Supply their missing directory
// metadata too, so checking the site root sees the same tree.
func (o *cmsConfigFixtureOS) Glob(pattern string) ([]string, error) {
	matches, err := o.OS.Glob(pattern)
	for _, path := range matches {
		for dir := filepath.Dir(path); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
			o.parents.Store(dir, true)
		}
	}
	return matches, err
}

func (o *cmsConfigFixtureOS) Lstat(path string) (os.FileInfo, error) {
	info, err := o.OS.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if _, ok := o.parents.Load(path); ok {
			return accountScanFakeInfo{name: filepath.Base(path), mode: os.ModeDir | 0o755, isDir: true}, nil
		}
	}
	return info, err
}

func (o *cmsConfigFixtureOS) Open(path string) (*os.File, error) {
	data, err := o.ReadFile(path)
	if err != nil {
		return nil, err
	}
	file, err := os.CreateTemp(o.dir, "config-")
	if err != nil {
		return nil, err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return nil, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func withCMSConfigOS(t *testing.T, provider OS) {
	t.Helper()
	withMockOS(t, &cmsConfigFixtureOS{OS: provider, dir: t.TempDir()})
}
