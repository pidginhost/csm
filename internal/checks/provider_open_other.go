//go:build !linux

package checks

import (
	"os"
	"path/filepath"
)

func openReadable(name string) (*os.File, error) { return os.Open(name) } // #nosec G304 -- see provider.go

func openSiteSettings(name string, lookupFlags int) (*os.File, error) {
	return realOS{}.openRegularFile(name, lookupFlags)
}

func openMailFile(name string, check func(string, os.FileInfo) error) (*os.File, error) {
	path, err := filepath.EvalSymlinks(name)
	if err != nil {
		return nil, err
	}
	f, err := openSiteSettings(name, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil {
		err = check(path, info)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func openLinkedReadable(name string) (*os.File, error) { return openSiteSettings(name, 0) }

func onKernelFilesystem(error) bool { return false }
