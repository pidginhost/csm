package safepath

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// TouchRegular creates a missing marker or updates its modification time
// in place. The service may own the marker and manage its permissions.
func TouchRegular(path string, mode os.FileMode) (err error) {
	dir, err := OpenDirNoFollow(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	f, err := dir.OpenFile(filepath.Base(path), os.O_WRONLY|os.O_CREATE, mode)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 {
		return fmt.Errorf("%s must have a single link", path)
	}
	return SetModTime(f, time.Now())
}
