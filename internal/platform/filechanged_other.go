//go:build !linux

package platform

import (
	"io/fs"
	"time"
)

// FileChanged is a file's modification time where no status change time is
// read.
func FileChanged(fi fs.FileInfo) time.Time {
	return fi.ModTime()
}
