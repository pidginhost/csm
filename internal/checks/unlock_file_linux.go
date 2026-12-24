package checks

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Inode flags from linux/fs.h.
const (
	inodeImmutable  = 0x10
	inodeAppendOnly = 0x20
)

// unlockFile clears the flags that keep even root from replacing file, and
// reports whether one was set. A filesystem without flags has nothing to clear.
func unlockFile(file *os.File) (bool, error) {
	fd := int(file.Fd()) // #nosec G115 -- descriptor of an open file.
	flags, err := unix.IoctlGetInt(fd, unix.FS_IOC_GETFLAGS)
	if errors.Is(err, unix.ENOTTY) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		return false, nil
	}
	if err != nil || flags&(inodeImmutable|inodeAppendOnly) == 0 {
		return false, err
	}
	err = unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, flags&^(inodeImmutable|inodeAppendOnly))
	return err == nil, err
}
