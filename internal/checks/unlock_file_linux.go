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
// returns a rollback if one was set. A filesystem without flags has nothing to clear.
func unlockFile(file *os.File) (func() error, error) {
	fd := int(file.Fd()) // #nosec G115 -- descriptor of an open file.
	flags, err := unix.IoctlGetInt(fd, unix.FS_IOC_GETFLAGS)
	if errors.Is(err, unix.ENOTTY) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		return nil, nil
	}
	if err != nil || flags&(inodeImmutable|inodeAppendOnly) == 0 {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if fileLinkCount(info) != 1 {
		return nil, errors.New("refusing to unlock a shared inode")
	}
	err = unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, flags&^(inodeImmutable|inodeAppendOnly))
	if err != nil {
		return nil, err
	}
	return func() error {
		return unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, flags)
	}, nil
}
