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

// lockFlags returns which of those flags file has.
func lockFlags(file *os.File) (int, error) {
	flags, err := unix.IoctlGetInt(int(file.Fd()), unix.FS_IOC_GETFLAGS) // #nosec G115 -- descriptor of an open file.
	if errors.Is(err, unix.ENOTTY) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		return 0, nil
	}
	return flags & (inodeImmutable | inodeAppendOnly), err
}

// relockFile sets flags that lockFlags returned for an earlier file.
func relockFile(file *os.File, lock int) error {
	fd := int(file.Fd()) // #nosec G115 -- descriptor of an open file.
	flags, err := unix.IoctlGetInt(fd, unix.FS_IOC_GETFLAGS)
	if err != nil {
		return err
	}
	return unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, flags|lock)
}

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
