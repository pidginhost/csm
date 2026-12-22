package checks

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// openReadable is os.Open for names an account may control. Opening a FIFO
// waits for a writer and a device can be read without end, so only regular
// files and directories are opened. The O_PATH descriptor pins what was
// checked. The second open is a blocking one on purpose: O_NONBLOCK would
// fail on a leased file and let an account keep it out of every scan.
func openReadable(name string) (*os.File, error) {
	return openPinned(name, func(_ int, kind uint32) error {
		if kind != unix.S_IFREG && kind != unix.S_IFDIR {
			return errNonRegularFile
		}
		return nil
	})
}

// openLinkedFile is openReadable for a name whose link target an account
// chooses. It opens regular files only, and none on a kernel filesystem:
// those are regular too, but reading one can wait forever or consume the
// kernel log.
func openLinkedFile(name string) (*os.File, error) {
	return openPinned(name, func(fd int, kind uint32) error {
		if kind != unix.S_IFREG {
			return errNonRegularFile
		}
		var fs unix.Statfs_t
		if err := unix.Fstatfs(fd, &fs); err != nil {
			return err
		}
		switch fs.Type {
		case unix.PROC_SUPER_MAGIC, unix.SYSFS_MAGIC, unix.TRACEFS_MAGIC, unix.DEBUGFS_MAGIC, unix.SECURITYFS_MAGIC,
			unix.CGROUP_SUPER_MAGIC, unix.CGROUP2_SUPER_MAGIC, unix.BPF_FS_MAGIC, configfsMagic:
			return errNonRegularFile
		}
		return nil
	})
}

// configfsMagic is CONFIGFS_MAGIC, which x/sys/unix does not define.
const configfsMagic = 0x62656570

// openPinned opens name for reading once judge accepts the object an O_PATH
// descriptor pins. The readable open goes through that descriptor.
func openPinned(name string, judge func(fd int, kind uint32) error) (*os.File, error) {
	probe, err := openRetry(name, unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	defer func() { _ = unix.Close(probe) }()
	var st unix.Stat_t
	if err = unix.Fstat(probe, &st); err != nil {
		return nil, &os.PathError{Op: "stat", Path: name, Err: err}
	}
	if err = judge(probe, st.Mode&unix.S_IFMT); err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	fd, err := openRetry(fmt.Sprintf("/proc/self/fd/%d", probe), unix.O_RDONLY|unix.O_CLOEXEC)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	// #nosec G115 -- unix.Open returns a non-negative descriptor whenever err is nil.
	return os.NewFile(uintptr(fd), name), nil
}

func openRetry(name string, flags int) (int, error) {
	for {
		fd, err := unix.Open(name, flags, 0)
		if err != unix.EINTR {
			return fd, err
		}
	}
}
