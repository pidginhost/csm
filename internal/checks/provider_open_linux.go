package checks

import (
	"errors"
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
	return openPinned(name, 0, 0, func(_ int, kind uint32) error {
		if kind != unix.S_IFREG && kind != unix.S_IFDIR {
			return errNonRegularFile
		}
		return nil
	})
}

// openSiteSettings opens a file whose link target an account chooses. It
// follows links, but only to a regular file outside kernel filesystems:
// files there are regular too, but reading one can wait forever or consume
// the kernel log. A refused read leaves the site incomplete, so the readable
// open does not wait on a lease.
func openSiteSettings(name string, lookupFlags int) (*os.File, error) {
	return openPinned(name, lookupFlags, unix.O_NONBLOCK, judgeSiteFile)
}

// openMailFile checks the kernel's resolved name and inode before opening
// the pinned file for reading. A link can change while it is being checked.
func openMailFile(name string, check func(string, os.FileInfo) error) (*os.File, error) {
	return openPinned(name, 0, unix.O_NONBLOCK, func(fd int, kind uint32) error {
		if err := judgeSiteFile(fd, kind); err != nil {
			return err
		}
		ref := fmt.Sprintf("/proc/self/fd/%d", fd)
		path, err := os.Readlink(ref)
		if err != nil {
			return errFileChanged
		}
		info, err := os.Stat(ref)
		if err != nil {
			return errFileChanged
		}
		return check(path, info)
	})
}

// openLinkedReadable is openSiteSettings for a file whose content is evidence
// against the account: it waits for a lease instead of failing on it.
func openLinkedReadable(name string) (*os.File, error) {
	return openPinned(name, 0, 0, judgeSiteFile)
}

func judgeSiteFile(fd int, kind uint32) error {
	if kind != unix.S_IFREG {
		return errNonRegularFile
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return err
	}
	if kernelFilesystem(int64(fs.Type)) {
		return errNonRegularFile
	}
	return nil
}

// Magic numbers that x/sys/unix does not define.
const (
	configfsMagic  = 0x62656570
	rpcPipefsMagic = 0x67596969
	nfsdMagic      = 0x6e667364
	mqueueMagic    = 0x19800202
	fusectlMagic   = 0x65735543
)

// kernelFilesystem reports a filesystem whose files are kernel interfaces,
// or an automount point. Network and userspace filesystems can hold sites.
func kernelFilesystem(magic int64) bool {
	// Linux statfs reports a signed long, which can sign-extend a 32-bit magic.
	switch magic & 0xffffffff {
	case unix.PROC_SUPER_MAGIC, unix.SYSFS_MAGIC, unix.TRACEFS_MAGIC, unix.DEBUGFS_MAGIC, unix.SECURITYFS_MAGIC,
		unix.CGROUP_SUPER_MAGIC, unix.CGROUP2_SUPER_MAGIC, unix.BPF_FS_MAGIC, unix.EFIVARFS_MAGIC, unix.PSTOREFS_MAGIC,
		unix.SELINUX_MAGIC, unix.SMACK_MAGIC, unix.AAFS_MAGIC, unix.BINFMTFS_MAGIC, unix.RDTGROUP_SUPER_MAGIC,
		unix.NSFS_MAGIC, unix.XENFS_SUPER_MAGIC, unix.BINDERFS_SUPER_MAGIC, unix.AUTOFS_SUPER_MAGIC,
		configfsMagic, rpcPipefsMagic, nfsdMagic, mqueueMagic, fusectlMagic:
		return true
	}
	return false
}

// onKernelFilesystem reports whether the path a read failed on leads into a
// kernel filesystem, where a read can fail by design.
func onKernelFilesystem(err error) bool {
	var failed *os.PathError
	var fs unix.Statfs_t
	return errors.As(err, &failed) && unix.Statfs(failed.Path, &fs) == nil && kernelFilesystem(int64(fs.Type))
}

// openPinned opens name for reading once judge accepts the object an O_PATH
// descriptor pins. The readable open goes through that descriptor.
func openPinned(name string, lookupFlags, readFlags int, judge func(fd int, kind uint32) error) (*os.File, error) {
	probe, err := openRetry(name, unix.O_PATH|unix.O_CLOEXEC|lookupFlags)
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
	fd, err := openRetry(fmt.Sprintf("/proc/self/fd/%d", probe), unix.O_RDONLY|unix.O_CLOEXEC|readFlags)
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
