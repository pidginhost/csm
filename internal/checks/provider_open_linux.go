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
	probe, err := openRetry(name, unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	defer func() { _ = unix.Close(probe) }()
	var st unix.Stat_t
	if err = unix.Fstat(probe, &st); err != nil {
		return nil, &os.PathError{Op: "stat", Path: name, Err: err}
	}
	if kind := st.Mode & unix.S_IFMT; kind != unix.S_IFREG && kind != unix.S_IFDIR {
		return nil, &os.PathError{Op: "open", Path: name, Err: errNonRegularFile}
	}
	return reopenPinned(name, probe, 0)
}

// Unlike a general content scan, a refused settings read leaves the site
// incomplete. Do not wait on a lease while opening a shared settings file.
func openSiteSettings(name string, followFinal bool) (*os.File, error) {
	probe, err := pinSiteSettings(name, followFinal)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	defer func() { _ = unix.Close(probe) }()
	return reopenPinned(name, probe, unix.O_NONBLOCK)
}

func reopenPinned(name string, probe, flags int) (*os.File, error) {
	fd, err := openRetry(fmt.Sprintf("/proc/self/fd/%d", probe), unix.O_RDONLY|unix.O_CLOEXEC|flags)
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
