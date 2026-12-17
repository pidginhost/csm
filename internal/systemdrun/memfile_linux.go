//go:build linux

package systemdrun

import (
	"os"

	"golang.org/x/sys/unix"
)

func memoryFile() (*os.File, error) {
	fd, err := unix.MemfdCreate("csm-unit-stdio", unix.MFD_CLOEXEC)
	if err != nil {
		return nil, os.NewSyscallError("memfd_create", err)
	}
	return os.NewFile(uintptr(fd), "csm-unit-stdio"), nil // #nosec G115 -- memfd_create returned a valid descriptor.
}
