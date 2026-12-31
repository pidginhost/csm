//go:build linux

package systemdrun

import (
	"os"

	"golang.org/x/sys/unix"
)

// setLabel is replaced in tests.
var setLabel = unix.Fsetxattr

// stdioLabel is a type the RHEL 8, 9 and 10 policies let systemd and every
// confined program CSM runs read and write. The default type is refused to
// Apache, nginx and auditctl, which then run with /dev/null for output.
const stdioLabel = "system_u:object_r:afs_cache_t:s0\x00"

func memoryFile() (*os.File, error) {
	fd, err := unix.MemfdCreate("csm-unit-stdio", unix.MFD_CLOEXEC)
	if err != nil {
		return nil, os.NewSyscallError("memfd_create", err)
	}
	// Refused without SELinux or this policy type; the file then works as is.
	_ = setLabel(fd, "security.selinux", []byte(stdioLabel), 0)
	return os.NewFile(uintptr(fd), "csm-unit-stdio"), nil // #nosec G115 -- memfd_create returned a valid descriptor.
}
