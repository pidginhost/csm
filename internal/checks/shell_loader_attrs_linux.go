package checks

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Staging under the protected parent can give a new file a different
// inherited ACL or SELinux label. Copy access policy through the pinned
// descriptors. Other security attributes may grant execution privileges.
func preserveLoaderAccess(source, staged *os.File) error {
	// #nosec G115 -- both descriptors belong to open files held throughout staging.
	src, dst := int(source.Fd()), int(staged.Fd())
	for _, name := range []string{"system.posix_acl_access", "security.selinux"} {
		want, err := loaderAttribute(src, name)
		if err != nil {
			return fmt.Errorf("read source %s: %w", name, err)
		}
		got, err := loaderAttribute(dst, name)
		if err != nil {
			return fmt.Errorf("read staged %s: %w", name, err)
		}
		if bytes.Equal(want, got) {
			continue
		}
		if want == nil {
			err = unix.Fremovexattr(dst, name)
		} else {
			err = unix.Fsetxattr(dst, name, want, 0)
		}
		if err != nil {
			return fmt.Errorf("preserve %s: %w", name, err)
		}
	}
	return nil
}

func loaderAttribute(fd int, name string) ([]byte, error) {
	size, err := unix.Fgetxattr(fd, name, nil)
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.EOPNOTSUPP) {
		return nil, nil
	}
	if err != nil || size == 0 {
		return nil, err
	}
	value := make([]byte, size)
	n, err := unix.Fgetxattr(fd, name, value)
	if err != nil {
		return nil, err
	}
	return value[:n], nil
}
