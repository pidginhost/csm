package checks

import (
	"errors"

	"golang.org/x/sys/unix"
)

func cmsModeSufficient(path string) bool {
	_, err := unix.Lgetxattr(path, "system.posix_acl_access", nil)
	return errors.Is(err, unix.ENODATA) || errors.Is(err, unix.EOPNOTSUPP)
}
