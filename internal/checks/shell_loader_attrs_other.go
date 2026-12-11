//go:build !linux

package checks

import "os"

// The production ACL and SELinux attributes are Linux-specific.
func preserveLoaderAccess(_, _ *os.File) error { return nil }
