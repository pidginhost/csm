//go:build linux

package daemon

import (
	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/checks"
)

// A tenant can replace any component between discovery and marking. Check
// the pinned directory even when another mark already covers its device.
func markDiscoveredSite(fd int, site checks.SiteRoot, mark markFunc, covered bool) (markScope, error) {
	pin, err := openDropperDirNoSymlinks(site.Path)
	if err != nil {
		return markScopeNone, err
	}
	defer func() { _ = unix.Close(pin) }()
	var st unix.Stat_t
	if err = unix.Fstat(pin, &st); err != nil {
		return markScopeNone, err
	}
	if uint64(st.Dev) != site.Dev || st.Ino != site.Ino || st.Uid != site.UID {
		return markScopeNone, unix.ESTALE
	}
	if covered {
		return markScopeFilesystem, nil
	}

	// fanotify_mark with a null pathname needs a readable descriptor.
	dir, err := unix.Openat(pin, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return markScopeNone, err
	}
	defer func() { _ = unix.Close(dir) }()
	return markWatchRoot(fd, site.Path, func(fd int, flags uint, mask uint64, _ int, _ string) error {
		return mark(fd, flags, mask, dir, "")
	})
}
