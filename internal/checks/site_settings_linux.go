package checks

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// A tenant can link to an automount or remote filesystem. Even statfs can
// then wait on a server. Identify the pinned mount through procfs before
// asking the filesystem for metadata or looking up the next component.
func checkSettingsMount(fd int) error {
	// #nosec G304 -- metadata for our own open descriptor.
	data, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil {
		return err
	}
	var id string
	for line := range strings.SplitSeq(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			id = strings.TrimSpace(value)
			break
		}
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		line := scan.Text()
		if !strings.HasPrefix(line, id+" ") {
			continue
		}
		_, tail, ok := strings.Cut(line, " - ")
		kind, _, _ := strings.Cut(tail, " ")
		if ok && localSettingsMount(kind) {
			return nil
		}
		return errNonRegularFile
	}
	if err := scan.Err(); err != nil {
		return err
	}
	return errNonRegularFile
}

// Unknown filesystems include kernel interfaces with regular-looking files
// and userspace servers that can block even a nonblocking open.
func localSettingsMount(kind string) bool {
	switch kind {
	case "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "tmpfs", "ramfs", "overlay", "f2fs", "bcachefs", "jfs", "reiserfs", "erofs", "squashfs", "vfat", "exfat", "ntfs3":
		return true
	}
	return false
}

// O_PATH on a single final component leaves an untriggered automount
// alone. On kernels with openat2, stay on the already checked mount in
// the common case. Older kernels require a mount check at every step.
func settingsComponent(parent int, name string) (int, error) {
	const flags = unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, err := unix.Openat2(parent, name, &unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_NO_XDEV})
	if err != unix.EXDEV && err != unix.ENOSYS && err != unix.EPERM {
		return fd, err
	}
	fd, err = unix.Openat(parent, name, flags, 0)
	if err != nil {
		return -1, err
	}
	if err = checkSettingsMount(fd); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// Resolve links from their descriptors. In particular, a link to procfs
// cannot redirect the walk through a magic link onto a local filesystem.
func pinSiteSettings(path string, followFinal bool) (int, error) {
	if !filepath.IsAbs(path) {
		return -1, unix.EINVAL
	}
	root, err := openRetry("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC)
	if err != nil {
		return -1, err
	}
	defer func() { _ = unix.Close(root) }()
	if err = checkSettingsMount(root); err != nil {
		return -1, err
	}
	parent := root
	defer func() {
		if parent != root {
			_ = unix.Close(parent)
		}
	}()
	queue := strings.Split(path, "/")
	links := 0
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if name == "" || name == "." {
			continue
		}
		fd, err := settingsComponent(parent, name)
		if err != nil {
			return -1, err
		}
		var st unix.Stat_t
		if err = unix.Fstat(fd, &st); err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			if len(queue) == 0 && !followFinal {
				_ = unix.Close(fd)
				return -1, unix.ELOOP
			}
			// #nosec G115 -- successful open returns a non-negative descriptor.
			link := os.NewFile(uintptr(fd), name)
			target, readErr := readPinnedWebConfigLink(link, path)
			_ = link.Close()
			if readErr != nil {
				return -1, readErr
			}
			links++
			if links > webConfigMaxLinks {
				return -1, unix.ELOOP
			}
			if filepath.IsAbs(target) && parent != root {
				_ = unix.Close(parent)
				parent = root
			}
			queue = append(strings.Split(target, "/"), queue...)
		case unix.S_IFDIR:
			if parent != root {
				_ = unix.Close(parent)
			}
			parent = fd
		case unix.S_IFREG:
			if len(queue) == 0 {
				return fd, nil
			}
			_ = unix.Close(fd)
			return -1, unix.ENOTDIR
		default:
			_ = unix.Close(fd)
			return -1, errNonRegularFile
		}
	}
	return -1, errNonRegularFile
}
