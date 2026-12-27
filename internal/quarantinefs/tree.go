package quarantinefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// SyncTree persists a directory being moved without following symlinks inside
// it. expected binds the traversal to the directory admitted by the caller.
// The account can change the tree meanwhile. An entry that vanishes, is no
// regular file or cannot be opened now moves with the directory all the same,
// so it must not stop the move.
func SyncTree(path string, expected os.FileInfo) error {
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Stat(".")
	if err != nil {
		return err
	}
	if !info.IsDir() || !os.SameFile(info, expected) {
		return fmt.Errorf("quarantine directory changed before syncing")
	}
	var directories []string
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return ignoreChangedEntry(name, walkErr)
		}
		if entry.IsDir() {
			directories = append(directories, name)
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		file, openErr := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if openErr != nil {
			return ignoreChangedEntry(name, openErr)
		}
		info, statErr := file.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			return errors.Join(statErr, file.Close())
		}
		return errors.Join(syncFile(file), closeFile(file))
	})
	if err != nil {
		return err
	}
	// Persist child contents before the directory entries that make them reachable.
	for i := len(directories) - 1; i >= 0; i-- {
		dir, openErr := root.OpenFile(directories[i], os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
		if openErr != nil {
			if openErr = ignoreChangedEntry(directories[i], openErr); openErr != nil {
				return openErr
			}
			continue
		}
		if err := errors.Join(syncFile(dir), closeFile(dir)); err != nil {
			return err
		}
	}
	return nil
}

// ignoreChangedEntry drops the errors an account can cause at will. EAGAIN is
// a file under a lease, ENXIO a socket, and a link out of the tree has no
// errno. The root itself must stay readable.
func ignoreChangedEntry(name string, err error) error {
	if name == "." {
		return err
	}
	var errno unix.Errno
	if !errors.As(err, &errno) {
		return nil
	}
	switch errno {
	case unix.ENOENT, unix.ENOTDIR, unix.ELOOP, unix.EAGAIN, unix.ENXIO:
		return nil
	}
	return err
}
