package checks

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/safepath"
)

// A checked component cannot be exchanged by a tenant while we descend.
// Under a sticky ancestor (such as /tmp), the next component must itself
// belong to the trusted user. Never use a sticky directory as the leaf.
func checkPreloadDir(path string, owner int) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return errors.New("invalid preload directory")
	}
	dir := "/"
	for part := range strings.SplitSeq(path[1:], "/") {
		dir = filepath.Join(dir, part)
		var st unix.Stat_t
		if err := unix.Lstat(dir, &st); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != owner && (dir == path || st.Uid != 0) ||
			st.Mode&0022 != 0 && (dir == path || st.Mode&unix.S_ISVTX == 0) {
			return fmt.Errorf("unsafe preload directory %s", dir)
		}
	}
	return nil
}

// CheckPreloadState checks the directory and the files that supply the
// baseline, previous answers and suppressions before a live response.
func CheckPreloadState(path string, owner int) error {
	if err := checkPreloadBaseline(path, owner); err != nil {
		return err
	}
	return checkPreloadStateFile(path, "suppressions.json", owner)
}

// A retry needs a trusted baseline to tell whether an unreadable rule
// file is actually holding up a new entry.
func checkPreloadBaseline(path string, owner int) error {
	if err := checkPreloadDir(path, owner); err != nil {
		return err
	}
	if err := checkPreloadStateFile(path, "state.json", owner); err != nil {
		return err
	}
	return checkPreloadStateFile(path, "state.json.bak", owner)
}

func checkPreloadStateFile(path, name string, owner int) error {
	var st unix.Stat_t
	err := unix.Lstat(filepath.Join(path, name), &st)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != owner || st.Mode&0022 != 0 || st.Nlink != 1 {
		return fmt.Errorf("unsafe preload state file %s", name)
	}
	return nil
}

// The daemon holds the state lock across both units. Each unit also locks
// the undo directory: a service started by PID 1 can outlive its caller.
// The durable check excludes a new removal between units and across boots.
func lockPreloadState(path string) (*os.File, error) {
	if err := CheckPreloadState(path, hardeningUndoOwner); err != nil {
		return nil, err
	}
	dir, err := safepath.OpenDirNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	file, err := dir.OpenFile("preload.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err = unix.Fstat(int(file.Fd()), &st); err == nil {
		err = checkUndoRecordStat(&st)
		if st.Nlink != 1 {
			err = errors.New("shared preload lock")
		}
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return lockPreload(file)
}

func lockPreloadUndo(create bool) (*os.File, error) {
	if err := checkPreloadDir(filepath.Dir(hardeningUndoDir), hardeningUndoOwner); err != nil {
		return nil, err
	}
	// The backup writer syncs the parent before publishing anything.
	if create {
		if err := os.Mkdir(hardeningUndoDir, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	dir, err := openHardeningUndoDir(false)
	if err != nil {
		return nil, err
	}
	return lockPreload(dir)
}

func lockPreload(file *os.File) (*os.File, error) {
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("locking preload response: %w", err)
	}
	return file, nil
}

// Reserve a complete replacement on the loader's filesystem before the
// first exchange. A full disk must not require allocating another inode or
// writing the original bytes again just to undo the hold.
func reservePreload(file *os.File, content []byte) (string, error) {
	dir, err := safepath.OpenDirNoFollow(filepath.Dir(preloadFile))
	if err != nil {
		return "", err
	}
	defer func() { _ = dir.Close() }()
	staged, _, err := stagePreload(dir, file, content)
	if err != nil {
		return "", err
	}
	if err = errors.Join(staged.Close(), dir.Sync()); err != nil {
		_ = dir.Remove(staged.Name())
		return "", err
	}
	return staged.Name(), nil
}

func (check preloadCheck) close() error {
	if check.Reserve != "" {
		dir, err := safepath.OpenDirNoFollow(filepath.Dir(preloadFile))
		if err != nil {
			return err
		}
		defer func() { _ = dir.Close() }()
		// A failed exchange can leave another writer's file here. Only
		// the prepared rollback or the displaced hold belongs to us.
		file, info, openErr := openReservedPreload(dir, check.Reserve, check.Saved)
		if openErr == nil {
			_ = file.Close()
		}
		if openErr == nil || info != nil && check.Held != "" && preloadStagedIdentity(info) == check.Held {
			if err := dir.Remove(check.Reserve); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		} else if !errors.Is(openErr, fs.ErrNotExist) && !errors.Is(openErr, errPreloadReserveChanged) {
			return openErr
		}
		// A retry can see the final contents after a failed directory sync.
		if err := dir.Sync(); err != nil {
			return err
		}
	}
	return deleteUndoFile(preloadCheckFile)
}

var errPreloadReserveChanged = errors.New("preload recovery file changed")

func openReservedPreload(dir *safepath.Dir, name, saved string) (*os.File, os.FileInfo, error) {
	file, err := dir.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err == nil {
		st := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || int(st.Uid) != hardeningUndoOwner || info.Mode().Perm()&^0644 != 0 || fileLinkCount(info) != 1 {
			err = errPreloadReserveChanged
		} else if data, readErr := readPreload(file); readErr != nil || preloadCopyName(data) != saved {
			err = errPreloadReserveChanged
		}
	}
	if err != nil {
		_ = file.Close()
		return nil, info, err
	}
	return file, info, nil
}

// An exchange changes ctime. Device, inode and modification time identify
// the prepared file across the exchange. Its content is checked separately.
func preloadStagedIdentity(info os.FileInfo) string {
	id, ok := selfWriteIdentityFromFileInfo(info)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d:%d:%d", id.Device, id.Inode, info.ModTime().UnixNano())
}

func (check preloadCheck) heldIdentity(held []byte) (selfWriteFileIdentity, bool) {
	file, err := openSiteSettings(preloadFile, unix.O_NOFOLLOW)
	if err != nil {
		return selfWriteFileIdentity{}, false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || check.Held == "" || check.Held != preloadStagedIdentity(info) || !preloadMatches(preloadFile, info, file, held) {
		return selfWriteFileIdentity{}, false
	}
	return selfWriteIdentityFromFileInfo(info)
}
