package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"

	"github.com/pidginhost/csm/internal/safepath"
)

// An existing file may be open in another account. Only write a new
// inode, even on a share that maps root to a different owner.
type archiveOutput struct {
	dir    *safepath.Dir
	name   string
	prior  os.FileInfo
	file   *os.File
	staged os.FileInfo
}

func planArchiveOutput(dir *safepath.Dir, name string) (*archiveOutput, error) {
	info, err := archiveFileInfo(dir, name)
	if err != nil {
		return nil, err
	}
	return &archiveOutput{dir: dir, name: name, prior: info}, nil
}

func archiveFileInfo(dir *safepath.Dir, name string) (os.FileInfo, error) {
	info, err := dir.Stat(name)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if info != nil && (!info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1) {
		return nil, fmt.Errorf("%s exists and is a link or not a regular file", name)
	}
	return info, nil
}

func (o *archiveOutput) create() error {
	f, err := o.dir.OpenFile(".csm-export-"+rand.Text(), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	o.staged, err = f.Stat()
	if err != nil {
		return errors.Join(err, f.Close())
	}
	o.file = f
	return nil
}

func (o *archiveOutput) finish() error {
	info, err := o.file.Stat()
	err = errors.Join(err, o.file.Sync(), o.file.Close())
	o.file = nil
	if err == nil {
		o.staged = info
	}
	return err
}

func (o *archiveOutput) discard() {
	if o.file != nil {
		_ = o.file.Close()
	}
	// Another writer may have taken the name even on an error path.
	if info, err := o.dir.Stat(o.staged.Name()); err == nil && os.SameFile(info, o.staged) {
		_ = o.dir.Remove(o.staged.Name())
	}
}

func (o *archiveOutput) checkFile(name string, want os.FileInfo) error {
	now, err := archiveFileInfo(o.dir, name)
	if err != nil {
		return err
	}
	if (want != nil || now != nil) && !os.SameFile(want, now) {
		return fmt.Errorf("%s changed during export", name)
	}
	return nil
}

func (o *archiveOutput) check() error {
	if err := o.checkFile(o.name, o.prior); err != nil {
		return err
	}
	return o.checkFile(o.staged.Name(), o.staged)
}

// Two direct exports can name the same files. Keep the final checks and
// both renames together without serializing the database copies.
var publishArchiveMu sync.Mutex

func publishArchive(parent string, opened os.FileInfo, archive, companion *archiveOutput) error {
	publishArchiveMu.Lock()
	defer publishArchiveMu.Unlock()
	current, err := os.Stat(parent)
	if err != nil {
		return err
	}
	if !os.SameFile(current, opened) {
		return errors.New("destination directory changed during export")
	}
	if err = archive.check(); err != nil {
		return err
	}
	if err = companion.check(); err != nil {
		return err
	}
	return commitArchiveOutputs(archive, companion)
}

func commitArchiveOutputs(archive, companion *archiveOutput) error {
	dir := archive.dir
	// The archive is the commit point. Keep the old checksum available
	// for rollback without opening a file another account may have made.
	var saved string
	if companion.prior != nil {
		saved = ".csm-export-" + rand.Text()
		if err := dir.ReplaceTo(companion.name, dir, saved); err != nil {
			return err
		}
	}
	var placed os.FileInfo
	err := dir.ReplaceTo(companion.staged.Name(), dir, companion.name)
	if err == nil {
		placed = companion.staged
		err = dir.ReplaceTo(archive.staged.Name(), dir, archive.name)
	}
	if err != nil {
		return errors.Join(err, companion.restore(saved, placed))
	}
	if saved != "" {
		if err = companion.checkFile(saved, companion.prior); err == nil {
			err = dir.Remove(saved)
		}
	}
	return errors.Join(err, archive.checkFile(archive.name, archive.staged),
		companion.checkFile(companion.name, companion.staged), dir.Sync())
}

func (o *archiveOutput) restore(saved string, placed os.FileInfo) error {
	if err := o.checkFile(o.name, placed); err != nil {
		return err
	}
	if saved != "" {
		if err := o.checkFile(saved, o.prior); err != nil {
			return err
		}
		return o.dir.ReplaceTo(saved, o.dir, o.name)
	}
	if placed != nil {
		return o.dir.Remove(o.name)
	}
	return nil
}
