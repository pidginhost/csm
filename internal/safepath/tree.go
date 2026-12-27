package safepath

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// StagedTree is the name a directory has inside a private directory while it
// moves between two mounts.
const StagedTree = "csm-moving-tree"

var (
	// ErrTreeLimit stops a copy that holds too much or nests too deep.
	ErrTreeLimit = errors.New("the directory is over the limit for a move between filesystems")
	// ErrTreeMount stops a copy that would continue on another mount. The
	// files there belong to more than this directory.
	ErrTreeMount = errors.New("the directory contains a mount point")
)

// TreeCopy moves a directory that no rename can reach. Copy can run again
// after the source was isolated and then transfers only what changed. Remove
// deletes only what the last Copy saw, so nothing without a copy is lost.
type TreeCopy struct {
	MaxEntries int
	MaxBytes   int64

	treeState
}

// treeSourceError is a source entry that vanished, changed its type or cannot
// be opened. It stays where it is and Remove counts it.
type treeSourceError struct{ err error }

func (e treeSourceError) Error() string { return e.err.Error() }
func (e treeSourceError) Unwrap() error { return e.err }

// RemoveAll deletes name and everything below it without following links.
func (d *Dir) RemoveAll(name string) error {
	err := d.Remove(name)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	child, openErr := d.openChild(name)
	if openErr != nil {
		return err
	}
	defer func() { _ = child.Close() }()
	names, err := child.names(0)
	if err != nil {
		return err
	}
	for _, entry := range names {
		if err = child.RemoveAll(entry); err != nil {
			return err
		}
	}
	return d.RemoveDir(name)
}

func (d *Dir) openChild(name string) (*Dir, error) {
	f, err := d.OpenFile(name, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	return &Dir{file: f}, nil
}

// names lists a freshly opened directory. It stops past limit, so a directory
// that is over it is never read whole.
func (d *Dir) names(limit int) ([]string, error) {
	var all []string
	for {
		batch, err := d.file.Readdirnames(1024)
		all = append(all, batch...)
		if errors.Is(err, io.EOF) {
			return all, nil
		}
		if err != nil {
			return nil, treeSourceError{err}
		}
		if limit > 0 && len(all) > limit {
			return nil, fmt.Errorf("%w: more than %d entries", ErrTreeLimit, limit)
		}
	}
}
