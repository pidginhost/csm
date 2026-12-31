package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/safepath"
)

// replaceListName holds the renames of a restore that has begun. Restoring
// replaces several files; whoever takes the state lock next finishes the list,
// so no start sees the ledger of one archive beside the rows of another.
const replaceListName = "replace_list.json"

// ReplaceStep puts From in the place of To, or deletes To if From is empty.
// From and Keep are names in To's directory, so a rename never has to cross
// file systems. What To was goes to Keep, if given.
type ReplaceStep struct {
	To   string `json:"to"`
	From string `json:"from,omitempty"`
	Keep string `json:"keep,omitempty"`
}

// restorePrepared matches a file prepared beside the one it will replace.
const restorePrepared = ".csm-restore-new-*"

type replaceList struct {
	Steps []ReplaceStep `json:"steps"`
}

// replaceListStep lets tests stop between two changes on disk.
var replaceListStep func()

func replaceStepDone() {
	if replaceListStep != nil {
		replaceListStep()
	}
}

// SaveReplaceList makes a restore certain to finish. Until it returns nil
// nothing is replaced, and the caller may still give up. The caller holds the
// state lock.
func SaveReplaceList(statePath string, steps []ReplaceStep) error {
	base, err := filepath.Abs(statePath)
	if err != nil {
		return err
	}
	for _, step := range steps {
		dir, openErr := step.open(base)
		if openErr != nil {
			return openErr
		}
		if step.From != "" {
			openErr = syncTree(filepath.Join(filepath.Dir(step.To), step.From))
		}
		if openErr = errors.Join(openErr, dir.Sync(), dir.Close()); openErr != nil {
			return openErr
		}
	}
	data, err := json.MarshalIndent(replaceList{Steps: steps}, "", "  ")
	if err != nil {
		return err
	}
	if err = atomicio.AtomicWrite(filepath.Join(base, replaceListName), 0o600, data); err != nil {
		return errors.Join(fmt.Errorf("saving the list of files to replace: %w", err), DropReplaceList(statePath))
	}
	replaceStepDone()
	return nil
}

// FinishReplaceList finishes a restore that was interrupted. Every step can
// run again after it was done. The caller holds the state lock.
func FinishReplaceList(statePath string) error {
	base, err := filepath.Abs(statePath)
	if err != nil {
		return err
	}
	path := filepath.Join(base, replaceListName)
	data, err := os.ReadFile(path) // #nosec G304 -- a fixed name in the state directory
	if errors.Is(err, fs.ErrNotExist) {
		return removeUnlistedCopies(base)
	}
	var list replaceList
	if err == nil {
		err = json.Unmarshal(data, &list)
	}
	if err != nil {
		return fmt.Errorf("a restore was not finished, and its list %s cannot be read: %w", path, err)
	}
	dirs := make([]*safepath.Dir, len(list.Steps))
	defer func() {
		for _, dir := range dirs {
			if dir != nil {
				_ = dir.Close()
			}
		}
	}()
	for i, step := range list.Steps {
		if dirs[i], err = step.open(base); err != nil {
			return fmt.Errorf("a restore was not finished, and its list %s is refused: %w", path, err)
		}
	}
	for i, step := range list.Steps {
		if err = step.run(dirs[i]); err == nil {
			err = dirs[i].Sync()
		}
		if err != nil {
			return fmt.Errorf("finishing the restore of %s: %w", step.To, err)
		}
		replaceStepDone()
	}
	// A list that puts old files back does not name the new ones.
	return errors.Join(removeUnlistedCopies(base), DropReplaceList(statePath))
}

// removeUnlistedCopies drops the prepared files of a restore that ended before
// its list was saved, or that was undone. Each can be as large as a database.
func removeUnlistedCopies(base string) error {
	for _, path := range []string{base, filepath.Join(base, "firewall")} {
		left, err := filepath.Glob(filepath.Join(path, restorePrepared))
		if err != nil {
			return err
		}
		for _, name := range left {
			if err = os.RemoveAll(name); err != nil {
				return err
			}
		}
	}
	return nil
}

// DropReplaceList forgets the list once everything in it is done or undone.
func DropReplaceList(statePath string) error {
	dir, err := safepath.OpenDir(statePath)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	if err = dir.Remove(replaceListName); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return dir.Sync()
}

// ReplaceListSaved reports whether the next start has a list to finish, also
// when that cannot be told.
func ReplaceListSaved(statePath string) bool {
	_, err := os.Lstat(filepath.Join(statePath, replaceListName))
	return !errors.Is(err, fs.ErrNotExist)
}

// open pins the directory of a permitted step: below the parent of the state
// directory base, and reached without following a link.
func (s ReplaceStep) open(base string) (*safepath.Dir, error) {
	parent := filepath.Dir(base)
	if !filepath.IsAbs(s.To) || s.To != filepath.Clean(s.To) || !safepath.Within(s.To, parent) || s.To == parent ||
		s.To == base || s.To == filepath.Join(base, replaceListName) {
		return nil, fmt.Errorf("%q is not a file CSM may replace", s.To)
	}
	for _, name := range []string{s.From, s.Keep} {
		if name == "." || name == ".." || strings.ContainsRune(name, filepath.Separator) {
			return nil, fmt.Errorf("%q is not beside %s", name, s.To)
		}
	}
	from := parent
	if safepath.Within(s.To, base) {
		from = base // the state directory itself may be a link
	}
	rel, err := filepath.Rel(from, filepath.Dir(s.To))
	if err != nil {
		return nil, err
	}
	root, err := safepath.OpenDir(from)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.Walk(rel)
}

func (s ReplaceStep) run(dir *safepath.Dir) error {
	if s.From == "" {
		return dir.RemoveAll(filepath.Base(s.To))
	}
	to := filepath.Base(s.To)
	switch exists, _, err := entryIn(dir, s.From); {
	case err != nil:
		return err
	case !exists:
		return nil // done before
	}
	exists, isDir, err := entryIn(dir, to)
	if err != nil {
		return err
	}
	if exists && s.Keep != "" {
		if err = dir.RenameTo(to, dir, s.Keep); err != nil {
			return err
		}
		replaceStepDone()
	} else if exists && isDir {
		if err = dir.RemoveAll(to); err != nil {
			return err
		}
		replaceStepDone()
	}
	return dir.ReplaceTo(s.From, dir, to)
}

func entryIn(dir *safepath.Dir, name string) (exists, isDir bool, err error) {
	info, err := dir.Stat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, false, nil
	case errors.Is(err, syscall.ELOOP):
		return true, false, nil
	case err != nil:
		return false, false, err
	}
	return true, info.IsDir(), nil
}

// syncTree makes a prepared file or directory durable.
func syncTree(path string) error {
	return filepath.WalkDir(path, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return nil // putting old files back can meet a pipe
		}
		f, err := os.Open(name) // #nosec G304 G122 -- a private tree this restore prepared
		if err != nil {
			return err
		}
		return errors.Join(f.Sync(), f.Close())
	})
}

// placeBeside moves a staged file next to dst under a name that archives leave
// out, and returns that name.
func placeBeside(src, dst string) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(dst), restorePrepared)
	if err != nil {
		return "", err
	}
	if err = f.Close(); err == nil {
		err = os.Rename(src, f.Name())
	}
	if err != nil {
		return "", errors.Join(err, os.Remove(f.Name()))
	}
	return filepath.Base(f.Name()), nil
}
