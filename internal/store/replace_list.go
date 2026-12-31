package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

type replaceList struct {
	Steps []ReplaceStep `json:"steps"`
}

// replaceListStep lets tests stop between two changes on disk.
var replaceListStep func()
var writeReplaceList = atomicio.AtomicWrite

func replaceStepDone() {
	if replaceListStep != nil {
		replaceListStep()
	}
}

// SaveReplaceList publishes a forward or undo plan under the state lock.
// Even on error the rename may have happened. Keep all inputs until the
// directory has been synced with a known plan (or no plan) in it.
func SaveReplaceList(statePath string, steps []ReplaceStep) error {
	configured, err := filepath.Abs(statePath)
	if err != nil {
		return err
	}
	base, err := filepath.EvalSymlinks(configured)
	if err != nil {
		return err
	}
	list := replaceList{Steps: make([]ReplaceStep, len(steps))}
	for i, step := range steps {
		// The next start can reach this same state through a different alias.
		if configured != base && filepath.Clean(step.To) == step.To && safepath.Within(step.To, configured) {
			step.To = filepath.Join(base, strings.TrimPrefix(step.To, configured))
		}
		list.Steps[i] = step
	}
	if err = list.validate(base); err != nil {
		return err
	}
	if err = list.visit(base, func(step ReplaceStep, dir *safepath.Dir) error {
		if step.From != "" {
			if syncErr := syncTree(filepath.Join(filepath.Dir(step.To), step.From)); syncErr != nil {
				return syncErr
			}
		}
		return dir.Sync()
	}); err != nil {
		return err
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err = writeReplaceList(filepath.Join(base, replaceListName), 0o600, data); err != nil {
		return fmt.Errorf("saving the list of files to replace: %w", err)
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
	base, err = filepath.EvalSymlinks(base)
	if err != nil {
		return err
	}
	root, err := safepath.OpenDir(base)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	// A prior attempt may have returned after a failed directory sync.
	// Make its choice durable before consuming files either plan needs.
	if err = root.Sync(); err != nil {
		return err
	}
	path := filepath.Join(base, replaceListName)
	f, err := root.OpenFile(replaceListName, os.O_RDONLY, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return removeUnlistedCopies(root)
	}
	var list replaceList
	if err == nil {
		data, readErr := io.ReadAll(f)
		if err = errors.Join(readErr, f.Close()); err == nil {
			err = json.Unmarshal(data, &list)
		}
		if err == nil && list.Steps == nil {
			err = errors.New("missing replacement steps")
		}
	}
	if err != nil {
		return fmt.Errorf("a restore was not finished, and its list %s cannot be read: %w", path, err)
	}
	// Check every parent before changing the first one. During replay
	// reopen each parent without following links.
	if err = list.validate(base); err == nil {
		err = list.visit(base, nil)
	}
	if err != nil {
		return fmt.Errorf("a restore was not finished, and its list %s is refused: %w", path, err)
	}
	if err = list.visit(base, func(step ReplaceStep, dir *safepath.Dir) error {
		runErr := step.run(dir)
		if runErr == nil {
			runErr = dir.Sync()
		}
		if runErr != nil {
			return fmt.Errorf("finishing the restore of %s: %w", step.To, runErr)
		}
		replaceStepDone()
		return nil
	}); err != nil {
		return err
	}
	// A list that puts old files back does not name the new ones.
	return errors.Join(removeUnlistedCopies(root), DropReplaceList(base))
}

// removeUnlistedCopies drops the prepared files of a restore that ended before
// its list was saved, or that was undone. Each can be as large as a database.
func removeUnlistedCopies(root *safepath.Dir) error {
	remove := func(dir *safepath.Dir) error {
		left, err := dir.ReadDir()
		if err != nil {
			return err
		}
		for _, entry := range left {
			name := entry.Name()
			if !strings.HasPrefix(name, ".csm-restore-new-") || !dbScratchName.MatchString(name) {
				continue
			}
			if err = dir.RemoveAll(name); err != nil {
				return err
			}
		}
		return nil
	}
	if err := remove(root); err != nil {
		return err
	}
	fw, err := root.Walk("firewall")
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = fw.Close() }()
	return remove(fw)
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

// A step cannot rename another step's parent, reuse a prepared file or
// overwrite a backup. A rule cache inside state can supply the same final
// filename twice, with a different prepared file for each write.
func (l replaceList) validate(base string) error {
	paths := make(map[string]bool)
	for _, step := range l.Steps {
		if err := step.validate(base); err != nil {
			return err
		}
		parent := filepath.Dir(step.To)
		for i, name := range []string{filepath.Base(step.To), step.From, step.Keep} {
			if name == "" {
				continue
			}
			path := filepath.Join(parent, name)
			replacement := i == 0 && step.From != "" && step.Keep == ""
			if prior, used := paths[path]; used && (!prior || !replacement) {
				return fmt.Errorf("restore uses %q more than once", path)
			}
			paths[path] = replacement
		}
	}
	for path := range paths {
		for dir := filepath.Dir(path); dir != filepath.Dir(base); dir = filepath.Dir(dir) {
			if _, replaced := paths[dir]; replaced {
				return fmt.Errorf("restore replaces %q and its child %q", dir, path)
			}
		}
	}
	return nil
}

// Even a large import needs only one pinned destination directory at a
// time. A nil action checks that every directory is reachable.
func (l replaceList) visit(base string, action func(ReplaceStep, *safepath.Dir) error) (err error) {
	var dir *safepath.Dir
	defer func() {
		if dir != nil {
			err = errors.Join(err, dir.Close())
		}
	}()
	var parent string
	for _, step := range l.Steps {
		if next := filepath.Dir(step.To); next != parent {
			if dir != nil {
				err = dir.Close()
				dir = nil
				if err != nil {
					return err
				}
			}
			dir, err = step.openDir(base)
			if err != nil {
				return err
			}
			parent = next
		}
		if action != nil {
			if err = action(step, dir); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s ReplaceStep) validate(base string) error {
	parent := filepath.Dir(base)
	if !filepath.IsAbs(s.To) || s.To != filepath.Clean(s.To) || !safepath.Within(s.To, parent) || s.To == parent {
		return fmt.Errorf("%q is not a file CSM may replace", s.To)
	}
	for _, name := range []string{filepath.Base(s.To), s.From, s.Keep} {
		if name == "" {
			continue
		}
		if name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
			return fmt.Errorf("%q is not beside %s", name, s.To)
		}
		switch path := filepath.Join(filepath.Dir(s.To), name); path {
		case base, filepath.Join(base, replaceListName), filepath.Join(base, stateLockFileName):
			return fmt.Errorf("%q is not a file CSM may replace", path)
		}
	}
	return nil
}

func (s ReplaceStep) openDir(base string) (*safepath.Dir, error) {
	from := filepath.Dir(base)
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
	pending, fromDir, err := entryIn(dir, s.From)
	if err != nil {
		return err
	}
	exists, isDir, err := entryIn(dir, to)
	if err != nil {
		return err
	}
	if !pending {
		if !exists {
			return fmt.Errorf("neither %s nor %s exists", s.From, to)
		}
		return nil // done before
	}
	if exists && s.Keep != "" {
		if err = dir.RenameTo(to, dir, s.Keep); err != nil {
			return err
		}
		replaceStepDone()
	} else if exists && (isDir || fromDir) {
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
