package phpshield

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/atomicio"
)

// Kinds of per-directory setting a chained prelude came from. They decide
// how far the Shield lets it reach, as PHP would have.
const (
	PreludeKindUserINI  = "user_ini"
	PreludeKindHtaccess = "htaccess"
)

// PreludeEntry is a plugin prelude the Shield loads after itself for scripts
// below Dir.
type PreludeEntry struct {
	Dir     string `json:"dir"`
	Prelude string `json:"prelude"`
	Kind    string `json:"kind"`
	FileID  string `json:"file_id"`
}

var preludeListMu sync.Mutex

// PreludeFileID identifies the inode admitted by the daemon in PHP's fstat result.
func PreludeFileID(info os.FileInfo) string {
	stat := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d:%d", stat.Dev, stat.Ino, stat.Uid)
}

func validPreludePath(p string) bool {
	return utf8.ValidString(p) && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\r\n")
}

// Valid reports whether the entry can be stored in the shared list.
func (e PreludeEntry) Valid() bool {
	return e.FileID != "" && validPreludePath(e.Dir) && validPreludePath(e.Prelude) &&
		(e.Kind == PreludeKindUserINI || e.Kind == PreludeKindHtaccess)
}

// ReadPreludeList returns the entries of the list at path. A missing list,
// or one an unprivileged user could have replaced, chains nothing.
func ReadPreludeList(path string, owner int) []PreludeEntry {
	entries, _ := readPreludeList(path, owner)
	return entries
}

func readPreludeList(path string, owner int) ([]PreludeEntry, error) {
	if _, err := protectedListPath(filepath.Dir(path), os.ModeDir, owner); err != nil {
		return nil, err
	}
	if _, err := protectedListPath(path, 0, owner); err != nil {
		return nil, err
	}
	// #nosec G304 -- fixed root-owned list path.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries []PreludeEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.Valid() {
			return nil, errors.New("invalid plugin in PHP Shield prelude list")
		}
	}
	return entries, nil
}

// WritePreludeList replaces the list the Shield reads: one entry per
// directory and kind (an .htaccess and a .user.ini can both carry one), the
// last given winning, sorted by directory then kind.
func WritePreludeList(path string, entries []PreludeEntry) error {
	type key struct{ dir, kind string }
	byKey := make(map[key]PreludeEntry, len(entries))
	for _, e := range entries {
		if !e.Valid() {
			return fmt.Errorf("invalid PHP Shield prelude entry %q -> %q (%s)", e.Dir, e.Prelude, e.Kind)
		}
		byKey[key{e.Dir, e.Kind}] = e
	}
	keys := make([]key, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b key) int { return strings.Compare(a.dir+"\x00"+a.kind, b.dir+"\x00"+b.kind) })
	sorted := make([]PreludeEntry, 0, len(keys))
	for _, k := range keys {
		sorted = append(sorted, byKey[k])
	}
	if err := EnsureExemptDir(filepath.Dir(path)); err != nil {
		return err
	}
	return atomicio.AtomicWriteJSON(path, 0o644, sorted)
}

// ReconcilePreludeList rebuilds a damaged or stale list from recorded settings.
func ReconcilePreludeList(path string, owner int, want []PreludeEntry) error {
	preludeListMu.Lock()
	defer preludeListMu.Unlock()
	current, err := readPreludeList(path, owner)
	if err == nil && slices.Equal(want, current) || errors.Is(err, os.ErrNotExist) && len(want) == 0 {
		return nil
	}
	return WritePreludeList(path, want)
}

// UpdatePreludeList applies mutate to the current list and writes the result.
func UpdatePreludeList(path string, owner int, mutate func([]PreludeEntry) []PreludeEntry) error {
	preludeListMu.Lock()
	defer preludeListMu.Unlock()
	entries, err := readPreludeList(path, owner)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return WritePreludeList(path, mutate(entries))
}
