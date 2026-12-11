package phpshield

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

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
	Dir, Prelude, Kind string
}

var preludeListMu sync.Mutex

var preludeLine = regexp.MustCompile(`^array\('dir' => '((?:[^'\\]|\\.)*)', 'prelude' => '((?:[^'\\]|\\.)*)', 'kind' => '(user_ini|htaccess)'\),$`)

func validPreludePath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\r\n")
}

func (e PreludeEntry) valid() bool {
	return validPreludePath(e.Dir) && validPreludePath(e.Prelude) &&
		(e.Kind == PreludeKindUserINI || e.Kind == PreludeKindHtaccess)
}

func phpQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

func phpUnquote(s string) string {
	return strings.NewReplacer(`\\`, `\`, `\'`, `'`).Replace(s)
}

// ReadPreludeList returns the entries of the list at path. A missing list,
// or one an unprivileged user could have replaced, chains nothing.
func ReadPreludeList(path string, owner int) []PreludeEntry {
	if _, err := protectedListPath(filepath.Dir(path), os.ModeDir, owner); err != nil {
		return nil
	}
	if _, err := protectedListPath(path, 0, owner); err != nil {
		return nil
	}
	// #nosec G304 -- fixed root-owned list path.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var entries []PreludeEntry
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		m := preludeLine.FindStringSubmatch(scanner.Text())
		if m == nil {
			continue
		}
		if e := (PreludeEntry{Dir: phpUnquote(m[1]), Prelude: phpUnquote(m[2]), Kind: m[3]}); e.valid() {
			entries = append(entries, e)
		}
	}
	return entries
}

// WritePreludeList replaces the list the Shield reads: one entry per
// directory and kind (an .htaccess and a .user.ini can both carry one), the
// last given winning, sorted by directory then kind.
func WritePreludeList(path string, entries []PreludeEntry) error {
	type key struct{ dir, kind string }
	byKey := make(map[key]PreludeEntry, len(entries))
	for _, e := range entries {
		if !e.valid() {
			return fmt.Errorf("invalid PHP Shield prelude entry %q -> %q (%s)", e.Dir, e.Prelude, e.Kind)
		}
		byKey[key{e.Dir, e.Kind}] = e
	}
	keys := make([]key, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b key) int { return strings.Compare(a.dir+"\x00"+a.kind, b.dir+"\x00"+b.kind) })
	var b strings.Builder
	b.WriteString("<?php\n// Written by CSM. PHP Shield loads each prelude after its own checks.\nreturn array(\n")
	for _, k := range keys {
		e := byKey[k]
		fmt.Fprintf(&b, "array('dir' => %s, 'prelude' => %s, 'kind' => '%s'),\n", phpQuote(e.Dir), phpQuote(e.Prelude), e.Kind)
	}
	b.WriteString(");\n")
	if err := EnsureExemptDir(filepath.Dir(path)); err != nil {
		return err
	}
	return atomicio.AtomicWrite(path, 0o644, []byte(b.String()))
}

// UpdatePreludeList applies mutate to the current list and writes the result.
func UpdatePreludeList(path string, owner int, mutate func([]PreludeEntry) []PreludeEntry) error {
	preludeListMu.Lock()
	defer preludeListMu.Unlock()
	return WritePreludeList(path, mutate(ReadPreludeList(path, owner)))
}
