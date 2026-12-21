package checks

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// A single filepath.Glob would traverse every matching directory before
// we could discard the jail results. Expand intersecting patterns one
// component at a time so the mount is pruned at its parent.
func scanGlob(pattern string) ([]string, error) {
	jails := jailMountRoots()
	if len(jails) == 0 {
		return osFS.Glob(pattern)
	}

	// Find the shallowest wildcard prefix that can select a mount. Glob
	// that prefix alone: listing its parent never enters a matched child.
	var boundary string
	for i := 1; i <= len(pattern); i++ {
		if i < len(pattern) && pattern[i] != '/' {
			continue
		}
		prefix := filepath.Clean(pattern[:i])
		for _, jail := range jails {
			matched, err := filepath.Match(prefix, jail)
			if err != nil {
				return nil, err
			}
			if matched {
				boundary = pattern[:i]
				break
			}
		}
		if boundary != "" {
			break
		}
	}
	if boundary == "" {
		return osFS.Glob(pattern)
	}
	if !pathGlobHasMeta(boundary) {
		return nil, nil
	}
	parents, err := osFS.Glob(boundary)
	if err != nil {
		return nil, err
	}
	suffix := strings.TrimPrefix(pattern, boundary)
	var matches []string
	for _, parent := range parents {
		if InJailMount(parent) {
			continue
		}
		if suffix == "" {
			matches = append(matches, parent)
			continue
		}
		children, err := scanGlob(quoteGlobPath.Replace(parent) + suffix)
		if err != nil {
			return matches, err
		}
		matches = append(matches, children...)
	}
	return matches, nil
}

var quoteGlobPath = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`)

// filepath.Glob hides filesystem errors. Expand roots with an explicit
// completeness result so inaccessible roots cannot look like removed ones.
func checkedWebRootGlob(pattern string) ([]string, bool) {
	return checkedPathGlob(pattern, 0, pathGlobSyntax{match: filepath.Match, join: filepath.Join, hasMeta: pathGlobHasMeta}, osFS)
}

type pathGlobSyntax struct {
	match   func(string, string) (bool, error)
	join    func(...string) string
	hasMeta func(string) bool
	// Discovery must account for every component the server can traverse.
	// Account and audit globs retain their directory-entry matching.
	discovery bool
}

// pathGlobFS is the part of the filesystem a checked glob walks.
type pathGlobFS interface {
	Lstat(name string) (os.FileInfo, error)
	Stat(name string) (os.FileInfo, error)
	ReadDir(name string) ([]os.DirEntry, error)
}

func pathGlobHasMeta(pattern string) bool { return strings.ContainsAny(pattern, `*?[\`) }

// ReadDir omits "." and "..", but an nginx pattern such as .[.] can
// select them. Keep these steps until lookup so even the directory before
// a parent step has to pass the trust check.
func (s pathGlobSyntax) directorySteps(pattern, leaf string) (literal bool, steps []string, err error) {
	if !s.discovery {
		_, err = s.match(pattern, "")
		return false, nil, err
	}
	// APR literal components can contain backslashes or unmatched brackets.
	if !s.hasMeta(leaf) {
		if leaf == "" || leaf == "." || leaf == ".." {
			return true, []string{leaf}, nil
		}
		return true, nil, nil
	}
	if _, err := s.match(leaf, ""); err != nil {
		return false, nil, err
	}
	for _, name := range []string{".", ".."} {
		matched, err := s.match(leaf, name)
		if err != nil {
			return false, nil, err
		}
		if matched {
			steps = append(steps, name)
		}
	}
	return false, steps, nil
}

func checkedPathGlob(pattern string, depth int, syntax pathGlobSyntax, fs pathGlobFS) ([]string, bool) {
	// Keep filepath.Glob's bound against stack exhaustion from configuration.
	const pathSeparatorsLimit = 10000
	if depth == pathSeparatorsLimit {
		return nil, false
	}
	if InJailMount(pattern) {
		return nil, true
	}
	if !syntax.hasMeta(pattern) {
		if _, err := fs.Lstat(pattern); err != nil {
			return nil, webRootAbsent(err)
		}
		return []string{pattern}, true
	}
	dir, leaf := filepath.Split(pattern)
	literal, steps, err := syntax.directorySteps(pattern, leaf)
	if err != nil {
		return nil, false
	}
	if dir == "" {
		dir = "."
	} else if dir != string(filepath.Separator) {
		dir = strings.TrimSuffix(dir, string(filepath.Separator))
	}
	parents, complete := checkedPathGlob(dir, depth+1, syntax, fs)
	var matches []string
	for _, parent := range parents {
		info, err := fs.Stat(parent)
		if err != nil {
			complete = complete && webRootAbsent(err)
			continue
		}
		if !info.IsDir() {
			continue
		}
		for _, step := range steps {
			matches = append(matches, syntax.join(parent, step))
		}
		if literal && len(steps) != 0 {
			continue
		}
		entries, err := readScanDirIn(fs, parent)
		if err != nil {
			complete = complete && webRootAbsent(err)
		}
		for _, entry := range entries {
			// Matching would unescape backslashes in literal Apache names.
			matched := leaf == entry.Name()
			if !literal {
				matched, err = syntax.match(leaf, entry.Name())
				if err != nil {
					return nil, false
				}
			}
			if matched {
				matches = append(matches, syntax.join(parent, entry.Name()))
			}
		}
	}
	return matches, complete
}

func webRootAbsent(err error) bool {
	return os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR)
}
