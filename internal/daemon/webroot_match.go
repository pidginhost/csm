package daemon

import (
	"path/filepath"
	"strings"

	"github.com/pidginhost/csm/internal/checks"
)

// maxWebRootGlobs bounds the per-call glob table kept on the stack. Hosts
// configure a handful of account and document root globs; a longer list
// still matches correctly, through the unfiltered path.
const maxWebRootGlobs = 16

// matchWebRootGlob is indirected so tests can count glob matches.
var matchWebRootGlob = filepath.Match

// webRootSet is a root pattern set captured once. Its literal roots, such
// as the sites discovery names, are looked up through the path's ancestors,
// so a write costs its depth however many sites a host serves. Only the
// globs go through filepath.Match.
type webRootSet struct {
	patterns []string
	literal  *checks.DocrootIndex
	globs    []string
}

func newWebRootSet(patterns []string) webRootSet {
	s := webRootSet{patterns: patterns}
	var literal []string
	for _, pattern := range patterns {
		if root, ok := literalWebRoot(pattern); ok {
			literal = append(literal, root)
		} else {
			s.globs = append(s.globs, pattern)
		}
	}
	if len(literal) > 0 {
		s.literal = checks.NewDocrootIndex(literal)
	}
	return s
}

// matches answers as pathMatchesWebRootPatterns over all the patterns, for
// the clean absolute paths file events carry.
func (s webRootSet) matches(path string) bool {
	return s.literal.Lookup(path) != "" || pathMatchesWebRootPatterns(path, s.globs)
}

// literalWebRoot unescapes a pattern without glob characters. "/", relative
// and unclean results stay globs: the index cannot answer for them as
// filepath.Match does.
func literalWebRoot(pattern string) (string, bool) {
	clean := filepath.Clean(pattern)
	if !filepath.IsAbs(clean) || clean == "/" {
		return "", false
	}
	root, meta := globPrefix(clean)
	return root, !meta && filepath.Clean(root) == root
}

// globPrefix unescapes pattern up to its first glob character, as
// filepath.Match reads escapes. meta reports that one, or a dangling
// escape, ended it.
func globPrefix(pattern string) (prefix string, meta bool) {
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		switch c := pattern[i]; c {
		case '\\':
			if i+1 == len(pattern) {
				return b.String(), true
			}
			i++
			b.WriteByte(pattern[i])
		case '*', '?', '[':
			return b.String(), true
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), false
}

// pathMatchesWebRootPatterns reports whether any directory containing path,
// from its parent up to the root, matches one of the root globs.
//
// It runs for every watched write that reaches the account and document root
// tests, so it avoids matching a glob against a directory it cannot match: a
// glob with no character class and no escape matches only a name with as many
// separators as itself, because its wildcards never match one. A glob with a
// class or an escape may match a separator and is tried at every level.
func pathMatchesWebRootPatterns(path string, patterns []string) bool {
	if len(patterns) > maxWebRootGlobs {
		return matchWebRootsAtEveryLevel(path, patterns)
	}
	var globs [maxWebRootGlobs]string
	var depths [maxWebRootGlobs]int
	for i, pattern := range patterns {
		globs[i] = filepath.Clean(pattern)
		depths[i] = -1
		if !strings.ContainsAny(globs[i], `[\`) {
			depths[i] = strings.Count(globs[i], "/")
		}
	}
	dir := filepath.Clean(filepath.Dir(path))
	depth := strings.Count(dir, "/")
	for {
		for i := range patterns {
			if depths[i] >= 0 && depths[i] != depth {
				continue
			}
			if matched, err := matchWebRootGlob(globs[i], dir); err == nil && matched {
				return true
			}
		}
		// dir is clean, so its parent is the prefix before the last
		// separator; filepath.Dir would clean each one again.
		switch i := strings.LastIndexByte(dir, '/'); {
		case i > 0:
			dir, depth = dir[:i], depth-1
		case dir == "/" || dir == ".":
			return false
		case i == 0:
			dir, depth = "/", 1
		default:
			dir, depth = ".", 0
		}
	}
}

func matchWebRootsAtEveryLevel(path string, patterns []string) bool {
	dir := filepath.Clean(filepath.Dir(path))
	for {
		for _, pattern := range patterns {
			if matched, err := matchWebRootGlob(filepath.Clean(pattern), dir); err == nil && matched {
				return true
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}
