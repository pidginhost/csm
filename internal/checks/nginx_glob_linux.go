package checks

import (
	"errors"
	"io"
	"os"
)

// Charge the actual directory walk, including branches that produce no
// matches. Expanding a glob first would let it exhaust memory before the
// reader could check its budget.
type nginxBackendGlob struct {
	in *nginxBackendInput
}

func (in *nginxBackendInput) Glob(pattern string, syntax pathGlobSyntax) ([]string, error) {
	if in.lookups <= 0 || len(pattern) > 4096 {
		return nil, errNginxLimit
	}
	syntax.discovery = true
	matches, complete := checkedPathGlob(pattern, 0, syntax, nginxBackendGlob{in})
	if !complete {
		return nil, errWebConfigUnlisted
	}
	in.paths.globs = append(in.paths.globs, pattern)
	return matches, nil
}

// All lookups during expansion are directory lookups. A linked directory
// must be refused even when the link points to a missing target.
func (g nginxBackendGlob) Lstat(path string) (os.FileInfo, error) { return g.Stat(path) }

func (g nginxBackendGlob) Stat(path string) (os.FileInfo, error) {
	g.in.lookups--
	if g.in.lookups < 0 {
		return nil, errNginxLimit
	}
	dir, _, err := walkTrustedWebConfigDir(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	info, err := dir.Info()
	if err == nil && info.ModTime().After(g.in.changed) {
		g.in.changed = info.ModTime()
	}
	return info, err
}

func (g nginxBackendGlob) ReadDir(path string) ([]os.DirEntry, error) {
	g.in.lookups--
	if g.in.lookups < 0 {
		return nil, errNginxLimit
	}
	dir, _, err := walkTrustedWebConfigDir(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	entries, err := dir.ReadDirN(g.in.lookups + 1)
	g.in.lookups -= len(entries)
	if g.in.lookups < 0 {
		return nil, errNginxLimit
	}
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return entries, err
}
