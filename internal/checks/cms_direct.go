package checks

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// filepath.Glob follows directory links before the caller can check them.
// Expand only the site component, then probe the marker in the pinned
// directory. Injected filesystems provide their own matches.
func (index *cmsInventory) directMatches(ctx context.Context, d *wpDiscovery, pattern, marker string) ([]string, error) {
	if _, production := osFS.(realOS); !production || marker == "" {
		return accountHomeGlob(pattern)
	}
	_, suffix, _ := strings.Cut(pattern, "/")
	site := strings.TrimSuffix(suffix, "/"+marker)
	var matches []string
	for _, home := range index.homes {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		h, err := openCMSHome(home)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				d.addUnread(home)
			}
			continue
		}
		matches = h.matches(ctx, d, site, marker, matches)
		_ = h.Close()
	}
	slices.Sort(matches)
	return matches, nil
}

func (h *cmsHome) matches(ctx context.Context, d *wpDiscovery, site, marker string, matches []string) []string {
	resolve := func(name string) string {
		rel, err := h.directory(name)
		if err == nil {
			return filepath.Join(h.logical, rel)
		}
		if errors.Is(err, errWPDocrootMissing) || errors.Is(err, errCMSNotDirectory) ||
			errors.Is(err, errCMSOutsideHome) && nonDocRootDirs[name] {
			return ""
		}
		path := filepath.Join(h.logical, name)
		if marker == "wp-config.php" {
			d.addUnresolved(path)
		} else {
			d.addUnread(path)
		}
		return ""
	}
	probe := func(name string) {
		root := resolve(name)
		if root == "" {
			return
		}
		_, err := cmsMarkerInfo(root, marker)
		if errors.Is(err, os.ErrNotExist) {
			if alias := filepath.Join(h.logical, name); root != alias && root != h.logical {
				d.addAlias(root, alias)
			}
			return
		}
		if err != nil || root == h.logical {
			d.addUnread(root)
			d.addUnread(filepath.Join(h.logical, name))
			return
		}
		matches = append(matches, filepath.Join(h.logical, name, marker))
	}
	if filepath.Base(site) != "*" {
		probe(site)
		return matches
	}
	parent := filepath.Dir(site)
	dir := resolve(parent)
	if dir == "" {
		return matches
	}
	entries, err := cmsReadDir(ctx, dir, cmsAccountEntryLimit)
	if errors.Is(err, io.ErrShortBuffer) {
		d.skipped = append(d.skipped, skippedDir{dir + "/", dir})
	} else if err != nil {
		d.addUnread(dir)
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			break
		}
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			probe(filepath.Join(parent, entry.Name()))
		}
	}
	return matches
}
