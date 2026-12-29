package checks

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/pidginhost/csm/internal/safepath"
)

var errCMSOutsideHome = errors.New("site directory leads outside its account")
var errCMSNotDirectory = errors.New("site name refers to a file")

// Choose the registered name even on a linked partition. The CMS walk
// checks the route before entering it. Stat here would follow every link
// before we had determined which account controls it.
func cmsAccountHome(account string) string {
	roots := accountHomeRoots()
	if home := defaultUIDCache.HomeDir(account); siblingAccountHome(roots, account, home) && validateAccountRegistration(account) == nil {
		return home
	}
	if len(roots) > 1 {
		for _, root := range roots {
			home := filepath.Join(root, account)
			if InJailMount(home) {
				continue
			}
			if _, err := resolveAccountHome(home); !errors.Is(err, os.ErrNotExist) {
				return home
			}
		}
	}
	home := defaultAccountHome(roots, account)
	if InJailMount(home) {
		return ""
	}
	return home
}

// The operator controls the names in a volume, including links to other
// homes. Its physical path is also a boundary, even for a numbered volume
// that the platform has not listed.
type cmsHomeWalk struct {
	volumes []string
	links   int
	open    bool // someone else may replace a directory passed so far
}

func resolveAccountHome(home string) (string, error) {
	roots := accountHomeRoots()
	w := cmsHomeWalk{volumes: slices.Clone(roots)}
	if potentialAccountRoot(roots, home) {
		return w.resolve("/", home, false)
	}
	// A link may spell another volume by its physical path.
	for _, root := range roots {
		if root != filepath.Dir(home) {
			other := cmsHomeWalk{volumes: slices.Clone(roots)}
			if dir, err := other.resolve("/", root, false); err == nil && dir != root {
				w.volumes = append(w.volumes, dir)
			}
		}
	}
	// A link in a parent of the volume can change its name before
	// the walk reaches it. Record the actual boundary in either case.
	volume, err := w.resolve("/", filepath.Dir(home), false)
	if err != nil {
		return "", err
	}
	if !slices.Contains(w.volumes, volume) {
		w.volumes = append(w.volumes, volume)
	}
	return w.resolve(volume, filepath.Base(home), true)
}

// Resolve each link before consuming the next component. Checking only the
// final path loses an account crossed on the way, including before "..".
func (w *cmsHomeWalk) resolve(dir, target string, home bool) (string, error) {
	if filepath.IsAbs(target) {
		dir = "/"
	}
	parts := strings.FieldsFunc(target, func(r rune) bool { return r == '/' })
	parts = slices.DeleteFunc(parts, func(p string) bool { return p == "." })
	for i, part := range parts {
		if part == ".." {
			dir = filepath.Dir(dir)
			continue
		}
		last := home && i == len(parts)-1
		path := filepath.Join(dir, part)
		if InJailMount(path) || !last && potentialAccountRoot(w.volumes, dir) {
			return "", os.ErrInvalid
		}
		info, err := osFS.Lstat(path)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			w.links++
			if w.open || !fileOwnerTrusted(info) || w.links > 40 {
				return "", os.ErrInvalid
			}
			link, err := osFS.Readlink(path)
			if err != nil {
				return "", errFileChanged
			}
			dir, err = w.resolve(dir, link, last)
			if err != nil {
				return "", err
			}
			if potentialAccountRoot(w.volumes, path) {
				w.volumes = append(w.volumes, dir)
			}
			continue
		}
		if !info.IsDir() {
			return "", &os.PathError{Op: "stat", Path: path, Err: syscall.ENOTDIR}
		}
		if !fileOwnerTrusted(info) {
			open := !last
			if last {
				// A sticky parent protects operator-owned entries only.
				parent, err := osFS.Lstat(dir)
				if err != nil {
					return "", err
				}
				open = parent.Mode().Perm()&0o022 != 0
			}
			w.open = w.open || open
		} else if !last && info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			w.open = true
		}
		// Only a link needs a protected route. A home in its own place is
		// read there, as any other scan reads it.
		if w.open && w.links > 0 {
			return "", os.ErrInvalid
		}
		dir = path
	}
	if dir == "/" || home && (potentialAccountRoot(w.volumes, dir) || slices.ContainsFunc(w.volumes, func(root string) bool {
		return isPathWithinOrEqual(root, dir)
	})) {
		return "", os.ErrInvalid
	}
	return dir, nil
}

// openAccountDirectory refuses a link below the account directory.
func openAccountDirectory(path string) (*tenantDirectory, error) {
	home := RemediationAccountBoundary(filepath.Join(path, "x"))
	if home == "" {
		if !potentialAccountRoot(accountHomeRoots(), path) {
			return openTenantDirectory(path)
		}
		home = path
	}
	resolved, err := resolveAccountHome(home)
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(home, path)
	if err != nil {
		return nil, err
	}
	return openTenantDirectory(filepath.Join(resolved, rel))
}

// Keep the logical home for attribution and the real home for absolute
// links made on the destination disk. All lookups below it are relative
// to the same descriptor, including while resolving a chain of aliases.
type cmsHome struct {
	logical, physical string
	*safepath.Dir
}

func openCMSHome(home string) (*cmsHome, error) {
	physical, err := resolveAccountHome(home)
	if err != nil {
		return nil, err
	}
	// A writable volume can change after the walk. The physical path
	// must still consist entirely of directories when we pin the home.
	root, err := safepath.OpenDirNoFollow(physical)
	if err != nil {
		return nil, err
	}
	return &cmsHome{logical: home, physical: physical, Dir: root}, nil
}

// Discovery retains the account name, while PHP uses the physical
// directory for relative includes. Both must agree on the site.
func resolveCMSSite(home, rel string) (logical, physical string, err error) {
	h, err := openCMSHome(home)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", "", fmt.Errorf("%w: %w", errWPDocrootMissing, err)
		}
		return "", "", err
	}
	defer func() { _ = h.Close() }()
	dir, err := h.directory(rel)
	if err != nil {
		return "", "", err
	}
	return filepath.Join(home, dir), filepath.Join(h.physical, dir), nil
}

// A shared home can have several absolute names. Only the operator's
// part of an alternate name may be resolved outside the pinned home.
// Do not look up any descendants until the home itself agrees.
func (h *cmsHome) siteTarget(target string) (string, error) {
	for _, home := range []string{h.logical, h.physical} {
		if rest, ok := strings.CutPrefix(target+"/", home+"/"); ok {
			return rest, nil
		}
	}
	roots := accountHomeRoots()
	parent := "/"
	for target != "" {
		part, rest, _ := strings.Cut(target, "/")
		target = rest
		switch part {
		case "", ".":
			continue
		case "..":
			// A relative link may climb past the volume and come back
			// by another name. Only the physical ancestors of the
			// pinned home are already known to contain no links.
			if !isPathWithinOrEqual(h.physical, parent) {
				return "", errCMSOutsideHome
			}
			parent = filepath.Dir(parent)
			continue
		}
		path := filepath.Join(parent, part)
		if potentialAccountRoot(roots, parent) || parent == filepath.Dir(h.physical) {
			physical, err := resolveAccountHome(path)
			if err == nil && physical == h.physical {
				return rest, nil
			}
			if rest == "" && parent == filepath.Dir(h.logical) && webRootAbsent(err) {
				return "", errCMSNotDirectory
			}
			break
		}
		parent = path
	}
	return "", errCMSOutsideHome
}

// siteLink returns an empty target for a directory. Only the next name
// may be a link. A previously checked parent may have changed since then.
func (h *cmsHome) siteLink(dir, name string) (string, error) {
	parent := h.Dir
	if dir != "." {
		var err error
		parent, err = h.Walk(dir)
		if err != nil {
			return "", err
		}
		defer func() { _ = parent.Close() }()
	}
	info, err := parent.Stat(name)
	if errors.Is(err, syscall.ELOOP) {
		target, linkErr := parent.Readlink(name)
		if linkErr != nil {
			return "", errFileChanged
		}
		return target, nil
	}
	if err == nil && !info.IsDir() {
		return "", errCMSNotDirectory
	}
	return "", err
}

func (h *cmsHome) directory(rel string) (string, error) {
	dir := "."
	links := 0
	var err error
	for rel != "" {
		part, rest, _ := strings.Cut(rel, "/")
		rel = rest
		switch part {
		case "", ".":
			continue
		case "..":
			if dir == "." {
				rel, err = h.siteTarget(filepath.Dir(h.physical) + "/" + rel)
				if err != nil {
					return "", err
				}
				continue
			}
			dir = filepath.Dir(dir)
			continue
		}
		entry := filepath.Join(dir, part)
		if InJailMount(filepath.Join(h.logical, entry)) {
			return "", errCMSOutsideHome
		}
		target, err := h.siteLink(dir, part)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", fmt.Errorf("%w: %w", errWPDocrootMissing, err)
			}
			return "", err
		}
		if target == "" {
			dir = entry
			continue
		}
		links++
		if links > 40 {
			return "", &os.PathError{Op: "readlink", Path: entry, Err: syscall.ELOOP}
		}
		if filepath.IsAbs(target) {
			target, err = h.siteTarget(target)
			if err != nil {
				return "", err
			}
			dir = "."
		}
		// Cleaning the target first can discard a link before "..".
		rel = target + "/" + rel
	}
	return dir, nil
}
