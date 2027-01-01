//go:build linux

package daemon

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	csmlog "github.com/pidginhost/csm/internal/log"
)

// mountEntry is one /proc/self/mountinfo line. Dev uses the stat(2)
// encoding; Root is the directory of the superblock this mount shows.
type mountEntry struct {
	Dev        uint64
	Root       string
	MountPoint string
}

func readMountinfo() ([]mountEntry, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return parseMountinfo(f)
}

func parseMountinfo(r io.Reader) ([]mountEntry, error) {
	var mounts []mountEntry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		// Mountinfo uses ASCII spaces between fields. Unicode whitespace
		// is literal path data, including in bind mount roots.
		fields := strings.FieldsFunc(sc.Text(), func(r rune) bool { return r == ' ' })
		if len(fields) < 5 {
			return nil, fmt.Errorf("mountinfo line has %d fields", len(fields))
		}
		major, minor, ok := strings.Cut(fields[2], ":")
		if !ok {
			return nil, fmt.Errorf("mountinfo device %q", fields[2])
		}
		maj, err := strconv.ParseUint(major, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("mountinfo device %q: %w", fields[2], err)
		}
		mnr, err := strconv.ParseUint(minor, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("mountinfo device %q: %w", fields[2], err)
		}
		mounts = append(mounts, mountEntry{
			Dev:        unix.Mkdev(uint32(maj), uint32(mnr)),
			Root:       unescapeMountinfo(fields[3]),
			MountPoint: unescapeMountinfo(fields[4]),
		})
	}
	return mounts, sc.Err()
}

// unescapeMountinfo reverses the kernel's octal escaping of space, tab,
// newline and backslash in mountinfo paths.
func unescapeMountinfo(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// bpfPlacementMounts returns the mounts the BPF backend joins kernel paths
// under, and the watch roots spelled as those joined paths spell them.
func bpfPlacementMounts(all []mountEntry, roots []watchRootMark) ([]mountEntry, []watchRootMark, error) {
	roots, err := resolveWatchRootLinks(roots)
	if err != nil {
		return nil, nil, err
	}
	return placementMounts(all, roots), roots, nil
}

// resolveWatchRootLinks returns a copy of roots with symlinks resolved.
// statDevice and fanotify_mark follow watch-root symlinks, but mountinfo
// and the paths placement events resolve to never contain those aliases.
func resolveWatchRootLinks(roots []watchRootMark) ([]watchRootMark, error) {
	resolved := slices.Clone(roots)
	for i := range resolved {
		// Discovery already pinned a canonical name. Following a new alias
		// here could transfer the watch to a different tenant.
		if resolved[i].discovered {
			continue
		}
		path, err := filepath.EvalSymlinks(resolved[i].path)
		if err != nil {
			return nil, fmt.Errorf("resolve watch root %s: %w", resolved[i].path, err)
		}
		resolved[i].path = path
	}
	return resolved, nil
}

// placementMounts picks the mount showing each watch root, whether it shows
// the whole superblock or one directory: systemd binds every ReadWritePaths
// entry of the unit over itself, so /home on the root disk is such a bind.
// Even on one device, admission and child mounts depend on the mount path.
// The fanotify backend needs the same mount, so it covers no further root.
func placementMounts(all []mountEntry, roots []watchRootMark) []mountEntry {
	var picked []mountEntry
	seen := make(map[mountEntry]bool)
	for _, r := range roots {
		best := placementVisibleMount(all, r)
		if best >= 0 && !seen[all[best]] {
			seen[all[best]] = true
			picked = append(picked, all[best])
		}
	}
	return picked
}

// placementVisibleMount returns the mount that shows root, if it is on the
// root's recorded device. A deeper mount hides its ancestors even when it
// shows a different device, so the device is checked last: filtering on it
// first would treat a hidden mount as usable.
func placementVisibleMount(all []mountEntry, root watchRootMark) int {
	best := visibleMount(all, root.path)
	if best < 0 || all[best].Dev != root.device {
		return -1
	}
	return best
}

// visibleMount returns the index of the mount that shows path: the deepest
// mount point above it, the later of two at one point being on top.
func visibleMount(all []mountEntry, path string) int {
	best := -1
	for i, m := range all {
		if pathWithin(path, m.MountPoint) && (best < 0 || len(m.MountPoint) >= len(all[best].MountPoint)) {
			best = i
		}
	}
	return best
}

func pathWithin(path, dir string) bool {
	return dir == "/" || path == dir || strings.HasPrefix(path, dir+"/")
}

// A directory move may put a whole site in place. Index parents as
// well as roots so even a miss costs only the event path's depth.
type placementRootIndex struct {
	roots   map[string]bool
	parents map[string]bool
}

func indexPlacementRoots(roots []watchRootMark, allParents bool) placementRootIndex {
	idx := placementRootIndex{roots: make(map[string]bool, len(roots)), parents: make(map[string]bool)}
	for _, r := range roots {
		path := filepath.Clean(r.path)
		idx.roots[path] = true
		if allParents || r.discovered {
			for path != "/" && path != "." {
				path = filepath.Dir(path)
				if idx.parents[path] {
					break
				}
				idx.parents[path] = true
			}
		}
	}
	return idx
}

func (idx placementRootIndex) contains(path string, isDir bool) bool {
	if isDir && idx.parents[path] {
		return true
	}
	for {
		if idx.roots[path] {
			return true
		}
		parent := filepath.Dir(path)
		if parent == path {
			return false
		}
		path = parent
	}
}

// resolvePlacementPaths returns every distinct path at which mounts show the
// entry whose leaf-first names lead up to the superblock root of dev. A mount
// of a subdirectory shows only names below its root.
func resolvePlacementPaths(dev uint64, leafFirst []string, mounts []mountEntry) []string {
	if len(leafFirst) == 0 {
		return nil
	}
	names := slices.Clone(leafFirst)
	slices.Reverse(names)
	inner := "/" + strings.Join(names, "/")
	var paths []string
	for _, m := range mounts {
		if m.Dev != dev || !pathWithin(inner, m.Root) {
			continue
		}
		path := filepath.Join(m.MountPoint, strings.TrimPrefix(inner, m.Root))
		if !slices.Contains(paths, path) {
			paths = append(paths, path)
		}
	}
	return paths
}

const placementUnresolvedCheck = "placement_unresolved_realtime"

// placementFromRaw turns a kernel record into one event for each watched
// mount that shows it; none when it landed outside them all, which the
// per-device kernel filter cannot tell. A record whose path cannot be rebuilt
// is reported and returns false: nesting deeper than the kernel walk would
// otherwise hide a file.
func (fm *FileMonitor) placementFromRaw(raw PlacementRawEvent, mounts []mountEntry, at time.Time) ([]placementEvent, bool) {
	dev := userDeviceID(raw.Dev)
	known := slices.ContainsFunc(mounts, func(m mountEntry) bool { return m.Dev == dev })
	if raw.Truncated || len(raw.Components) == 0 || !known {
		fm.reportUnresolvedPlacement(dev, raw)
		return nil, false
	}
	var events []placementEvent
	for _, path := range resolvePlacementPaths(dev, raw.Components, mounts) {
		events = append(events, placementEvent{
			Path: path, Dev: dev, Ino: raw.Ino, IsDir: raw.IsDir,
			PID:  int32(raw.PID), // #nosec G115 -- kernel pids fit in pid_t
			Kind: placementKind(raw.Kind), At: at,
		})
	}
	return events, true
}

func (fm *FileMonitor) reportUnresolvedPlacement(dev uint64, raw PlacementRawEvent) {
	fm.reportUnresolvedOnDevice(dev, func() string {
		names := make([]string, 0, len(raw.Components)+1)
		names = append(names, "...")
		for i := len(raw.Components) - 1; i >= 0; i-- {
			names = append(names, raw.Components[i])
		}
		reason := "no watched mount shows that filesystem"
		if raw.Truncated {
			reason = "the path is deeper or longer than realtime protection follows"
		}
		return fmt.Sprintf("Realtime protection did not check it because %s. Nearest names: %s; inode %d on that device, placed by PID %d. The next deep scan covers it.",
			reason, strings.Join(names, "/"), raw.Ino, raw.PID)
	})
}

// reportUnresolvedOnDevice keys its cooldown on the device, not the names:
// a writer can make every placement unresolvable. details runs only when
// the finding is sent.
func (fm *FileMonitor) reportUnresolvedOnDevice(dev uint64, details func() string) {
	device := deviceName(dev)
	var detail string
	fm.withAlertCooldown(placementUnresolvedCheck, alert.High, time.Now(), func() {
		detail = details()
	}, func() bool {
		return fm.sendAlert(alert.High, placementUnresolvedCheck,
			fmt.Sprintf("Realtime protection could not resolve the path of a file or directory placed on device %s", device),
			detail)
	}, "dev "+device)
}

// reportUncoveredPlacementRoots names and returns roots that the running
// backend's mounts, through which it turns events into paths, do not show.
func (fm *FileMonitor) reportUncoveredPlacementRoots(all, mounts []mountEntry, roots []watchRootMark) []string {
	var uncovered []string
	for _, r := range roots {
		if i := visibleMount(all, r.path); i >= 0 && slices.Contains(mounts, all[i]) {
			continue
		}
		uncovered = append(uncovered, r.path)
		csmlog.Warn("placement: watch root is not visible through the placement mounts", "root", r.path, "device", deviceName(r.device))
		fm.sendAlert(alert.High, placementUnresolvedCheck,
			fmt.Sprintf("Realtime protection cannot see files moved or linked into %s (device %s)", r.path, deviceName(r.device)),
			"Realtime protection resolves placements on this filesystem through a mount that does not show this watch root, so it cannot match them to this location. The deep scan covers them.")
	}
	return uncovered
}

// reportUnmarkablePlacementRoots raises one Warning per start for the roots
// whose filesystem this kernel cannot watch for placements, a kernel limit
// and not a fault, and returns them.
func (fm *FileMonitor) reportUnmarkablePlacementRoots(all, skipped []mountEntry, watched []watchRootMark) []string {
	var roots []string
	for _, r := range watched {
		if i := placementVisibleMount(all, r); i >= 0 && slices.Contains(skipped, all[i]) {
			roots = append(roots, r.path)
		}
	}
	if len(roots) == 0 {
		return nil
	}
	csmlog.Warn("placement: kernel cannot watch these roots for moved or linked files", "roots", strings.Join(roots, ", "))
	noun := "watch roots"
	if len(roots) == 1 {
		noun = "watch root"
	}
	fm.sendAlert(alert.Warning, placementUnresolvedCheck,
		fmt.Sprintf("Realtime protection cannot see files moved or linked into %d %s on this kernel", len(roots), noun),
		fmt.Sprintf("This kernel cannot report renames and hard links on the filesystems of: %s. Files moved or linked there are checked by the deep scan.", strings.Join(roots, ", ")))
	return roots
}

func deviceName(dev uint64) string {
	return fmt.Sprintf("%d:%d", unix.Major(dev), unix.Minor(dev))
}
