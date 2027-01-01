//go:build linux

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
)

func TestResolvePlacementPathsUsesWholeFilesystemMount(t *testing.T) {
	home := unix.Mkdev(259, 3)
	mounts := []mountEntry{
		// A cage binds one site directory of the same superblock first.
		{Dev: home, Root: "/user/public_html", MountPoint: "/var/cage/user/public_html"},
		{Dev: home, Root: "/", MountPoint: "/home"},
		{Dev: unix.Mkdev(8, 2), Root: "/", MountPoint: "/"},
	}
	got := resolvePlacementPaths(home, []string{"shell.php", "other", "user"}, mounts)
	if want := []string{"/home/user/other/shell.php"}; !slices.Equal(got, want) {
		t.Fatalf("resolved %q, want %q", got, want)
	}
	got = resolvePlacementPaths(unix.Mkdev(8, 2), []string{"x.php", "tmp"}, mounts)
	if want := []string{"/tmp/x.php"}; !slices.Equal(got, want) {
		t.Fatalf("root filesystem resolved %q, want %q", got, want)
	}
}

func TestResolvePlacementPathsWithoutAMountShowingThePath(t *testing.T) {
	dev := unix.Mkdev(253, 5)
	mounts := []mountEntry{{Dev: dev, Root: "/user/public_html", MountPoint: "/var/cage/user/public_html"}}
	if got := resolvePlacementPaths(dev, []string{"x.php"}, mounts); len(got) != 0 {
		t.Fatalf("path outside the bind resolved to %q", got)
	}
	if got := resolvePlacementPaths(unix.Mkdev(9, 9), []string{"x.php"}, mounts); len(got) != 0 {
		t.Fatalf("unknown device resolved to %q", got)
	}
	if got := resolvePlacementPaths(dev, nil, []mountEntry{{Dev: dev, Root: "/", MountPoint: "/home"}}); len(got) != 0 {
		t.Fatalf("an event without names resolved to the mount itself: %q", got)
	}
}

// systemdGrantMountinfo is what the packaged unit leaves the daemon with when
// /home and /var/tmp are on the root disk: ProtectSystem=strict with
// ReadWritePaths binds each granted path over itself, a configured site below
// /home included.
const systemdGrantMountinfo = `22 1 252:1 / / ro,relatime - ext4 /dev/vda1 rw
30 22 252:1 /home /home rw,relatime - ext4 /dev/vda1 rw
31 22 252:1 /var/tmp /var/tmp rw,relatime - ext4 /dev/vda1 rw
32 22 0:40 / /tmp rw - tmpfs tmpfs rw
33 30 252:1 /home/shop/htdocs /home/shop/htdocs rw,relatime - ext4 /dev/vda1 rw
`

func systemdGrantMounts(t *testing.T) (all []mountEntry, roots []watchRootMark) {
	t.Helper()
	all, err := parseMountinfo(strings.NewReader(systemdGrantMountinfo))
	if err != nil {
		t.Fatal(err)
	}
	disk, tmp := unix.Mkdev(252, 1), unix.Mkdev(0, 40)
	return all, []watchRootMark{{path: "/home", device: disk}, {path: "/tmp", device: tmp}, {path: "/var/tmp", device: disk}, {path: "/home/shop/htdocs", device: disk, discovered: true}}
}

// The unit's own binds must not cost the sites their realtime coverage.
func TestPlacementCoversRootsTheUnitBindsOverThemselves(t *testing.T) {
	alerts := make(chan alert.Finding, 8)
	fm := placementTestMonitor(alerts)
	all, roots := systemdGrantMounts(t)
	mounts := placementMounts(all, roots)
	if want := []mountEntry{all[1], all[3], all[2], all[4]}; !slices.Equal(mounts, want) {
		t.Fatalf("placement mounts %+v, want each root's own mount %+v", mounts, want)
	}
	if uncovered := fm.reportUncoveredPlacementRoots(all, mounts, roots, nil); len(uncovered) != 0 {
		t.Errorf("uncovered roots %v, want none", uncovered)
	}
	if found := unresolvedPlacementFindings(t, alerts); len(found) != 0 {
		t.Errorf("covered roots reported: %+v", found)
	}
	for _, tc := range []struct {
		leafFirst []string
		want      string
	}{
		{[]string{"shell.php", "public_html", "user", "home"}, "/home/user/public_html/shell.php"},
		{[]string{"x.php", "tmp", "var"}, "/var/tmp/x.php"},
		{[]string{"x.php", "htdocs", "shop", "home"}, "/home/shop/htdocs/x.php"},
		{[]string{"home"}, "/home"},
		// A name that only starts like the mount's root is another directory.
		{[]string{"x.php", "home2"}, ""},
		{[]string{"passwd", "etc"}, ""},
	} {
		got := resolvePlacementPaths(unix.Mkdev(252, 1), tc.leafFirst, mounts)
		if tc.want == "" && len(got) != 0 || tc.want != "" && !slices.Equal(got, []string{tc.want}) {
			t.Errorf("%v resolved to %q, want %q", tc.leafFirst, got, tc.want)
		}
	}
}

// A bind may show a directory under another name. The path the daemon can
// open is the mount's, not the one the kernel walked.
func TestResolvePlacementPathsTranslatesARenamedBind(t *testing.T) {
	dev := unix.Mkdev(8, 2)
	mounts := []mountEntry{
		{Dev: dev, Root: "/data/site", MountPoint: "/srv/site"},
		{Dev: dev, Root: "/", MountPoint: "/"},
	}
	got := resolvePlacementPaths(dev, []string{"x.php", "site", "data"}, mounts)
	if want := []string{"/srv/site/x.php", "/data/site/x.php"}; !slices.Equal(got, want) {
		t.Fatalf("resolved %q, want both watched views %q", got, want)
	}
}

// A whole mount and a bind of one directory over itself spell one path. One
// event must not be analysed twice.
func TestResolvePlacementPathsJoinsEachPathOnce(t *testing.T) {
	all, _ := systemdGrantMounts(t)
	got := resolvePlacementPaths(all[0].Dev, []string{"x.php", "user", "home"}, all)
	if want := []string{"/home/user/x.php"}; !slices.Equal(got, want) {
		t.Fatalf("resolved %q, want %q once", got, want)
	}
}

// The kernel filter is per device, so with sites on the root disk it reports
// every rename on that disk. One outside the watched mounts is not a gap.
func TestPlacementOutsideWatchedMountsIsNotReported(t *testing.T) {
	alerts := make(chan alert.Finding, 8)
	fm := placementTestMonitor(alerts)
	all, roots := systemdGrantMounts(t)
	raw := PlacementRawEvent{Kind: 1, Dev: kernelDeviceID(unix.Mkdev(252, 1)), Ino: 3, Components: []string{"ibdata1", "mysql", "lib", "var"}}
	events, ok := fm.placementFromRaw(raw, placementMounts(all, roots), time.Now())
	if !ok || len(events) != 0 {
		t.Fatalf("placement outside the watched mounts = %+v, %v; want resolved to nothing", events, ok)
	}
	if found := unresolvedPlacementFindings(t, alerts); len(found) != 0 {
		t.Fatalf("placement outside the watched mounts reported: %+v", found)
	}
}

func TestParseMountinfo(t *testing.T) {
	const info = `22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
40 22 259:300 / /home rw,relatime shared:20 master:3 - xfs /dev/nvme0n1p1 rw
41 22 259:300 /user/public_html /var/cage/a\040b rw - xfs /dev/nvme0n1p1 rw
`
	got, err := parseMountinfo(strings.NewReader(info))
	if err != nil {
		t.Fatal(err)
	}
	want := []mountEntry{
		{Dev: unix.Mkdev(8, 2), Root: "/", MountPoint: "/"},
		{Dev: unix.Mkdev(259, 300), Root: "/", MountPoint: "/home"},
		{Dev: unix.Mkdev(259, 300), Root: "/user/public_html", MountPoint: "/var/cage/a b"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("parsed %+v\nwant   %+v", got, want)
	}
	if _, err := parseMountinfo(strings.NewReader("22 1 8:2 /\n")); err == nil {
		t.Error("short mountinfo line parsed")
	}
}

func TestPlacementMountsPicksTheMountHoldingEachWatchRoot(t *testing.T) {
	root, home := unix.Mkdev(8, 2), unix.Mkdev(259, 3)
	all := []mountEntry{
		{Dev: root, Root: "/", MountPoint: "/"},
		// A whole-superblock view elsewhere must not win over the mount the
		// watch root lives on: admission rules match the real site path.
		{Dev: home, Root: "/", MountPoint: "/mnt/view"},
		{Dev: home, Root: "/", MountPoint: "/home"},
		{Dev: home, Root: "/user", MountPoint: "/var/cage/user"},
		{Dev: unix.Mkdev(0, 40), Root: "/", MountPoint: "/run"},
	}
	roots := []watchRootMark{
		{path: "/home", device: home},
		{path: "/home/user/public_html", device: home, coveredBy: "/home"},
		{path: "/var/www", device: root},
		// A root on a device no mount shows has nothing to join under.
		{path: "/srv/bound", device: unix.Mkdev(253, 1)},
	}
	got := placementMounts(all, roots)
	want := []mountEntry{
		{Dev: home, Root: "/", MountPoint: "/home"},
		{Dev: root, Root: "/", MountPoint: "/"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("placement mounts %+v\nwant %+v", got, want)
	}
}

func unresolvedPlacementFindings(t *testing.T, alerts chan alert.Finding) []alert.Finding {
	t.Helper()
	var out []alert.Finding
	for {
		select {
		case f := <-alerts:
			if f.Check == "placement_unresolved_realtime" {
				out = append(out, f)
			}
		default:
			return out
		}
	}
}

// Nesting a site deeper than the kernel walk follows must not hide a placed
// file silently: realtime says what it could not see.
func TestTruncatedPlacementRaisesFinding(t *testing.T) {
	alerts := make(chan alert.Finding, 8)
	fm := placementTestMonitor(alerts)
	home := unix.Mkdev(259, 3)
	mounts := []mountEntry{{Dev: home, Root: "/", MountPoint: "/home"}}
	raw, err := decodePlacementEvent(placementRecord(1, 0, 1, 77, kernelDeviceID(home), 12, "shell.php", "d63", "d62"))
	if err != nil {
		t.Fatal(err)
	}
	if ev, ok := fm.placementFromRaw(raw, mounts, time.Now()); ok {
		t.Fatalf("truncated placement resolved to %+v", ev)
	}
	found := unresolvedPlacementFindings(t, alerts)
	if len(found) != 1 {
		t.Fatalf("findings %+v, want one", found)
	}
	f := found[0]
	if f.Severity != alert.High || !strings.Contains(f.Message, "259:3") ||
		!strings.Contains(f.Details, ".../d62/d63/shell.php") || !strings.Contains(f.Details, "deep scan") ||
		!strings.Contains(f.Details, "inode 12") || !strings.Contains(f.Details, "PID 77") {
		t.Fatalf("finding does not name the device, the partial path and the fallback: %+v", f)
	}
	// Every placement can be made unresolvable, so the device shares one cooldown.
	raw.Components = []string{"other.php", "d63", "d62"}
	if _, ok := fm.placementFromRaw(raw, mounts, time.Now()); ok {
		t.Fatal("second truncated placement resolved")
	}
	if again := unresolvedPlacementFindings(t, alerts); len(again) != 0 {
		t.Fatalf("cooldown did not hold: %+v", again)
	}
}

func TestPlacementWithoutAMountOfItsDeviceRaisesFinding(t *testing.T) {
	alerts := make(chan alert.Finding, 8)
	fm := placementTestMonitor(alerts)
	dev := unix.Mkdev(253, 5)
	mounts := []mountEntry{{Dev: unix.Mkdev(253, 6), Root: "/", MountPoint: "/home"}}
	raw := PlacementRawEvent{Kind: 1, Dev: kernelDeviceID(dev), Ino: 3, Components: []string{"x.php", "public_html", "user"}}
	if _, ok := fm.placementFromRaw(raw, mounts, time.Now()); ok {
		t.Fatal("placement on a device without a mount resolved")
	}
	found := unresolvedPlacementFindings(t, alerts)
	if len(found) != 1 || !strings.Contains(found[0].Message, "253:5") || !strings.Contains(found[0].Details, ".../user/public_html/x.php") {
		t.Fatalf("findings %+v", found)
	}
}

func TestPlacementFromRawConvertsTheDevice(t *testing.T) {
	fm := placementTestMonitor(make(chan alert.Finding, 1))
	home := unix.Mkdev(259, 3)
	at := time.Unix(1700000000, 0)
	raw := PlacementRawEvent{Kind: 2, IsDir: true, PID: 42, Dev: kernelDeviceID(home), Ino: 9, Components: []string{"plugin", "plugins"}}
	events, ok := fm.placementFromRaw(raw, []mountEntry{{Dev: home, Root: "/", MountPoint: "/home"}}, at)
	want := placementEvent{Path: "/home/plugins/plugin", Dev: home, Ino: 9, IsDir: true, PID: 42, Kind: placementLink, At: at}
	if !ok || !slices.Equal(events, []placementEvent{want}) {
		t.Fatalf("placement %+v, %v; want %+v", events, ok, want)
	}
}

// A watch root no mount shows is left out of the kernel filter, so
// placements under it are never reported. Startup says so.
func TestUncoveredPlacementRootsRaiseFindings(t *testing.T) {
	alerts := make(chan alert.Finding, 8)
	fm := placementTestMonitor(alerts)
	home, bound := unix.Mkdev(259, 3), unix.Mkdev(253, 1)
	fm.watchRoots = []watchRootMark{
		{path: "/home", device: home},
		{path: "/srv/bound", device: bound},
	}
	uncovered := fm.reportUncoveredPlacementRoots([]mountEntry{{Dev: home, Root: "/", MountPoint: "/home"}}, []mountEntry{{Dev: home, Root: "/", MountPoint: "/home"}}, fm.watchRoots, nil)
	if want := []string{"/srv/bound"}; !slices.Equal(uncovered, want) {
		t.Errorf("uncovered roots %v, want %v", uncovered, want)
	}
	found := unresolvedPlacementFindings(t, alerts)
	if len(found) != 1 {
		t.Fatalf("findings %+v, want one for the uncovered root", found)
	}
	f := found[0]
	if f.Severity != alert.High || !strings.Contains(f.Message, "/srv/bound") ||
		!strings.Contains(f.Message, "253:1") || !strings.Contains(f.Details, "deep scan") {
		t.Fatalf("finding does not name the root, its device and the fallback: %+v", f)
	}
}

func TestPlacementMountsRejectsShadowedWholeMount(t *testing.T) {
	dev := unix.Mkdev(8, 2)
	bind := mountEntry{Dev: dev, Root: "/data/site", MountPoint: "/srv/site"}
	for _, tc := range []struct {
		overlay mountEntry
		want    []mountEntry
	}{
		{bind, []mountEntry{bind}},
		{mountEntry{Dev: unix.Mkdev(8, 3), Root: "/", MountPoint: "/srv"}, nil},
	} {
		all := []mountEntry{{Dev: dev, Root: "/", MountPoint: "/"}, tc.overlay}
		got := placementMounts(all, []watchRootMark{{path: "/srv/site", device: dev}})
		if !slices.Equal(got, tc.want) {
			t.Errorf("below %+v selected %+v, want %+v", tc.overlay, got, tc.want)
		}
	}
}

// A watch root on a bind has its own mount to join under, beside or below
// the whole mount of its filesystem.
func TestPlacementCoversABindBesideTheWholeMount(t *testing.T) {
	dev := unix.Mkdev(259, 3)
	for _, all := range [][]mountEntry{
		{{Dev: dev, Root: "/", MountPoint: "/home"}, {Dev: dev, Root: "/user", MountPoint: "/srv/site"}},
		{{Dev: dev, Root: "/", MountPoint: "/"}, {Dev: dev, Root: "/data/site", MountPoint: "/srv/site"}},
	} {
		alerts := make(chan alert.Finding, 8)
		fm := placementTestMonitor(alerts)
		roots := []watchRootMark{{path: "/home", device: dev}, {path: "/srv/site", device: dev}}
		mounts := placementMounts(all, roots)
		if !slices.Equal(mounts, all) {
			t.Errorf("placement mounts %+v, want both %+v", mounts, all)
		}
		fm.reportUncoveredPlacementRoots(all, mounts, roots, nil)
		if found := unresolvedPlacementFindings(t, alerts); len(found) != 0 {
			t.Errorf("bind reported uncovered: %+v", found)
		}
	}
}

// The fanotify backend reads a filesystem without a whole mount through the
// first watch root's own mount. A second root on another bind of that
// filesystem reads back under the first, so it is reported as uncovered.
func TestUncoveredPlacementRootBesideSubtreeAnchor(t *testing.T) {
	alerts := make(chan alert.Finding, 8)
	fm := placementTestMonitor(alerts)
	dev := unix.Mkdev(253, 1)
	fm.watchRoots = []watchRootMark{{path: "/srv/a", device: dev}, {path: "/srv/a/sub", device: dev}, {path: "/srv/b", device: dev}}
	all := []mountEntry{
		{Dev: dev, Root: "/x", MountPoint: "/srv/a"},
		{Dev: dev, Root: "/y", MountPoint: "/srv/b"},
	}
	fm.reportUncoveredPlacementRoots(all, all[:1], fm.watchRoots, nil)
	found := unresolvedPlacementFindings(t, alerts)
	if len(found) != 1 || !strings.Contains(found[0].Message, "/srv/b") {
		t.Fatalf("findings %+v, want one for the root outside the anchor mount", found)
	}
}

// cPanel's securetmp binds /tmp onto /var/tmp: two whole-filesystem mounts of
// one device. Both names must reach admission: path-specific checks and
// overmounts can make the two views differ.
func TestPlacementSecureTmpBindIsCovered(t *testing.T) {
	alerts := make(chan alert.Finding, 8)
	fm := placementTestMonitor(alerts)
	root, tmp := unix.Mkdev(8, 2), unix.Mkdev(7, 0)
	fm.watchRoots = []watchRootMark{{path: "/tmp", device: tmp}, {path: "/var/tmp", device: tmp}}
	all := []mountEntry{
		{Dev: root, Root: "/", MountPoint: "/"},
		{Dev: tmp, Root: "/", MountPoint: "/tmp"},
		{Dev: tmp, Root: "/", MountPoint: "/var/tmp"},
	}
	mounts, roots, err := bpfPlacementMounts(all, fm.watchRoots)
	if err != nil {
		t.Fatal(err)
	}
	if want := all[1:]; !slices.Equal(mounts, want) {
		t.Fatalf("placement mounts %+v, want %+v", mounts, want)
	}
	fm.reportUncoveredPlacementRoots(all, mounts, roots, nil)
	if found := unresolvedPlacementFindings(t, alerts); len(found) != 0 {
		t.Fatalf("second whole mount of the device reported uncovered: %+v", found)
	}
}

// A whole-filesystem alias alone does not prove coverage of a watched
// location. Admission depends on the location and a child mount can hide it.
func TestWholeMountAliasCannotStandInForWatchRoot(t *testing.T) {
	alerts := make(chan alert.Finding, 8)
	fm := placementTestMonitor(alerts)
	dev := unix.Mkdev(8, 2)
	all := []mountEntry{
		{Dev: dev, Root: "/", MountPoint: "/mnt/view"},
		{Dev: dev, Root: "/", MountPoint: "/home"},
		{Dev: unix.Mkdev(8, 3), Root: "/", MountPoint: "/mnt/view/user"},
	}
	fm.reportUncoveredPlacementRoots(all, all[:1], []watchRootMark{{path: "/home/user", device: dev}}, nil)
	if found := unresolvedPlacementFindings(t, alerts); len(found) != 1 || !strings.Contains(found[0].Message, "/home/user") {
		t.Fatalf("uncovered alias findings = %+v, want the watched location", found)
	}
}

// Kernel paths never contain a watch root's symlink alias, so the BPF
// backend matches roots by their resolved names, as the fanotify one does.
func TestBPFPlacementMountsFollowSymlinkWatchRoot(t *testing.T) {
	parent, target := t.TempDir(), t.TempDir()
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(target, alias); err != nil {
		t.Fatal(err)
	}
	dev, err := statDevice(target)
	if err != nil {
		t.Fatal(err)
	}
	alerts := make(chan alert.Finding, 8)
	fm := placementTestMonitor(alerts)
	fm.watchRoots = []watchRootMark{{path: alias, device: dev}}
	all := []mountEntry{
		{Dev: dev + 1, Root: "/", MountPoint: parent},
		{Dev: dev, Root: "/", MountPoint: target},
	}
	mounts, roots, err := bpfPlacementMounts(all, fm.watchRoots)
	if err != nil {
		t.Fatal(err)
	}
	if want := all[1:]; !slices.Equal(mounts, want) {
		t.Fatalf("placement mounts %+v, want %+v", mounts, want)
	}
	fm.reportUncoveredPlacementRoots(all, mounts, roots, nil)
	if found := unresolvedPlacementFindings(t, alerts); len(found) != 0 {
		t.Fatalf("symlinked watch root reported uncovered: %+v", found)
	}
	if fm.watchRoots[0].path != alias {
		t.Fatalf("close-write roots changed to %+v", fm.watchRoots)
	}
	missing := []watchRootMark{{path: filepath.Join(parent, "missing")}}
	if _, _, err := bpfPlacementMounts(all, missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unresolvable watch root error = %v, want not-exist", err)
	}
}

// A watch root whose recorded device was hidden by another filesystem is not
// covered just because a second watch root uses that other filesystem.
func TestUncoveredPlacementRootsChecksRecordedDevice(t *testing.T) {
	alerts := make(chan alert.Finding, 8)
	fm := placementTestMonitor(alerts)
	under, over := unix.Mkdev(8, 2), unix.Mkdev(8, 3)
	all := []mountEntry{
		{Dev: under, Root: "/", MountPoint: "/"},
		{Dev: over, Root: "/", MountPoint: "/sites"},
	}
	roots := []watchRootMark{
		{path: "/sites/site", device: under},
		{path: "/sites/other", device: over},
	}
	mounts := placementMounts(all, roots)
	uncovered := fm.reportUncoveredPlacementRoots(all, mounts, roots, nil)
	if want := []string{"/sites/site"}; !slices.Equal(uncovered, want) {
		t.Fatalf("uncovered roots %v, want %v", uncovered, want)
	}
	if found := unresolvedPlacementFindings(t, alerts); len(found) != 1 || !strings.Contains(found[0].Message, "/sites/site") {
		t.Fatalf("findings %+v, want one for /sites/site", found)
	}
}

// Mountinfo lists covered mounts too, in an order that says nothing about
// which is on top. Only the parent IDs do.
func TestPlacementPicksReachableMounts(t *testing.T) {
	const info = `22 1 8:2 / / rw - ext4 /dev/root rw
31 22 8:2 /old /home/site rw - ext4 /dev/root rw
32 31 8:3 / /home/site/shop rw - ext4 /dev/data rw
40 22 8:2 /home /home rw - ext4 /dev/root rw
42 41 8:2 /blog /home/blog rw - ext4 /dev/root rw
41 40 8:2 /old-blog /home/blog rw - ext4 /dev/root rw
`
	all, err := parseMountinfo(strings.NewReader(info))
	if err != nil {
		t.Fatal(err)
	}
	dev := unix.Mkdev(8, 2)
	roots := []watchRootMark{
		{path: "/home", device: dev},
		{path: "/home/site/shop", device: dev, discovered: true},
		{path: "/home/blog", device: dev, discovered: true},
	}
	mounts := placementMounts(all, roots)
	if want := []mountEntry{all[3], all[4]}; !slices.Equal(mounts, want) {
		t.Fatalf("picked %+v, want the visible home and blog mounts", mounts)
	}
	if got := placementVisibleMount(all, roots[1]); got != 3 {
		t.Fatalf("site selected mount %d, want the visible home mount", got)
	}
	for _, tc := range []struct {
		names []string
		want  []string
	}{
		{[]string{"x.php", "shop", "site", "home"}, []string{"/home/site/shop/x.php"}},
		{[]string{"x.php", "blog"}, []string{"/home/blog/x.php"}},
		{[]string{"x.php", "old"}, nil},
		{[]string{"x.php", "old-blog"}, nil},
	} {
		if got := resolvePlacementPaths(dev, tc.names, mounts); !slices.Equal(got, tc.want) {
			t.Errorf("%q resolved to %q, want %q", tc.names, got, tc.want)
		}
	}
}

// A mount below a watch root can go away while CSM runs. What was under it
// is visible again, so its placements must still resolve.
func TestPlacementUnderCoveredDirectoryStillResolves(t *testing.T) {
	dev := unix.Mkdev(8, 2)
	all, err := parseMountinfo(strings.NewReader("22 1 8:2 / / rw - ext4 a rw\n40 22 8:2 /home /home rw - ext4 a rw\n41 40 0:50 / /home/cache rw - tmpfs b rw\n"))
	if err != nil {
		t.Fatal(err)
	}
	mounts := placementMounts(all, []watchRootMark{{path: "/home", device: dev}})
	if got := resolvePlacementPaths(dev, []string{"x.php", "cache", "home"}, mounts); !slices.Equal(got, []string{"/home/cache/x.php"}) {
		t.Errorf("resolved to %q, want the name under the covered directory", got)
	}
}

func TestPlacementReportsRootsBeyondTheKernelWalk(t *testing.T) {
	dev := unix.Mkdev(8, 2)
	// Before reading the last component the walk needs 256 bytes left.
	// A one-byte leaf takes two bytes, including its terminating NUL.
	long := "/a" + strings.Repeat("/"+strings.Repeat("b", 255), 14) + "/" + strings.Repeat("c", 253)
	for _, tc := range []struct {
		name, source, below string
		fits                bool
	}{
		{"last level", strings.Repeat("/d", 63), "", true},
		{"too deep", strings.Repeat("/d", 64), "", false},
		{"nested site", strings.Repeat("/d", 63), "/site", false},
		{"last byte", long, "", true},
		{"too long", long + "c", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alerts := make(chan alert.Finding, 8)
			fm := placementTestMonitor(alerts)
			all := []mountEntry{{Dev: dev, Root: tc.source, MountPoint: "/home"}}
			roots := []watchRootMark{{path: "/home" + tc.below, device: dev, discovered: true}}
			var want []string
			if !tc.fits {
				want = []string{roots[0].path}
			}
			got := fm.reportUncoveredPlacementRoots(all, placementMounts(all, roots), roots, placementWalkReaches)
			if !slices.Equal(got, want) {
				t.Errorf("uncovered %v, want %v", got, want)
			}
			if found := unresolvedPlacementFindings(t, alerts); len(found) != len(want) {
				t.Errorf("findings %+v, want %d", found, len(want))
			} else if len(found) == 1 && !strings.Contains(found[0].Details, "deeper or longer") {
				t.Errorf("finding does not give the reason: %+v", found[0])
			}
		})
	}
}

// Both backends verify the entry by opening its absolute path. A short bind
// source cannot help if even "/x" and its terminator no longer fit there.
func TestPlacementReportsRootWithoutRoomForAnEntry(t *testing.T) {
	dev := unix.Mkdev(8, 2)
	point := strings.Repeat("/"+strings.Repeat("a", 255), 15)
	all := []mountEntry{{Dev: dev, Root: "/site", MountPoint: point}}
	last := point + "/" + strings.Repeat("b", 252)
	roots := []watchRootMark{{path: last, device: dev}, {path: last + "b", device: dev}}
	for _, reaches := range []func(mountEntry, string) bool{nil, placementWalkReaches} {
		alerts := make(chan alert.Finding, 8)
		fm := placementTestMonitor(alerts)
		got := fm.reportUncoveredPlacementRoots(all, all, roots, reaches)
		if !slices.Equal(got, []string{roots[1].path}) {
			t.Errorf("BPF=%v: got %d uncovered roots, want only the one without room for a child", reaches != nil, len(got))
		}
		if found := unresolvedPlacementFindings(t, alerts); len(found) != 1 || !strings.Contains(found[0].Details, "open") {
			t.Errorf("BPF=%v: missing finding for the absolute path limit", reaches != nil)
		}
	}
}

// Discovered site paths hold names an account picked.
func TestUncoveredPlacementRootIsEscaped(t *testing.T) {
	alerts := make(chan alert.Finding, 8)
	fm := placementTestMonitor(alerts)
	fm.reportUncoveredPlacementRoots(nil, nil, []watchRootMark{{path: "/home/a\x1b[2Jb", device: 1, discovered: true}}, nil)
	found := unresolvedPlacementFindings(t, alerts)
	if len(found) != 1 || strings.Contains(found[0].Message, "\x1b") || !strings.Contains(found[0].Message, `\x1b[2J`) {
		t.Errorf("findings %+v, want the control character escaped", found)
	}
}
