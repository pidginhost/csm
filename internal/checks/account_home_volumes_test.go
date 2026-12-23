package checks

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// withPlatformHomeRoot points platform detection's account root at root and
// leaves the rest of account-root resolution unstubbed.
func withPlatformHomeRoot(t *testing.T, root string) {
	t.Helper()
	old := accountHomeRoots
	accountHomeRoots = func() []string { return []string{root} }
	registeredVolumes.reset()
	t.Cleanup(func() {
		accountHomeRoots = old
		registeredVolumes.reset()
	})
}

// partitionedHost registers alice on <base>/home and carol on <base>/home2.
func partitionedHost(t *testing.T) string {
	t.Helper()
	base := withPartitionedAccounts(t, strings.Join([]string{
		"alice:x:1001:1001::BASE/home/alice:/bin/bash",
		"carol:x:1002:1002::BASE/home2/carol:/bin/bash",
	}, "\n")+"\n", "alice", "carol")
	for _, dir := range []string{"home/alice/public_html", "home2/carol/public_html"} {
		if err := os.MkdirAll(filepath.Join(base, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return base
}

// cPanel's HOMEMATCH places accounts on further partitions. A volume counts
// as an account root only when a registered account's passwd home is a real
// directory on it, so a stray directory or a passwd entry alone adds nothing.
func TestAccountHomeRootsAddRegisteredHomeVolumes(t *testing.T) {
	base := withPartitionedAccounts(t, strings.Join([]string{
		"alice:x:1001:1001::BASE/home/alice:/bin/bash",
		"carol:x:1002:1002::BASE/home2/carol:/bin/bash",
		"dave:x:1003:1003::BASE/home3/dave:/bin/bash",
		"erin:x:1004:1004::BASE/data/erin:/bin/bash",
		"frank:x:1005:1005::BASE/home4/frank:/bin/bash",
		"gina:x:1006:1006::BASE/home2/gina:/bin/bash",
	}, "\n")+"\n", "alice", "carol", "erin", "frank", "gina")
	for _, dir := range []string{"home/alice", "home2/carol", "home2/gina", "home3/dave", "data/erin", "home4", "elsewhere"} {
		if err := os.MkdirAll(filepath.Join(base, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(base, "elsewhere"), filepath.Join(base, "home4", "frank")); err != nil {
		t.Fatal(err)
	}

	want := []string{filepath.Join(base, "home"), filepath.Join(base, "home2")}
	if got := AccountHomeRoots(); !reflect.DeepEqual(got, want) {
		t.Fatalf("AccountHomeRoots() = %q, want %q", got, want)
	}
	if root, name, ok := accountRootOf(filepath.Join(want[1], "carol/public_html/index.php")); !ok || root != want[1] || name != "carol" {
		t.Errorf("attribution on discovered volume = %s, %s, %v", root, name, ok)
	}
}

// Without the cPanel registry nothing marks a volume as holding accounts.
func TestAccountHomeRootsWithoutRegistryKeepPlatformRoots(t *testing.T) {
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "home2", "carol"), 0o755); err != nil {
		t.Fatal(err)
	}
	withPlatformHomeRoot(t, filepath.Join(base, "home"))
	withMockOS(t, registryOS{users: filepath.Join(base, "absent")})
	withMockPasswd(t, "carol:x:1002:1002::"+filepath.Join(base, "home2", "carol")+":/bin/bash\n")
	if got, want := AccountHomeRoots(), []string{filepath.Join(base, "home")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("AccountHomeRoots() = %q, want %q", got, want)
	}
}

func TestEnumerateScanAccountsIncludesHomeVolumes(t *testing.T) {
	withInventoryPanel(t, platform.PanelCPanel)
	partitionedHost(t)
	got, err := EnumerateScanAccounts(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"alice", "carol"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("EnumerateScanAccounts = %q, want %q", got, want)
	}
}

func TestDeepScanRootsIncludeHomeVolumes(t *testing.T) {
	base := partitionedHost(t)
	withInventoryPanel(t, platform.PanelCPanel)
	roots, complete := deepScanRoots(context.Background(), nil)
	if !complete {
		t.Fatal("deep scan roots reported incomplete")
	}
	want := []string{filepath.Join(base, "home", "alice", "public_html"), filepath.Join(base, "home2", "carol", "public_html")}
	if !reflect.DeepEqual(roots, want) {
		t.Fatalf("deepScanRoots = %q, want %q", roots, want)
	}
}

func TestFixQuarantineTakesFileFromHomeVolume(t *testing.T) {
	base := partitionedHost(t)
	// The test tree sits under a temp root quarantine already accepts.
	oldDir, oldExtra := quarantineDir, quarantineExtraRoots
	quarantineDir, quarantineExtraRoots = t.TempDir(), nil
	t.Cleanup(func() { quarantineDir, quarantineExtraRoots = oldDir, oldExtra })
	path := filepath.Join(base, "home2", "carol", "public_html", "shell.php")
	if err := os.WriteFile(path, []byte("<?php echo 1;"), 0o644); err != nil {
		t.Fatal(err)
	}

	if result := fixQuarantine(path); !result.Success {
		t.Fatalf("fixQuarantine refused a file on the home volume: %+v", result)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("original still present: %v", err)
	}
	entries, err := os.ReadDir(quarantineDir)
	if err != nil || !slices.ContainsFunc(entries, func(e os.DirEntry) bool { return strings.HasSuffix(e.Name(), ".meta") }) {
		t.Fatalf("no quarantine record: %v %v", entries, err)
	}
}

// The registry walk is too costly for per-path callers, so the answer is
// reused for a while; a partition provisioned later still shows up.
func TestRegisteredHomeVolumesRefreshAfterTTL(t *testing.T) {
	base := partitionedHost(t)
	roots := []string{filepath.Join(base, "home")}
	start := time.Unix(1_800_000_000, 0)
	if got, want := registeredVolumes.get(roots, start).volumes, []string{filepath.Join(base, "home2")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("volumes = %q, want %q", got, want)
	}

	if err := os.MkdirAll(filepath.Join(base, "home3", "dave"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "users", "dave"), []byte("STARTDATE=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	withMockPasswd(t, strings.Join([]string{
		"alice:x:1001:1001::" + filepath.Join(base, "home", "alice") + ":/bin/bash",
		"carol:x:1002:1002::" + filepath.Join(base, "home2", "carol") + ":/bin/bash",
		"dave:x:1003:1003::" + filepath.Join(base, "home3", "dave") + ":/bin/bash",
	}, "\n")+"\n")

	if got := registeredVolumes.get(roots, start.Add(homeVolumeTTL-time.Second)).volumes; len(got) != 1 {
		t.Fatalf("volumes recomputed inside the TTL: %q", got)
	}
	want := []string{filepath.Join(base, "home2"), filepath.Join(base, "home3")}
	if got := registeredVolumes.get(roots, start.Add(homeVolumeTTL)).volumes; !reflect.DeepEqual(got, want) {
		t.Fatalf("volumes after the TTL = %q, want %q", got, want)
	}
	if got := registeredVolumes.get([]string{filepath.Join(base, "other")}, start.Add(homeVolumeTTL)).volumes; len(got) != 0 {
		t.Fatalf("cached volumes reused for different roots: %q", got)
	}
}

// registryReadErrOS fails the registry listing with err.
type registryReadErrOS struct {
	registryOS
	err error
}

func (r registryReadErrOS) ReadDir(name string) ([]os.DirEntry, error) {
	if name == "/var/cpanel/users" {
		return nil, r.err
	}
	return r.registryOS.ReadDir(name)
}

// A registry read failure keeps the volumes already known. Dropping them
// would let stateful scans retire every finding on those partitions; a
// registry that is gone means the host no longer has cPanel accounts.
func TestRegisteredHomeVolumesSurviveUnreadableRegistry(t *testing.T) {
	base := partitionedHost(t)
	roots := []string{filepath.Join(base, "home")}
	start := time.Unix(1_800_000_000, 0)
	want := []string{filepath.Join(base, "home2")}
	if got := registeredVolumes.get(roots, start).volumes; !reflect.DeepEqual(got, want) {
		t.Fatalf("volumes = %q, want %q", got, want)
	}

	withMockOS(t, registryReadErrOS{registryOS{users: filepath.Join(base, "users")}, os.ErrPermission})
	if got := registeredVolumes.get(roots, start.Add(homeVolumeTTL)).volumes; !reflect.DeepEqual(got, want) {
		t.Fatalf("unreadable registry dropped volumes: %q, want %q", got, want)
	}

	withMockOS(t, registryReadErrOS{registryOS{users: filepath.Join(base, "users")}, os.ErrNotExist})
	if got := registeredVolumes.get(roots, start.Add(2*homeVolumeTTL)).volumes; len(got) != 0 {
		t.Fatalf("removed registry kept volumes: %q", got)
	}
}

func TestHomeVolumeRefreshFollowsAccountMove(t *testing.T) {
	base := partitionedHost(t)
	roots := []string{filepath.Join(base, "home")}
	start := time.Now()
	registeredVolumes.get(roots, start)
	newVolume := filepath.Join(base, "home3")
	if err := os.MkdirAll(filepath.Join(newVolume, "carol"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(defaultUIDCache.path, []byte("carol:x:1002:1002::"+newVolume+"/carol:/bin/bash\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := registeredVolumes.get(roots, start.Add(homeVolumeTTL)).volumes; !slices.Equal(got, []string{newVolume}) {
		t.Fatalf("roots after move = %v, want %s", got, newVolume)
	}
	if got := accountHomeDir("carol"); got != filepath.Join(newVolume, "carol") {
		t.Fatalf("scoped scan after move uses %s", got)
	}
}

func TestHomeVolumeLateCallerUsesLatestRefresh(t *testing.T) {
	base := partitionedHost(t)
	roots := []string{filepath.Join(base, "home")}
	now := time.Now()
	want := registeredVolumes.get(roots, now).volumes
	withMockOS(t, registryReadErrOS{registryOS{users: filepath.Join(base, "users")}, os.ErrNotExist})
	if got := registeredVolumes.get(roots, now.Add(-time.Millisecond)).volumes; !slices.Equal(got, want) {
		t.Fatalf("earlier caller expired newer snapshot: %v, want %v", got, want)
	}
}

func TestDiscoveredVolumeValidatesEachAccountHome(t *testing.T) {
	base := partitionedHost(t)
	withInventoryPanel(t, platform.PanelCPanel)
	volume := filepath.Join(base, "home2")
	withMockPasswd(t, strings.Join([]string{
		"alice:x:1001:1001::" + filepath.Join(base, "home/alice") + ":/bin/bash",
		"carol:x:1002:1002::" + filepath.Join(volume, "carol") + ":/bin/bash",
		"linked:x:1003:1003::" + filepath.Join(volume, "linked") + ":/bin/bash",
		"unregistered:x:1004:1004::" + filepath.Join(volume, "unregistered") + ":/bin/bash",
	}, "\n")+"\n")
	if err := os.MkdirAll(filepath.Join(volume, "unregistered", "public_html"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "users", "linked"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(volume, "carol"), filepath.Join(volume, "linked")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"linked", "unregistered"} {
		if got, want := accountHomeDir(name), filepath.Join(base, "home", name); got != want {
			t.Errorf("scoped home = %q, want %q", got, want)
		}
	}
	accounts, err := EnumerateScanAccounts(context.Background(), nil)
	if err != nil || !slices.Equal(accounts, []string{"alice", "carol"}) {
		t.Errorf("scan accounts = %q, %v", accounts, err)
	}
	want := []string{filepath.Join(base, "home/alice/public_html"), filepath.Join(volume, "carol/public_html")}
	if got, complete := deepScanRoots(context.Background(), nil); !complete || !slices.Equal(got, want) {
		t.Errorf("deep roots = %q, %v, want %q", got, complete, want)
	}
	for _, pattern := range []string{"linked/public_html", "unregistered/public_html"} {
		if got, err := accountHomeGlob(pattern); err != nil || len(got) != 0 {
			t.Errorf("scoped glob %s = %v, %v", pattern, got, err)
		}
	}
	if got := cmsDiscover(context.Background(), "test", "*/public_html"); !slices.Equal(got, want) {
		t.Errorf("CMS roots = %v, want %v", got, want)
	}
}

func TestColdRegistryFailureMarksCoverageIncomplete(t *testing.T) {
	base := partitionedHost(t)
	withInventoryPanel(t, platform.PanelCPanel)
	withMockOS(t, registryReadErrOS{registryOS{users: filepath.Join(base, "users")}, os.ErrPermission})
	if roots, complete := deepScanRoots(context.Background(), nil); complete || !slices.Equal(roots, []string{filepath.Join(base, "home/alice/public_html")}) {
		t.Errorf("deep roots with unreadable registry = %q, complete %v", roots, complete)
	}
	if homes, err := readAccountHomes(); err == nil || len(homes) != 1 || homes[0].Name() != "alice" {
		t.Errorf("inventory with unreadable registry = %v, %v", homes, err)
	}
}

func TestWorkerHomeVolumesIncludeNewAccountsBeforeScanRefresh(t *testing.T) {
	base := partitionedHost(t)
	initial := AccountHomeRoots()
	volume := filepath.Join(base, "home3")
	if slices.Contains(initial, volume) {
		t.Fatal("unexpected initial volume", initial)
	}
	withMockPasswd(t, "dave:x:1003:1003::"+volume+"/dave:/bin/bash\n")
	if err := os.MkdirAll(filepath.Join(volume, "dave"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "users", "dave"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if got := AccountHomeVolumes(); !slices.Contains(got, volume) {
		t.Fatalf("new worker would see %s: hidden roots %v", volume, got)
	}
}

func TestUnreadablePasswdKeepsKnownHomeVolumes(t *testing.T) {
	base := partitionedHost(t)
	roots := []string{filepath.Join(base, "home")}
	start := time.Now()
	registeredVolumes.get(roots, start)
	t.Cleanup(swapDefaultUIDCacheForTest(filepath.Join(base, "absent-passwd")))
	got := registeredVolumes.get(roots, start.Add(homeVolumeTTL))
	if got.err == nil || !slices.Equal(got.volumes, []string{filepath.Join(base, "home2")}) {
		t.Fatalf("lost prior volume or missed passwd error: %+v", got)
	}
}

func TestFixKeepsAccountBoundaryAcrossVolumeRefresh(t *testing.T) {
	base := partitionedHost(t)
	volume := filepath.Join(base, "home2")
	allowed := effectiveFixRoots(nil)
	if !slices.Contains(allowed, volume) {
		t.Fatalf("fix roots %q lack %s", allowed, volume)
	}
	withMockOS(t, registryReadErrOS{registryOS{users: filepath.Join(base, "users")}, os.ErrNotExist})
	registeredVolumes.reset()
	home := filepath.Join(volume, "carol")
	if got := RemediationAccountBoundary(filepath.Join(home, "public_html", "index.php")); got != home {
		t.Errorf("boundary after refresh = %q, want %q", got, home)
	}
	if _, err := sanitizeFixPath(home, allowed); err == nil {
		t.Fatal("account home became a remediation target during refresh")
	}
}

func TestEnumerateAfterRegistryRemovalUsesOnlyPlatformRoots(t *testing.T) {
	base := partitionedHost(t)
	if got := AccountHomeRoots(); len(got) != 2 {
		t.Fatal("missing initial partition", got)
	}
	withMockOS(t, registryReadErrOS{registryOS{users: filepath.Join(base, "users")}, os.ErrNotExist})
	got, err := EnumerateScanAccounts(context.Background(), nil)
	if err != nil || !slices.Equal(got, []string{"alice"}) {
		t.Fatalf("accounts without registry = %v, %v", got, err)
	}
}

// Realtime monitoring places its watches and recognises account trees from
// these patterns when the daemon starts, so a partition holding a registered
// account must be in them before any domain is served from it.
func TestRealtimeRootPatternsIncludeHomeVolumes(t *testing.T) {
	panel := platform.PanelCPanel
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	platform.SetOverrides(platform.Overrides{Panel: &panel})
	want := filepath.Join(partitionedHost(t), "home2", "*")

	if got := AccountHomePatterns(); !slices.Contains(got, want) {
		t.Errorf("account tree patterns = %v, want %s", got, want)
	}
	if got := PHPConfigRealtimeRootPatterns(&config.Config{}); !slices.Contains(got, want) {
		t.Errorf("realtime watch patterns = %v, want %s", got, want)
	}
}

// Brute-force detection reads each account's access-logs directory. An
// account on a further partition keeps its logs under that partition's home.
func TestDiscoverFreshDomlogsIncludeHomeVolumes(t *testing.T) {
	base := partitionedHost(t)
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	platform.SetOverrides(platform.Overrides{DomlogGlobs: []string{filepath.Join(base, "home", "*", "access-logs", "*_log")}})
	now := time.Now()
	primary := filepath.Join(base, "home", "alice", "access-logs", "a.example_log")
	partition := filepath.Join(base, "home2", "carol", "access-logs", "c.example_log")
	writeAccessLog(t, primary, now)
	writeAccessLog(t, partition, now)

	got := discoverFreshDomlogs(context.Background(), 0, 0)
	for _, want := range []string{primary, partition} {
		if !slices.Contains(got, resolveReal(t, want)) {
			t.Errorf("access logs = %v, want %s", got, want)
		}
	}
}

func TestResolveAccountHomeDirRequiresRegisteredPartition(t *testing.T) {
	base := partitionedHost(t)
	if err := os.Mkdir(filepath.Join(base, "home", "carol"), 0o755); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(base, "home2", "carol")
	if got, err := ResolveAccountHomeDir("carol"); err != nil || got != home {
		t.Fatalf("resolved %q, %v; want %q", got, err, home)
	}
	if err := os.Rename(home, home+".offline"); err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveAccountHomeDir("carol"); err == nil || got != "" {
		t.Fatalf("used %q with offline partition: %v", got, err)
	}
	if got, err := ResolveAccountHomeDir("alice"); err != nil || got != filepath.Join(base, "home", "alice") {
		t.Fatalf("primary home = %q, %v", got, err)
	}
}

func TestDomlogAccountGlobsPreserveMatchesAcrossPartitions(t *testing.T) {
	base := partitionedHost(t)
	for _, dir := range []string{"home/alice", "home/carol", "home2/carol", "home2/copy"} {
		writeAccessLog(t, filepath.Join(base, dir, "access-logs", "site_log"), time.Now())
	}
	for pattern, homes := range map[string][]string{
		"a*":    {"home/alice"},
		"c*":    {"home/carol", "home2/carol"},
		"[ac]*": {"home/alice", "home/carol", "home2/carol"},
		"carol": {"home/carol", "home2/carol"},
		"?????": {"home/alice", "home/carol", "home2/carol"},
	} {
		var want []string
		for _, home := range homes {
			want = append(want, filepath.Join(base, home, "access-logs", "site_log"))
		}
		got, err := globDomlogs(filepath.Join(base, "home", pattern, "access-logs", "*_log"))
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s matched %v, %v; want %v", pattern, got, err, want)
		}
	}
}

func TestDomlogGlobCannotExpandOutsideRegisteredHome(t *testing.T) {
	base := partitionedHost(t)
	for _, volume := range []string{"home", "home2"} {
		writeAccessLog(t, filepath.Join(base, volume, "shared", "site_log"), time.Now())
	}
	pattern := filepath.Join(base, "home") + "/*/../shared/site_log"
	want, err := osFS.Glob(pattern)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := globDomlogs(pattern); err != nil || !slices.Equal(got, want) {
		t.Fatalf("pattern leaving account matched %v, %v; want original matches %v", got, err, want)
	}
}
