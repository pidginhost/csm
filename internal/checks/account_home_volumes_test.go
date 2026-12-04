package checks

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/platform"
)

// withPlatformHomeRoot points platform detection's account root at root and
// leaves the rest of account-root resolution unstubbed.
func withPlatformHomeRoot(t *testing.T, root string) {
	t.Helper()
	old := platformAccountHomeRoots
	platformAccountHomeRoots = func() []string { return []string{root} }
	registeredVolumes.reset()
	t.Cleanup(func() {
		platformAccountHomeRoots = old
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
	if got := accountHomeRoots(); !reflect.DeepEqual(got, want) {
		t.Fatalf("accountHomeRoots() = %q, want %q", got, want)
	}
	if got := AccountHomeRoots(); !reflect.DeepEqual(got, want) {
		t.Fatalf("AccountHomeRoots() = %q, want %q", got, want)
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
	if got, want := accountHomeRoots(), []string{filepath.Join(base, "home")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("accountHomeRoots() = %q, want %q", got, want)
	}
}

func TestEnumerateScanAccountsIncludesHomeVolumes(t *testing.T) {
	partitionedHost(t)
	got, err := EnumerateScanAccounts(nil)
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
	roots, complete := deepScanRoots(nil)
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
	if got, want := registeredVolumes.get(roots, start), []string{filepath.Join(base, "home2")}; !reflect.DeepEqual(got, want) {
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

	if got := registeredVolumes.get(roots, start.Add(homeVolumeTTL-time.Second)); len(got) != 1 {
		t.Fatalf("volumes recomputed inside the TTL: %q", got)
	}
	want := []string{filepath.Join(base, "home2"), filepath.Join(base, "home3")}
	if got := registeredVolumes.get(roots, start.Add(homeVolumeTTL)); !reflect.DeepEqual(got, want) {
		t.Fatalf("volumes after the TTL = %q, want %q", got, want)
	}
	if got := registeredVolumes.get([]string{filepath.Join(base, "other")}, start.Add(homeVolumeTTL)); len(got) != 0 {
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
	if got := registeredVolumes.get(roots, start); !reflect.DeepEqual(got, want) {
		t.Fatalf("volumes = %q, want %q", got, want)
	}

	withMockOS(t, registryReadErrOS{registryOS{users: filepath.Join(base, "users")}, os.ErrPermission})
	if got := registeredVolumes.get(roots, start.Add(homeVolumeTTL)); !reflect.DeepEqual(got, want) {
		t.Fatalf("unreadable registry dropped volumes: %q, want %q", got, want)
	}

	withMockOS(t, registryReadErrOS{registryOS{users: filepath.Join(base, "users")}, os.ErrNotExist})
	if got := registeredVolumes.get(roots, start.Add(2*homeVolumeTTL)); len(got) != 0 {
		t.Fatalf("removed registry kept volumes: %q", got)
	}
}
