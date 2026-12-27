package challenge

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestIPListAddAndContains(t *testing.T) {
	dir := t.TempDir()
	l := NewIPList(filepath.Join(dir, "challenge_ips.txt"))
	l.Add("203.0.113.5", "test", 1*time.Hour)

	if !l.Contains("203.0.113.5") {
		t.Error("added IP should be contained")
	}
	if l.Contains("1.1.1.1") {
		t.Error("unknown IP should not be contained")
	}
}

func TestIPListRemove(t *testing.T) {
	dir := t.TempDir()
	l := NewIPList(filepath.Join(dir, "challenge_ips.txt"))
	l.Add("203.0.113.5", "test", 1*time.Hour)
	l.Remove("203.0.113.5")

	if l.Contains("203.0.113.5") {
		t.Error("removed IP should not be contained")
	}
}

func TestIPListExpiredEntries(t *testing.T) {
	dir := t.TempDir()
	l := NewIPList(filepath.Join(dir, "challenge_ips.txt"))
	// Add with very short TTL — already expired.
	l.mu.Lock()
	l.ips["203.0.113.5"] = challengeEntry{
		ExpiresAt: time.Now().Add(-1 * time.Second),
		Reason:    "brute-force",
	}
	l.ips["203.0.113.6"] = challengeEntry{
		ExpiresAt: time.Now().Add(1 * time.Hour),
		Reason:    "test",
	}
	l.mu.Unlock()

	expired := l.ExpiredEntries()
	if len(expired) != 1 {
		t.Fatalf("got %d expired, want 1", len(expired))
	}
	if expired[0].IP != "203.0.113.5" {
		t.Errorf("expired IP = %q", expired[0].IP)
	}
	if l.Contains("203.0.113.5") {
		t.Error("expired IP should have been removed")
	}
	if !l.Contains("203.0.113.6") {
		t.Error("unexpired IP should still be contained")
	}
}

func TestIPListExpiredEntriesSkipsNonEscalating(t *testing.T) {
	dir := t.TempDir()
	l := NewIPList(filepath.Join(dir, "challenge_ips.txt"))
	l.Add("203.0.113.5", "escalate", -1*time.Second)
	l.AddNonEscalating("203.0.113.6", "challenge-only", -1*time.Second)

	expired := l.ExpiredEntries()
	if len(expired) != 1 {
		t.Fatalf("got %d expired, want 1", len(expired))
	}
	if expired[0].IP != "203.0.113.5" {
		t.Fatalf("expired IP = %q, want 203.0.113.5", expired[0].IP)
	}
	if l.Contains("203.0.113.5") {
		t.Error("escalating expired IP should have been removed")
	}
	if l.Contains("203.0.113.6") {
		t.Error("non-escalating expired IP should have been removed")
	}
}

func TestIPListExpiredEntriesFlushesNonEscalatingRemoval(t *testing.T) {
	dir := t.TempDir()
	l := NewIPList(filepath.Join(dir, "challenge_ips.txt"))
	l.AddNonEscalating("203.0.113.6", "challenge-only", -1*time.Second)

	if expired := l.ExpiredEntries(); len(expired) != 0 {
		t.Fatalf("got expired entries %v, want none", expired)
	}
	if l.Contains("203.0.113.6") {
		t.Fatal("non-escalating expired IP should have been removed")
	}
	data, err := os.ReadFile(filepath.Join(dir, "challenge_ips.txt"))
	if err != nil {
		t.Fatalf("read challenge map: %v", err)
	}
	if strings.Contains(string(data), "203.0.113.6 challenge") {
		t.Fatalf("challenge map still contains expired non-escalating IP: %s", data)
	}
}

func TestIPListCleanExpiredRemovesOld(t *testing.T) {
	dir := t.TempDir()
	l := NewIPList(filepath.Join(dir, "challenge_ips.txt"))
	l.mu.Lock()
	l.ips["old"] = challengeEntry{ExpiresAt: time.Now().Add(-1 * time.Minute)}
	l.mu.Unlock()

	l.CleanExpired()
	if l.Contains("old") {
		t.Error("CleanExpired should remove expired entries")
	}
}

func TestIPListFlushWritesFile(t *testing.T) {
	dir := t.TempDir()
	l := NewIPList(filepath.Join(dir, "challenge_ips.txt"))
	l.Add("203.0.113.5", "test", 1*time.Hour)

	data, err := os.ReadFile(filepath.Join(dir, "challenge_ips.txt"))
	if err != nil {
		t.Fatalf("file not written: %v", err)
	}
	if len(data) == 0 {
		t.Error("file should not be empty")
	}
}

func TestEnsureMapFileCreatesReadableFileWithoutClobbering(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "run", "challenge_ips.txt")
	oldUmask := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(oldUmask) })

	if err := EnsureMapFile(mapPath); err != nil {
		t.Fatalf("ensure new map: %v", err)
	}
	info, err := os.Stat(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("new map mode = %04o, want 0644", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(mapPath))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o755 {
		t.Fatalf("map dir mode = %04o, want 0755", dirInfo.Mode().Perm())
	}

	want := "203.0.113.9 challenge\n"
	if err = os.WriteFile(mapPath, []byte(want), 0o644); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(mapPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = EnsureMapFile(mapPath); err != nil {
		t.Fatalf("ensure existing map: %v", err)
	}
	got, err := os.ReadFile(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("existing map content = %q, want %q", got, want)
	}
	info, err = os.Stat(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("existing map mode = %04o, want 0644", info.Mode().Perm())
	}
}

func TestEnsureMapFileRejectsNonRegularTarget(t *testing.T) {
	mapPath := filepath.Join(t.TempDir(), "challenge_ips.txt")
	if err := os.Mkdir(mapPath, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := EnsureMapFile(mapPath); err == nil {
		t.Fatal("ensure directory as map: got nil error")
	}
	info, err := os.Stat(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatalf("map target mode = %s, want directory left intact", info.Mode())
	}
}

func TestEnsureMapFileRejectsSymlinkWithoutChangingTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "operator.conf")
	mapPath := filepath.Join(dir, "challenge_ips.txt")
	if err := os.WriteFile(target, []byte("operator content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, mapPath); err != nil {
		t.Fatal(err)
	}

	if err := EnsureMapFile(mapPath); err == nil {
		t.Fatal("ensure symlink as map: got nil error")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "operator content\n" {
		t.Fatalf("symlink target content changed: %q", got)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("symlink target mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestWriteMapFileModeIgnoresUmask(t *testing.T) {
	mapPath := filepath.Join(t.TempDir(), "run", "challenge_ips.txt")
	oldUmask := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(oldUmask) })

	if err := writeMapFile(mapPath, []byte("203.0.113.5 challenge\n")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(mapPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("map mode = %04o, want 0644", info.Mode().Perm())
	}
}

func TestWriteMapFileDoesNotFollowPredictableTempSymlink(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "challenge_ips.txt")
	target := filepath.Join(dir, "operator.conf")
	if err := os.WriteFile(target, []byte("operator content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, mapPath+".tmp"); err != nil {
		t.Fatal(err)
	}

	if err := writeMapFile(mapPath, []byte("203.0.113.5 challenge\n")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "operator content\n" {
		t.Fatalf("predictable temp symlink target changed: %q", got)
	}
}

func TestNewIPListClearsStaleMap(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "run", "challenge_ips.txt")
	if err := os.MkdirAll(filepath.Dir(mapPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath, []byte("203.0.113.8 challenge\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	NewIPList(mapPath)

	data, err := os.ReadFile(mapPath)
	if err != nil {
		t.Fatalf("map not rewritten: %v", err)
	}
	if strings.Contains(string(data), "203.0.113.8 challenge") {
		t.Fatalf("stale challenge entry remained after new list: %s", data)
	}
}

func TestIPListWritesNginxMapAndReloadsOnChanges(t *testing.T) {
	dir := t.TempDir()
	mapPath := filepath.Join(dir, "run", "challenge_ips.txt")
	nginxMapPath := filepath.Join(dir, "run", "challenge_ips.nginx.map")
	l := NewIPList(mapPath)

	reloads := 0
	l.SetNginxMap(nginxMapPath, func() error {
		reloads++
		return nil
	})
	if reloads != 1 {
		t.Fatalf("initial stale-map clear reloads = %d, want 1", reloads)
	}
	reloads = 0

	l.Add("203.0.113.5", "test", time.Hour)
	if reloads != 1 {
		t.Fatalf("reloads after Add = %d, want 1", reloads)
	}
	data, err := os.ReadFile(nginxMapPath)
	if err != nil {
		t.Fatalf("nginx map not written: %v", err)
	}
	if !strings.Contains(string(data), "203.0.113.5 1;") {
		t.Fatalf("nginx map missing challenged IP: %s", data)
	}

	l.Add("203.0.113.5", "test", time.Hour)
	if reloads != 1 {
		t.Fatalf("unchanged Add reloads = %d, want 1", reloads)
	}

	l.Remove("203.0.113.5")
	if reloads != 2 {
		t.Fatalf("reloads after Remove = %d, want 2", reloads)
	}
	data, err = os.ReadFile(nginxMapPath)
	if err != nil {
		t.Fatalf("nginx map not readable after Remove: %v", err)
	}
	if strings.Contains(string(data), "203.0.113.5 1;") {
		t.Fatalf("nginx map kept removed IP: %s", data)
	}
}

// A central lift takes a central-only challenge off the list and closes
// its port gate; nothing is left to lift a second time.
func TestIPListLiftCentralRemovesCentralOnly(t *testing.T) {
	l := NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
	gate := &fakeGate{}
	l.SetPortGate(gate)
	if !l.AddCentral("203.0.113.40", "central-intel", time.Hour) {
		t.Fatal("central challenge not written")
	}
	if !l.LiftCentral("203.0.113.40") || l.Contains("203.0.113.40") {
		t.Fatal("central-only challenge not lifted")
	}
	if len(gate.revokes) != 1 || gate.revokes[0] != "203.0.113.40" {
		t.Fatalf("gate revokes = %v, want the lifted address", gate.revokes)
	}
	if l.LiftCentral("203.0.113.40") {
		t.Fatal("an unlisted address was lifted")
	}
}

// A local challenge owes its own outcome, so a central lift leaves it and
// its port gate alone.
func TestIPListLiftCentralKeepsLocal(t *testing.T) {
	l := NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
	gate := &fakeGate{}
	l.SetPortGate(gate)
	l.Add("203.0.113.41", "local", time.Hour)
	l.AddNonEscalating("203.0.113.42", "local", time.Hour)
	for _, ip := range []string{"203.0.113.41", "203.0.113.42"} {
		if l.LiftCentral(ip) || !l.Contains(ip) {
			t.Fatalf("local challenge of %s lifted", ip)
		}
	}
	if len(gate.revokes) != 0 {
		t.Fatalf("gate revokes = %v, want none", gate.revokes)
	}
}

// CentralIPs names the central-only challenges, unexpired or not.
func TestIPListCentralIPs(t *testing.T) {
	l := NewIPList(filepath.Join(t.TempDir(), "challenge_ips.txt"))
	l.AddCentral("203.0.113.44", "central-intel", time.Hour)
	l.AddCentral("2001:db8::0:44", "central-intel", time.Hour)
	l.Add("203.0.113.45", "local", time.Hour)
	got := l.CentralIPs()
	slices.Sort(got)
	if want := []string{"2001:db8::44", "203.0.113.44"}; !slices.Equal(got, want) {
		t.Fatalf("central = %v, want %v", got, want)
	}
}

// A lifted challenge was never answered: it records no pass, so a later
// local challenge still escalates.
func TestIPListLiftCentralRecordsNoPass(t *testing.T) {
	l, store := newPassList(t)
	l.AddCentral("203.0.113.43", "central-intel", time.Hour)
	if !l.LiftCentral("203.0.113.43") {
		t.Fatal("central-only challenge not lifted")
	}
	if passes, _ := l.Passes(); len(passes) != 0 || len(store.puts) != 0 {
		t.Fatalf("passes = %v, stored = %v, want none", passes, store.puts)
	}
}

// A map that cannot be written leaves a listed visitor unchallenged. The
// other map must still be written, the failure must be visible, and the next
// maintenance pass must retry even when nothing expired.
func TestIPListRetriesFailedMapWrites(t *testing.T) {
	const ip = "203.0.113.5"
	for _, failing := range []string{"rewrite", "nginx"} {
		t.Run(failing, func(t *testing.T) {
			dir := t.TempDir()
			paths := map[string]string{
				"rewrite": filepath.Join(dir, "rewrite", "ips.txt"),
				"nginx":   filepath.Join(dir, "nginx", "ips.map"),
			}
			l := NewIPList(paths["rewrite"])
			reloads := 0
			l.SetNginxMap(paths["nginx"], func() error { reloads++; return nil })
			if err := l.MapError(); err != nil {
				t.Fatalf("healthy maps report %v", err)
			}

			// A file in place of the directory fails the write for root too.
			broken := filepath.Dir(paths[failing])
			if err := os.RemoveAll(broken); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(broken, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			l.Add(ip, "test", time.Hour)
			if err := l.MapError(); err == nil {
				t.Error("failed map write is not reported")
			}
			for name, path := range paths {
				data, _ := os.ReadFile(path)
				if listed := strings.Contains(string(data), ip); listed != (name != failing) {
					t.Errorf("%s map lists the address = %v", name, listed)
				}
			}

			if err := os.Remove(broken); err != nil {
				t.Fatal(err)
			}
			if expired := l.ExpiredEntries(); len(expired) != 0 {
				t.Fatalf("live entry expired: %+v", expired)
			}
			if err := l.MapError(); err != nil {
				t.Errorf("repaired map still reports %v", err)
			}
			for name, path := range paths {
				if data, _ := os.ReadFile(path); !strings.Contains(string(data), ip) {
					t.Errorf("%s map misses the address after the retry", name)
				}
			}
			if reloads != 2 {
				t.Errorf("nginx reloads = %d, want 2: the first map and the new address", reloads)
			}
		})
	}
}

// A write can replace the file and still fail. The retry then finds the map
// current, and Nginx has not loaded it yet.
func TestIPListReloadsNginxAfterAFailedWriteThatLanded(t *testing.T) {
	dir := t.TempDir()
	nginxMap := filepath.Join(dir, "nginx", "ips.map")
	l := NewIPList(filepath.Join(dir, "ips.txt"))
	reloads := 0
	l.SetNginxMap(nginxMap, func() error { reloads++; return nil })
	l.Add("203.0.113.5", "test", time.Hour)
	landed, err := os.ReadFile(nginxMap)
	if err != nil {
		t.Fatal(err)
	}
	l.Remove("203.0.113.5")
	reloads = 0

	if err := os.RemoveAll(filepath.Dir(nginxMap)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Dir(nginxMap), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	l.Add("203.0.113.5", "test", time.Hour)
	if err := os.Remove(filepath.Dir(nginxMap)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Dir(nginxMap), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nginxMap, landed, 0o644); err != nil {
		t.Fatal(err)
	}
	l.ExpiredEntries()
	l.ExpiredEntries()
	if reloads != 1 {
		t.Fatalf("nginx reloads = %d, want 1", reloads)
	}
}

// Nginx keeps the old map after a failed reload, so a listed visitor is not
// challenged. The failure must be visible, and the next maintenance pass must
// retry even when no address changed.
func TestIPListRetriesFailedNginxReload(t *testing.T) {
	dir := t.TempDir()
	l := NewIPList(filepath.Join(dir, "ips.txt"))
	reloads := 0
	var reloadErr error
	l.SetNginxMap(filepath.Join(dir, "ips.map"), func() error { reloads++; return reloadErr })
	reloadErr = errors.New("fixture reload failure")
	l.Add("203.0.113.5", "test", time.Hour)
	if err := l.MapError(); !errors.Is(err, reloadErr) {
		t.Errorf("map error = %v, want the reload failure", err)
	}
	l.CleanExpired()
	if err := l.MapError(); reloads != 3 || err == nil {
		t.Errorf("after a failed retry: %d reloads, error %v, want 3 and the failure", reloads, err)
	}
	reloadErr = nil
	l.CleanExpired()
	if err := l.MapError(); reloads != 4 || err != nil {
		t.Errorf("after a good retry: %d reloads, error %v, want 4 and none", reloads, err)
	}
	l.CleanExpired()
	if reloads != 4 {
		t.Errorf("reloads = %d, want no more once Nginx has the map", reloads)
	}
}

// Reloads can overlap. One that started before a later change may have read
// the old map, so its late success must not hide that the later one failed.
func TestIPListKeepsTheLatestReloadOutcome(t *testing.T) {
	dir := t.TempDir()
	l := NewIPList(filepath.Join(dir, "ips.txt"))
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	l.SetNginxMap(filepath.Join(dir, "ips.map"), func() error {
		switch calls.Add(1) {
		case 2:
			close(entered)
			<-release
		case 3:
			return errors.New("fixture reload failure")
		}
		return nil
	})
	done := make(chan struct{})
	go func() { l.Add("203.0.113.5", "test", time.Hour); close(done) }()
	<-entered
	l.Add("203.0.113.6", "test", time.Hour)
	close(release)
	<-done
	if l.MapError() == nil {
		t.Error("an older reload hid the failure of the latest one")
	}
}
