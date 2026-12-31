//go:build linux

package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/processctx"
)

func statusChanged(t *testing.T, path string, follow bool) time.Time {
	t.Helper()
	stat := os.Lstat
	if follow {
		stat = os.Stat
	}
	fi, err := stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return time.Unix(st.Ctim.Sec, st.Ctim.Nsec)
}

// pure-ftpd reads its configuration only at start. A source copied or moved
// into place keeps an older modification time, so the change that counts is
// the latest status change of the path and, for a link, of its target.
func TestPureFTPDConfigChanged(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "pure-ftpd.conf")
	target := filepath.Join(dir, "DontResolve.real")
	link := filepath.Join(dir, "DontResolve")
	for _, p := range []string{conf, target} {
		if err := os.WriteFile(p, []byte("yes\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, p := range []string{conf, target} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}

	changed, ok := PureFTPDConfigChanged([]string{conf, link})
	want := slices.MaxFunc([]time.Time{
		statusChanged(t, conf, false), statusChanged(t, link, false), statusChanged(t, link, true),
	}, time.Time.Compare)
	if !ok || !changed.Equal(want) {
		t.Fatalf("PureFTPDConfigChanged = %v, %v; want %v", changed, ok, want)
	}
	if !changed.After(old) {
		t.Fatalf("a back-dated source counted as changed at %v", changed)
	}

	if _, ok := PureFTPDConfigChanged([]string{conf, filepath.Join(dir, "gone")}); ok {
		t.Fatal("a source that cannot be read had a known change time")
	}
	if _, ok := PureFTPDConfigChanged(nil); ok {
		t.Fatal("no sources had a known change time")
	}
}

func TestPureFTPDBinariesMatchInstalledNames(t *testing.T) {
	names := PureFTPDBinaries()
	for _, want := range []string{"pure-ftpd", "pure-ftpd-mysql", "pure-ftpd-postgresql", "pure-ftpd-ldap"} {
		if !slices.Contains(names, want) {
			t.Fatalf("PureFTPDBinaries() = %v, missing %s", names, want)
		}
	}
}

// A virtual /proc/stat can date boot to the start of the container
// while /proc/PID/stat still counts ticks from the host's boot.
func TestPureFTPDConfigVirtualBootTime(t *testing.T) {
	root := t.TempDir()
	configs := []string{filepath.Join(root, "pure-ftpd.conf")}
	if err := os.WriteFile(configs[0], []byte("DontResolve yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed := statusChanged(t, configs[0], true)
	previous := pureFTPDBootTime
	pureFTPDBootTime = func() (time.Time, error) { return changed.Add(-2 * time.Hour), nil }
	t.Cleanup(func() { pureFTPDBootTime = previous })
	boot := changed.Add(-time.Hour).Truncate(time.Second)
	if err := os.WriteFile(filepath.Join(root, "stat"), fmt.Appendf(nil, "btime %d\n", boot.Unix()), 0o600); err != nil {
		t.Fatal(err)
	}
	proc := processctx.NewProcReader(root, time.Second)
	path := filepath.Join(root, "sys/kernel/random/boot_id")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", "0f5e3c2a-1b4d-4e6f-8a9b-0c1d2e3f4a5b"} {
		if id != "" {
			if err := os.WriteFile(path, []byte(id), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, age := range []time.Duration{time.Minute, 0} {
			start := boot.Add(2*time.Hour - age)
			if got, ok := PureFTPDReadConfig(PureFTPDRecord{}, proc, 10, start, configs); ok || got != (PureFTPDRecord{}) {
				t.Errorf("boot ID %q: trusted a server started %v before the change", id, age)
			}
		}
		const later = 2*time.Hour + time.Second
		if _, offset := proc.StartIdentity(boot.Add(later)); offset != later {
			t.Errorf("boot ID %q: start offset = %v, want %v", id, offset, later)
		}
		got, ok := PureFTPDReadConfig(PureFTPDRecord{}, proc, 10, boot.Add(later), configs)
		if !ok {
			t.Fatalf("boot ID %q: rejected a server started after the change", id)
		}
		if id == "" {
			if got != (PureFTPDRecord{}) {
				t.Error("recorded a server without a boot identity")
			}
		} else if got.PID != 10 || got.BootID != id || got.StartOffset != later || got.SHA256 == "" {
			t.Errorf("wrong server record: %+v", got)
		}
	}
	pureFTPDBootTime = func() (time.Time, error) { return time.Time{}, os.ErrPermission }
	if _, ok := PureFTPDReadConfig(PureFTPDRecord{}, proc, 10, boot.Add(2*time.Hour+time.Second), configs); ok {
		t.Fatal("an unavailable boot clock established freshness")
	}
}
