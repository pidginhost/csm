//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/safepath"
)

// While CSM moves a directory between mounts, its files sit in a private
// directory. A response there would take them out of the unfinished tree. An
// account can use the same names, so only the daemon's own events are left out.
func TestOwnTreeMoveIsNotAnalysed(t *testing.T) {
	site := filepath.Join(t.TempDir(), "public_html")
	staged := filepath.Join(site, ".csm-restore-X", safepath.StagedTree)
	restored := filepath.Join(site, "restored")
	for _, dir := range []string{staged, restored} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "x.php"), []byte(`<?php system($_POST['c']);`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	self, other := int32(os.Getpid()), int32(os.Getppid())
	for _, tc := range []struct {
		name string
		path string
		pid  int32
		want int
	}{
		{"own copy", filepath.Join(staged, "x.php"), self, 0},
		{"account with the same names", filepath.Join(staged, "x.php"), other, 1},
		{"own write elsewhere", filepath.Join(restored, "x.php"), self, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fm := placementTestMonitor(make(chan alert.Finding, 16))
			fd, err := unix.Open(tc.path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			fm.handleEvent(fd, tc.pid, unix.FAN_CLOSE_WRITE)
			if got := len(queuedPlacements(t, fm)); got != tc.want {
				t.Errorf("write queued %d events, want %d", got, tc.want)
			}
			fm = placementTestMonitor(make(chan alert.Finding, 16))
			fm.handlePlacement(placementOf(t, tc.path, tc.pid))
			if got := len(queuedPlacements(t, fm)); got != tc.want {
				t.Errorf("rename queued %d events, want %d", got, tc.want)
			}
			dir := placementOf(t, filepath.Dir(tc.path), tc.pid)
			dir.IsDir = true
			fm = placementTestMonitor(make(chan alert.Finding, 16))
			fm.recoverDroppedPlacement(dir)
			if got := len(fm.placedDirs); got != tc.want {
				t.Errorf("dropped directory event queued %d walks, want %d", got, tc.want)
			}
		})
	}
}
