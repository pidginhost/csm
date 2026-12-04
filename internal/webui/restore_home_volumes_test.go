package webui

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
)

// Restore follows the same account roots as scanning and quarantine, so a
// file taken from a further home partition (/home2) can be put back, and the
// account boundary there is enforced like under /home.
func TestQuarantineRestoreCoversHomeVolumes(t *testing.T) {
	base := t.TempDir()
	home, home2 := filepath.Join(base, "home"), filepath.Join(base, "home2")
	t.Cleanup(checks.SetAccountHomeRootsForTest([]string{home, home2}))

	roots, err := quarantineRootsForConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{home, home2} {
		if !slices.Contains(roots, want) {
			t.Errorf("restore roots %q lack %s", roots, want)
		}
	}
	path := filepath.Join(home2, "carol", "public_html", "x.php")
	if got, want := homeAccountRoot(path), filepath.Join(home2, "carol"); got != want {
		t.Errorf("homeAccountRoot(%s) = %q, want %q", path, got, want)
	}
}

func TestRestoreRootsRejectRetargetedHomeVolume(t *testing.T) {
	base, outside := t.TempDir(), t.TempDir()
	volume := filepath.Join(base, "home2")
	t.Cleanup(checks.SetAccountHomeRootsForTest([]string{volume}))
	if err := os.Symlink(outside, volume); err != nil {
		t.Fatal(err)
	}
	roots, _ := quarantineRootsForConfig(nil)
	if slices.Contains(roots, outside) {
		t.Fatalf("restore granted a home volume alias target: %q", roots)
	}
}
