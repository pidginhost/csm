package phpshield

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestIniContentPinsTheShield(t *testing.T) {
	const plain = "; CSM PHP Shield - runtime protection\nauto_prepend_file = /s.php\n"
	if got := IniContent("/s.php", nil); got != plain {
		t.Fatalf("unpinned = %q", got)
	}
	got := IniContent("/s.php", []string{"/home", "/home2"})
	want := plain + "; Accounts cannot override a setting in these sections.\n" +
		"[PATH=/home]\nauto_prepend_file = /s.php\n[PATH=/home2]\nauto_prepend_file = /s.php\n"
	if got != want {
		t.Fatalf("pinned = %q", got)
	}
	if dirs := PinnedDirs([]byte(got), "/s.php"); !slices.Equal(dirs, []string{"/home", "/home2"}) {
		t.Errorf("pinned dirs = %v", dirs)
	}
	if dirs := PinnedDirs([]byte(got), "/other.php"); len(dirs) != 0 {
		t.Errorf("another script counted as the Shield: %v", dirs)
	}
	if dirs := PinnedDirs([]byte(plain), "/s.php"); len(dirs) != 0 {
		t.Errorf("unpinned dirs = %v", dirs)
	}
}

// PHP looks a section up by each parent directory of the script, never "/",
// so the first level covers every site below it.
func TestPinDirsUsesTheFirstDirectoryAndItsTarget(t *testing.T) {
	links := map[string]string{"/home": "/data/home", "/home/alice/www": "/srv/alice"}
	resolve := func(p string) (string, error) {
		if to, ok := links[p]; ok {
			return to, nil
		}
		if p == "/gone" {
			return "", os.ErrNotExist
		}
		return p, nil
	}
	got := PinDirs([]string{"/home", "/home/alice/www", "/home2/", "/var/www/html", "/gone", "/", "", "relative", "/a]b", "/x;y/z", "/\nq/z"}, resolve)
	if want := []string{"/data", "/gone", "/home", "/home2", "/srv", "/var"}; !slices.Equal(got, want) {
		t.Fatalf("dirs = %v, want %v", got, want)
	}
}

func TestIniCoverageAcceptsPinnedShield(t *testing.T) {
	dir := installedIniDir(t)
	if err := os.WriteFile(filepath.Join(dir, IniName), []byte(IniContent("/s.php", []string{"/home"})), 0o644); err != nil {
		t.Fatal(err)
	}
	written, missing, installed := IniCoverage([]string{dir}, "/s.php")
	if len(written) != 1 || len(missing) != 0 || !installed {
		t.Fatalf("written = %v, missing = %v, installed = %v", written, missing, installed)
	}
}

func TestPinnedDirsUsesEffectiveSettings(t *testing.T) {
	data := IniContent("/s.php", []string{"/home", "/home2"}) +
		"auto_prepend_file = none\n" +
		"other = \"example\n[PATH=/fake]\nauto_prepend_file = /s.php\n\"\n" +
		"[PATH=/broken\nauto_prepend_file = /s.php\n"
	if got := PinnedDirs([]byte(data), "/s.php"); !slices.Equal(got, []string{"/home"}) {
		t.Fatalf("counted ineffective pins: %v", got)
	}
}
