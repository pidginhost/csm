package phpshield

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestIniDirsWithoutShield(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "php_shield.php")
	write := func(name, body string) string {
		d := filepath.Join(dir, name, "php.d")
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if body != "" {
			if err := os.WriteFile(filepath.Join(d, IniName), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	write("loads", "auto_prepend_file = "+script+"\n")
	comment := write("comment", "; auto_prepend_file = "+script+"\n")
	overridden := write("overridden", "auto_prepend_file = "+script+"\nauto_prepend_file = none\n")
	suffix := write("suffix", "auto_prepend_file = "+script+".old\n")
	write("quoted", "auto_prepend_file = \""+script+"\" ; generated\n")
	later := write("later", "auto_prepend_file = "+script+"\n")
	if err := os.WriteFile(filepath.Join(later, "zzzz-operator.ini"), []byte("auto_prepend_file = none\n"), 0644); err != nil {
		t.Fatal(err)
	}
	scoped := write("scoped", "auto_prepend_file = "+script+"\n")
	if err := os.WriteFile(filepath.Join(scoped, "10-site.ini"), []byte("[PATH=/site]\nauto_prepend_file = none\n"), 0644); err != nil {
		t.Fatal(err)
	}
	missing := write("missing", "")
	emptied := write("emptied", "; nothing\n")
	elsewhere := write("elsewhere", "auto_prepend_file = /tmp/other.php\n")
	linked := write("linked", "")
	if err := os.Symlink(filepath.Join(dir, "loads", "php.d", IniName), filepath.Join(linked, IniName)); err != nil {
		t.Fatal(err)
	}
	_, got := IniCoverage([]string{filepath.Join(dir, "*", "php.d")}, script)
	want := []string{emptied, elsewhere, linked, missing, comment, overridden, suffix, later, scoped}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("dirs without the Shield = %v, want %v", got, want)
	}
}

func TestIniCoverageRequiresExactKey(t *testing.T) {
	dir := t.TempDir()
	body := "auto_prepend_file=none\rAUTO_PREPEND_FILE=/s.php\r"
	if err := os.WriteFile(filepath.Join(dir, IniName), []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	if _, got := IniCoverage([]string{dir}, "/s.php"); !slices.Equal(got, []string{dir}) {
		t.Fatalf("case variant counted as coverage: missing %v", got)
	}
}

func TestIniCoverageRequiresBothPHPReadings(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, IniName), []byte(IniContent("/s.php", nil)), 0644); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"a=\"\\\\\" \r", "a=\"\\\\\" \"\r"} {
		for _, target := range []string{"none", "/s.php"} {
			body := prefix + "auto_prepend_file=" + target + "\r; \"\n"
			if err := os.WriteFile(filepath.Join(dir, "zzzz-site.ini"), []byte(body), 0644); err != nil {
				t.Fatal(err)
			}
			_, missing := IniCoverage([]string{dir}, "/s.php")
			if (len(missing) != 0) != (target == "none") {
				t.Errorf("later setting %q: missing = %v", body, missing)
			}
		}
	}
}

func TestPinnedDirsKeepsUndisputedPins(t *testing.T) {
	body := IniContent("/s.php", []string{"/home", "/home2"}) + "a=\"\\\\\" \rauto_prepend_file=none\r; \"\n"
	if got := PinnedDirs([]byte(body), "/s.php"); !slices.Equal(got, []string{"/home"}) {
		t.Fatalf("installed pins = %v, want /home only", got)
	}
}

func TestPinnedDirsWithCommentsAndMultilineValues(t *testing.T) {
	body := "[PATH=/home] ; sites\rauto_prepend_file=/s.php\r" +
		"error_log=prefix\"text\r[PATH=/other]\rauto_prepend_file=/s.php\rend\"\r"
	if got := PinnedDirs([]byte(body), "/s.php"); !slices.Equal(got, []string{"/home"}) {
		t.Fatalf("installed pins = %v, want /home only", got)
	}
}
