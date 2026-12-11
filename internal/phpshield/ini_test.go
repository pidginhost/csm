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
	missing := write("missing", "")
	emptied := write("emptied", "; nothing\n")
	elsewhere := write("elsewhere", "auto_prepend_file = /tmp/other.php\n")
	linked := write("linked", "")
	if err := os.Symlink(filepath.Join(dir, "loads", "php.d", IniName), filepath.Join(linked, IniName)); err != nil {
		t.Fatal(err)
	}
	got := IniDirsWithoutShield([]string{filepath.Join(dir, "*", "php.d")}, script)
	want := []string{emptied, elsewhere, linked, missing}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("dirs without the Shield = %v, want %v", got, want)
	}
}
