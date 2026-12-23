package phpshield

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// addPHP gives the PHP installation under root one program.
func addPHP(t *testing.T, root, program string) {
	t.Helper()
	path := filepath.Join(root, program)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o755); err != nil {
		t.Fatal(err)
	}
}

// installedIniDir returns the empty ini directory of an installed PHP.
func installedIniDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	addPHP(t, root, "usr/bin/php")
	dir := filepath.Join(root, "etc", "php.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestIniDirsWithoutShield(t *testing.T) {
	dir := t.TempDir()
	addPHP(t, dir, "usr/bin/php")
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
	_, got, _ := IniCoverage([]string{filepath.Join(dir, "*", "php.d")}, script)
	want := []string{emptied, elsewhere, linked, missing, comment, overridden, suffix, later, scoped}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("dirs without the Shield = %v, want %v", got, want)
	}
}

func TestIniCoverageRequiresExactKey(t *testing.T) {
	dir := installedIniDir(t)
	body := "auto_prepend_file=none\rAUTO_PREPEND_FILE=/s.php\r"
	if err := os.WriteFile(filepath.Join(dir, IniName), []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	if _, got, _ := IniCoverage([]string{dir}, "/s.php"); !slices.Equal(got, []string{dir}) {
		t.Fatalf("case variant counted as coverage: missing %v", got)
	}
}

func TestIniCoverageRequiresBothPHPReadings(t *testing.T) {
	dir := installedIniDir(t)
	if err := os.WriteFile(filepath.Join(dir, IniName), []byte(IniContent("/s.php", nil)), 0644); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"a=\"\\\\\" \r", "a=\"\\\\\" \"\r"} {
		for _, target := range []string{"none", "/s.php"} {
			body := prefix + "auto_prepend_file=" + target + "\r; \"\n"
			if err := os.WriteFile(filepath.Join(dir, "zzzz-site.ini"), []byte(body), 0644); err != nil {
				t.Fatal(err)
			}
			_, missing, _ := IniCoverage([]string{dir}, "/s.php")
			if (len(missing) != 0) != (target == "none") {
				t.Errorf("later setting %q: missing = %v", body, missing)
			}
		}
	}
}

// The directory layouts and program names follow the EasyApache, alt-php and
// LiteSpeed packages.
func TestIniCoverageSkipsRemovedPHP(t *testing.T) {
	const ea, alt, ls = "opt/cpanel/ea-php82/root", "opt/alt/php82", "usr/local/lsws/lsphp82"
	link := func(t *testing.T, target, path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	program := func(name string) func(*testing.T, string) {
		return func(t *testing.T, root string) { addPHP(t, root, name) }
	}
	for _, tc := range []struct {
		name, root string
		setup      func(t *testing.T, root string)
		installed  bool
	}{
		{"ea removed", ea, func(*testing.T, string) {}, false},
		{"alt removed", alt, func(*testing.T, string) {}, false},
		{"litespeed removed", ls, func(*testing.T, string) {}, false},
		{"alt leftover ini link", alt, func(t *testing.T, root string) {
			link(t, filepath.Join(root, "etc/php.d.all/default.ini"), filepath.Join(root, "etc/php.d/default.ini"))
		}, false},
		{"leftover program link", ea, func(t *testing.T, root string) {
			link(t, filepath.Join(root, "usr/bin/php-gone"), filepath.Join(root, "usr/bin/php"))
		}, false},
		{"leftover build tools", alt, func(t *testing.T, root string) {
			for _, name := range []string{"phpize", "php-config", "pear"} {
				addPHP(t, root, "usr/bin/"+name)
			}
		}, false},
		{"file in place of a program directory", ea, program("usr"), false},
		{"directory named like PHP", ea, program("usr/bin/php/readme"), false},
		{"ea cli", ea, program("usr/bin/php"), true},
		{"ea fpm without cli", ea, program("usr/sbin/php-fpm"), true},
		{"ea litespeed only", ea, program("usr/bin/lsphp"), true},
		{"ea apache module only", ea, program("usr/lib64/apache2/modules/libphp7.so"), true},
		{"alt cgi only", alt, program("usr/bin/php-cgi"), true},
		{"alt fpm without cli", alt, program("usr/sbin/php-fpm"), true},
		{"alt apache module only", alt, program("usr/lib64/httpd/modules/libphp.so"), true},
		{"litespeed", ls, program("bin/lsphp"), true},
		{"versioned program", ls, program("bin/php8.2"), true},
		{"program behind a link", ea, func(t *testing.T, root string) {
			elsewhere := t.TempDir()
			addPHP(t, elsewhere, "php")
			link(t, filepath.Join(elsewhere, "php"), filepath.Join(root, "usr/bin/php"))
		}, true},
		{"programs in a linked tree", alt, func(t *testing.T, root string) {
			elsewhere := t.TempDir()
			addPHP(t, elsewhere, "sbin/php-fpm")
			link(t, elsewhere, filepath.Join(root, "usr"))
		}, true},
		{"ini directory linked out of the installation", alt, func(t *testing.T, root string) {
			addPHP(t, root, "usr/bin/lsphp")
			dir := filepath.Join(root, "etc", "php.d")
			if err := os.Remove(dir); err != nil {
				t.Fatal(err)
			}
			link(t, t.TempDir(), dir)
		}, true},
		{"ini directory linked into another root", alt, func(t *testing.T, root string) {
			chroot := t.TempDir()
			addPHP(t, chroot, "usr/bin/php")
			if err := os.Rename(filepath.Join(root, "etc"), filepath.Join(chroot, "etc")); err != nil {
				t.Fatal(err)
			}
			link(t, filepath.Join(chroot, "etc"), filepath.Join(root, "etc"))
		}, true},
		{"program cannot be resolved", ea, func(t *testing.T, root string) {
			link(t, "php", filepath.Join(root, "usr/bin/php"))
		}, true},
		{"program directory cannot be resolved", ls, func(t *testing.T, root string) {
			link(t, "bin", filepath.Join(root, "bin"))
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			root := filepath.Join(base, tc.root)
			dir := filepath.Join(root, "etc", "php.d")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			tc.setup(t, root)
			var globs []string
			for _, pattern := range IniDirGlobs {
				globs = append(globs, filepath.Join(base, pattern))
			}
			written, missing, installed := IniCoverage(globs, "/s.php")
			if installed != tc.installed || slices.Contains(missing, dir) != tc.installed {
				t.Fatalf("installed = %v, missing = %v, want installed %v", installed, missing, tc.installed)
			}
			// A PHP-FPM started before the removal can still read this directory.
			if at, ok := written[dir]; !ok || !at.IsZero() {
				t.Fatalf("written = %v, want %s with no time", written, dir)
			}
		})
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
