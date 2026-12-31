package phpshield

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// distroGlobs rebases the patterns onto root.
func distroGlobs(root string, globs []string) []string {
	var out []string
	for _, pattern := range globs {
		out = append(out, filepath.Join(root, pattern))
	}
	return out
}

func putFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The paths follow the Debian, Sury, RHEL and Remi packages.
func TestIniCoverageDistributionPHP(t *testing.T) {
	for _, tc := range []struct{ name, dir, program string }{
		{"debian fpm", "etc/php/8.4/fpm/conf.d", "usr/sbin/php-fpm8.4"},
		{"debian apache", "etc/php/8.4/apache2/conf.d", "usr/lib/apache2/modules/libphp8.4.so"},
		{"debian cgi", "etc/php/8.4/cgi/conf.d", "usr/bin/php-cgi8.4"},
		{"sury litespeed", "etc/php/8.4/litespeed/conf.d", "usr/bin/lsphp8.4"},
		{"rhel", "etc/php.d", "usr/sbin/php-fpm"},
		{"remi", "etc/opt/remi/php84/php.d", "opt/remi/php84/root/usr/sbin/php-fpm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, tc.dir)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			globs := distroGlobs(root, IniDirGlobs)
			// The directory outlives the package, and serves nobody then.
			written, missing, installed := IniCoverage(globs, "/s.php")
			if _, known := written[dir]; !known || installed || len(missing) != 0 {
				t.Fatalf("removed PHP: written %v, missing %v, installed %v", written, missing, installed)
			}
			addPHP(t, root, tc.program)
			if _, missing, installed = IniCoverage(globs, "/s.php"); !installed || !slices.Equal(missing, []string{dir}) {
				t.Fatalf("without the setting: missing %v, installed %v", missing, installed)
			}
			putFile(t, filepath.Join(dir, IniName), IniContent("/s.php", nil))
			if _, missing, installed = IniCoverage(globs, "/s.php"); !installed || len(missing) != 0 {
				t.Fatalf("with the setting: missing %v, installed %v", missing, installed)
			}
		})
	}
}

// A host with PHP from another stack has no such directory. Counting it as
// missing would report every Debian and cPanel host as uncovered.
func TestFixedIniDirAbsentIsNotMissing(t *testing.T) {
	root := t.TempDir()
	addPHP(t, root, "usr/bin/php")
	if _, missing, installed := IniCoverage([]string{filepath.Join(root, "etc/php.d")}, "/s.php"); installed || len(missing) != 0 {
		t.Fatalf("missing %v, installed %v", missing, installed)
	}
}

func TestIniDirGlobsLeaveOutDebianCLI(t *testing.T) {
	for _, pattern := range slices.Concat(IniDirGlobs, ManualIniDirGlobs) {
		if ok, err := filepath.Match(pattern, "/etc/php/8.4/cli/conf.d"); ok || err != nil {
			t.Errorf("%s matches the command-line PHP: %v", pattern, err)
		}
	}
}

func TestManualIniDirs(t *testing.T) {
	for dir, program := range map[string]string{
		"opt/plesk/php/8.3/etc/php.d":    "opt/plesk/php/8.3/sbin/php-fpm",
		"usr/local/php83/lib/php.conf.d": "usr/local/php83/sbin/php-fpm83",
	} {
		root := t.TempDir()
		addPHP(t, root, program)
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, missing, _ := IniCoverage(distroGlobs(root, ManualIniDirGlobs), "/s.php"); !slices.Equal(missing, []string{filepath.Join(root, dir)}) {
			t.Errorf("missing = %v, want %s", missing, dir)
		}
		if _, _, installed := IniCoverage(distroGlobs(root, IniDirGlobs), "/s.php"); installed {
			t.Errorf("%s would be written by CSM", dir)
		}
	}
}

// Only a version with no setting at all is a gap. An edited, overridden or
// linked one is somebody's choice, and a refused one would stop its sites.
func TestUnconfiguredIniDirs(t *testing.T) {
	root := t.TempDir()
	dir := func(version string) string {
		addPHP(t, root, "usr/sbin/php-fpm"+version)
		d := filepath.Join(root, "etc/php", version, "fpm/conf.d")
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		return d
	}
	fresh := dir("8.4")
	putFile(t, filepath.Join(dir("8.3"), IniName), IniContent("/s.php", nil))
	overridden := dir("8.2")
	putFile(t, filepath.Join(overridden, IniName), IniContent("/s.php", nil))
	putFile(t, filepath.Join(overridden, "zzzz-site.ini"), "auto_prepend_file = none\n")
	putFile(t, filepath.Join(dir("8.1"), IniName), "; emptied\n")
	if err := os.Symlink("/dev/null", filepath.Join(dir("8.0"), IniName)); err != nil {
		t.Fatal(err)
	}
	dir("7.4")
	if err := os.Remove(filepath.Join(root, "usr/sbin/php-fpm7.4")); err != nil {
		t.Fatal(err)
	}
	dir("7.3")
	putFile(t, filepath.Join(root, "etc/php/7.3/fpm/pool.d/www.conf"), "[www]\nphp_admin_value[open_basedir] = /var/www\n")
	if got := UnconfiguredIniDirs(distroGlobs(root, IniDirGlobs)); !slices.Equal(got, []string{fresh}) {
		t.Fatalf("unconfigured = %v, want %s", got, fresh)
	}
}

func TestRefusedBy(t *testing.T) {
	const fpm = "etc/php/8.4/fpm/"
	const pool, ini = fpm + "pool.d/www.conf", fpm + "php.ini"
	const vhost = "etc/apache2/sites-enabled/site.conf"
	for _, tc := range []struct {
		name, dir, file, body string
		refused               bool
	}{
		{"no setting", fpm, ini, "[PHP]\nmemory_limit = 128M\n;open_basedir =\n", false},
		{"commented", fpm, pool, "[www]\n;php_admin_value[open_basedir] = /var/www\n; chroot = /srv\n", false},
		{"empty", fpm, ini, "open_basedir =\n", false},
		{"lifted", fpm, pool, "[www]\nphp_admin_value[open_basedir] = none\n", false},
		{"quoted word is a path", fpm, ini, "open_basedir = \"none\"\n", true},
		{"covered by the directory", fpm, ini, "open_basedir = /var/www:/opt/csm/\n", false},
		{"covered without a slash", fpm, pool, "[www]\nphp_admin_value[open_basedir] = \"/var/www/$pool:/opt/csm\"\n", false},
		{"covered by the parent", fpm, ini, "open_basedir = '/var/www:/opt/'\n", false},
		{"covered by the root", fpm, ini, "open_basedir = /\n", false},
		{"similar name", fpm, ini, "open_basedir = /var/www:/opt/cs\n", true},
		{"blank before the entry", fpm, ini, "open_basedir = \"/var/www: /opt/csm/\"\n", true},
		{"php.ini", fpm, ini, "[PHP]\nopen_basedir = /var/www\n", true},
		{"path section", fpm, ini, "[PATH=/var/www/a]\nopen_basedir = /var/www/a\n", true},
		{"scan directory", fpm, fpm + "conf.d/20-site.ini", "open_basedir = /var/www\n", true},
		{"other spelling", fpm, ini, "OPEN_BASEDIR = /var/www\n", false},
		{"pool", fpm, pool, "[www]\nuser = www-data\nphp_admin_value[open_basedir] = /var/www\n", true},
		{"second pool", fpm, pool, "[a]\nphp_value[open_basedir] = /opt/csm/\n[b]\nphp_value[open_basedir] = /var/www/b\n", true},
		{"pool in the main file", fpm, fpm + "php-fpm.conf", "[www]\nphp_value[open_basedir] = /var/www\n", true},
		{"chroot", fpm, pool, "[www]\nchroot = /srv/www\n", true},
		{"empty chroot", fpm, pool, "[www]\nchroot =\n", false},
		{"disabled pool file", fpm, fpm + "pool.d/www.conf.bak", "[www]\nchroot = /srv/www\n", false},
		{"other version", fpm, "etc/php/8.3/fpm/pool.d/www.conf", "[www]\nchroot = /srv/www\n", false},
		{"apache site without the module", fpm, vhost, "php_admin_value open_basedir /var/www\n", false},
		{"apache site", "etc/php/8.4/apache2/", vhost, "<VirtualHost *:80>\n  php_admin_value open_basedir /var/www\n</VirtualHost>\n", true},
		{"apache quoted and continued", "etc/php/8.4/apache2/", vhost, "PHP_Value \"open_basedir\" \\\n  \"/var/www:/tmp\"\n", true},
		{"apache covered", "etc/php/8.4/apache2/", vhost, "php_admin_value open_basedir \"/var/www:/opt/csm/\"\n", false},
		{"apache lifted", "etc/php/8.4/apache2/", vhost, "php_admin_value open_basedir None\n", false},
		{"apache word is a path", "etc/php/8.4/apache2/", vhost, "php_admin_value open_basedir off\n", true},
		{"apache comment", "etc/php/8.4/apache2/", vhost, "# php_admin_value open_basedir /var/www\n", false},
		{"apache site with another suffix", "etc/php/8.4/apache2/", "etc/apache2/sites-enabled/100-site.vhost", "php_admin_value open_basedir /var/www\n", true},
		{"apache main file", "etc/php/8.4/apache2/", "etc/apache2/apache2.conf", "php_admin_value open_basedir /var/www\n", true},
		{"apache fragment", "etc/php/8.4/apache2/", "etc/apache2/conf-enabled/php.conf", "php_value open_basedir /var/www\n", true},
		{"nginx site", fpm, "etc/nginx/sites-enabled/shop", "location ~ \\.php$ {\n  fastcgi_param PHP_ADMIN_VALUE \"open_basedir=$document_root/:/tmp/:/proc/\";\n}\n", true},
		{"nginx shared parameters", fpm, "etc/nginx/fastcgi_params", "fastcgi_param PHP_VALUE open_basedir=/var/www;\n", true},
		{"nginx second setting", fpm, "etc/nginx/conf.d/a.conf", "fastcgi_param PHP_VALUE \"memory_limit=1G \\n open_basedir=/var/www\";\n", true},
		{"nginx setting on its own line", fpm, "etc/nginx/snippets/php.conf", "fastcgi_param PHP_VALUE 'memory_limit=1G\nopen_basedir=/var/www';\n", true},
		{"nginx covered", fpm, "etc/nginx/conf.d/a.conf", "fastcgi_param PHP_ADMIN_VALUE \"open_basedir=$document_root/:/opt/csm/\";\n", false},
		{"nginx lifted", fpm, "etc/nginx/conf.d/a.conf", "fastcgi_param PHP_ADMIN_VALUE \"open_basedir=none\";\n", false},
		{"nginx comment", fpm, "etc/nginx/conf.d/a.conf", "# fastcgi_param PHP_ADMIN_VALUE \"open_basedir=/var/www\";\n", false},
		{"nginx other setting", fpm, "etc/nginx/conf.d/a.conf", "fastcgi_param PHP_VALUE \"memory_limit=1G\";\nroot /var/www;\n", false},
		{"nginx beside the apache module", "etc/php/8.4/apache2/", "etc/nginx/conf.d/a.conf", "fastcgi_param PHP_VALUE open_basedir=/var/www;\n", false},
		{"apache passing to fpm", fpm, vhost, "ProxyFCGISetEnvIf \"true\" PHP_ADMIN_VALUE \"open_basedir=/var/www:/tmp\"\n", true},
		{"apache environment to fpm", fpm, "etc/apache2/conf-enabled/a.conf", "SetEnv PHP_VALUE \"open_basedir = /var/www\"\n", true},
		{"remi behind nginx", "etc/opt/remi/php84/", "etc/nginx/default.d/php.conf", "fastcgi_param PHP_VALUE open_basedir=/var/www;\n", true},
		{"remi pool", "etc/opt/remi/php84/", "etc/opt/remi/php84/php-fpm.d/www.conf", "[www]\nchroot = /srv\n", true},
		{"remi module", "etc/opt/remi/php84/", "etc/httpd/conf.d/site.conf", "php_admin_value open_basedir /var/www\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			file := filepath.Join(root, tc.file)
			putFile(t, file, tc.body)
			name := "conf.d"
			if strings.Contains(tc.dir, "remi") {
				name = "php.d"
			}
			var want []string
			if tc.refused {
				want = []string{file}
			}
			if got := RefusedBy(filepath.Join(root, tc.dir, name), nil); !slices.Equal(got, want) {
				t.Fatalf("refused by %v, want %v", got, want)
			}
		})
	}
}

// Writing one directory reaches every PHP that links to it, so each of them
// must be able to open the Shield.
func TestUnconfiguredIniDirsLinkedDirectory(t *testing.T) {
	const pool, vhost = "etc/php/8.4/fpm/pool.d/www.conf", "etc/apache2/sites-enabled/site.conf"
	for _, tc := range []struct{ name, link, target, program, file, body string }{
		{"linked version", "etc/php/current", "8.4", "usr/sbin/php-fpm8.4", pool, "[www]\nchroot = /srv\n"},
		{"shared by two interfaces", "etc/php/8.4/apache2/conf.d", "../fpm/conf.d", "usr/lib/apache2/modules/libphp8.4.so", vhost, "php_admin_value open_basedir /var/www\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			fpm := filepath.Join(root, "etc/php/8.4/fpm/conf.d")
			addPHP(t, root, "usr/sbin/php-fpm8.4")
			putFile(t, filepath.Join(fpm, "10-opcache.ini"), "")
			link := filepath.Join(root, tc.link)
			if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(tc.target, link); err != nil {
				t.Fatal(err)
			}
			putFile(t, filepath.Join(root, tc.file), tc.body)
			addPHP(t, root, tc.program)
			if got := UnconfiguredIniDirs(distroGlobs(root, IniDirGlobs)); len(got) != 0 {
				t.Fatalf("unconfigured = %v, want none", got)
			}
			if err := os.Remove(filepath.Join(root, tc.file)); err != nil {
				t.Fatal(err)
			}
			if got := UnconfiguredIniDirs(distroGlobs(root, IniDirGlobs)); !slices.Contains(got, fpm) {
				t.Fatalf("unconfigured = %v without the restriction, want %s", got, fpm)
			}
		})
	}
}

func TestRefusedByUnreadableFile(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc/php/8.4/fpm/conf.d")
	pool := filepath.Join(root, "etc/php/8.4/fpm/pool.d/www.conf")
	putFile(t, pool, strings.Repeat(";\n", maxPHPConfig/2+1))
	if got := RefusedBy(dir, nil); !slices.Equal(got, []string{pool}) {
		t.Errorf("file over the limit: %v", got)
	}
	if err := os.Remove(pool); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("gone", pool); err != nil {
		t.Fatal(err)
	}
	if got := RefusedBy(dir, nil); !slices.Equal(got, []string{pool}) {
		t.Errorf("dangling link: %v", got)
	}
	// Not a directory, so there are no pool files to read.
	pools := filepath.Dir(pool)
	if err := os.RemoveAll(pools); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("pool.d", pools); err != nil {
		t.Fatal(err)
	}
	if got := RefusedBy(dir, nil); !slices.Equal(got, []string{pools}) {
		t.Errorf("unreadable pool directory: %v", got)
	}
}

func TestRefusedByRHELDirectory(t *testing.T) {
	root := t.TempDir()
	prev := rhelIniDir
	t.Cleanup(func() { rhelIniDir = prev })
	rhelIniDir = filepath.Join(root, "etc/php.d")
	if got := RefusedBy(rhelIniDir, nil); len(got) != 0 {
		t.Fatalf("refused by %v with no configuration", got)
	}
	var want []string
	for file, body := range map[string]string{
		"etc/php.ini":               "open_basedir = /var/www\n",
		"etc/php-fpm.d/www.conf":    "[www]\nphp_admin_value[open_basedir] = /var/www\n",
		"etc/httpd/conf.d/a.conf":   "php_admin_value open_basedir /var/www\n",
		"etc/httpd/conf/httpd.conf": "php_admin_value open_basedir /var/www\n",
	} {
		putFile(t, filepath.Join(root, file), body)
		want = append(want, filepath.Join(root, file))
	}
	slices.Sort(want)
	if got := RefusedBy(rhelIniDir, nil); !slices.Equal(got, want) {
		t.Fatalf("refused by %v, want %v", got, want)
	}
}

// These stacks were always written without a check.
func TestRefusedByLeavesOtherStacksAlone(t *testing.T) {
	for _, etc := range []string{"opt/cpanel/ea-php84/root/etc", "opt/alt/php84/etc", "usr/local/lsws/lsphp84/etc"} {
		root := t.TempDir()
		putFile(t, filepath.Join(root, etc, "php.ini"), "open_basedir = /home\n")
		if got := RefusedBy(filepath.Join(root, etc, "php.d"), nil); len(got) != 0 {
			t.Errorf("%s refused by %v", etc, got)
		}
	}
}
