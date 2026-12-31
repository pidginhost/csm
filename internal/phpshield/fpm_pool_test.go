package phpshield

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/platform"
)

// poolHost is a proc root whose processes read filesystems of their own.
type poolHost struct {
	t      *testing.T
	proc   string
	host   string // the root init sees
	script string
}

func newPoolHost(t *testing.T) *poolHost {
	h := &poolHost{t: t, proc: t.TempDir(), host: filepath.Join(t.TempDir(), "root"), script: "/opt/csm/php_shield.php"}
	h.put(filepath.Join(h.proc, "uptime"), "100000.00 0.00\n")
	h.put(filepath.Join(h.host, h.script), "<?php // shield")
	h.link(h.host, filepath.Join(h.proc, "1", "root"))
	return h
}

func (h *poolHost) put(path, body string) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *poolHost) link(target, path string) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		h.t.Fatal(err)
	}
}

// master adds a PHP-FPM started at uptime seconds that reads config under root.
func (h *poolHost) master(pid int, root, config string, uptime int) {
	dir := filepath.Join(h.proc, fmt.Sprint(pid))
	h.link("/usr/sbin/php-fpm8.3", filepath.Join(dir, "exe"))
	h.link(root, filepath.Join(dir, "root"))
	h.put(filepath.Join(dir, "status"), "Uid:\t0\t0\t0\t0\n")
	h.put(filepath.Join(dir, "cmdline"), "php-fpm: master process ("+config+")")
	h.put(filepath.Join(dir, "stat"), fmt.Sprintf("%d (php-fpm8.3) S %s%d 0 0\n", pid, strings.Repeat("0 ", 18), uptime*100))
}

// PHP-FPM in a container reads the container's ini directory, which can have
// the name of one on the host. Nothing on the host can load the Shield there.
func TestFPMMastersInAContainerReadNoHostDirectory(t *testing.T) {
	h := newPoolHost(t)
	h.master(42, h.host, "/etc/php/8.3/fpm/php-fpm.conf", 10)
	h.master(43, t.TempDir(), "/etc/php/8.3/fpm/php-fpm.conf", 10)
	h.put(filepath.Join(h.proc, "43/cgroup"), "0::/system.slice/php8.3-fpm.service\n")
	h.master(44, t.TempDir(), "relative.conf", 10)
	masters, err := FPMMasters(h.proc)
	if err != nil {
		t.Fatalf("a container's PHP-FPM made the scan incomplete: %v", err)
	}
	if len(masters) != 2 || masters[1].PID != 43 || masters[1].IniDir != "" || masters[1].Unit != "" {
		t.Fatalf("container claimed a host directory or service: %+v", masters)
	}
	const dir = "/etc/php/8.3/fpm/conf.d"
	got := UncoveredFPM(masters, map[string]time.Time{dir: {}}, []string{"/etc/php/*/fpm/conf.d"})
	if len(got) != 1 || got[0].PID != 42 {
		t.Fatalf("uncovered = %+v, want only the host's PHP-FPM", got)
	}
	if got := UncoveredFPM(masters, nil, []string{"*"}); len(got) != 0 {
		t.Fatalf("matched a container as a host directory: %+v", got)
	}
}

func TestFPMMastersNeedsBothRoots(t *testing.T) {
	for _, pid := range []string{"1", "42"} {
		t.Run(pid, func(t *testing.T) {
			h := newPoolHost(t)
			h.master(42, h.host, "/etc/php-fpm.conf", 10)
			if err := os.Remove(filepath.Join(h.proc, pid, "root")); err != nil {
				t.Fatal(err)
			}
			if masters, err := FPMMasters(h.proc); err == nil || len(masters) != 0 {
				t.Fatalf("inferred a host master without both roots: %+v, %v", masters, err)
			}
		})
	}
}

func TestFPMPoolKeepsProcessIdentity(t *testing.T) {
	const conf = "/srv/php/php-fpm.conf"
	h := newPoolHost(t)
	other := filepath.Join(t.TempDir(), "root")
	h.put(filepath.Join(other, h.script), "<?php // shield")
	for _, root := range []string{h.host, other} {
		h.put(filepath.Join(root, conf), "[www]\nphp_value[auto_prepend_file] = "+h.script+"\n")
	}
	m := h.start(h.host, conf)
	if !h.loads(m) {
		t.Fatal("fixture has no covered master")
	}
	if err := os.Rename(filepath.Join(h.proc, "42"), filepath.Join(h.proc, "old")); err != nil {
		t.Fatal(err)
	}
	next := h.start(h.host, conf)
	if !h.loads(next) || h.loads(m) {
		t.Fatal("did not distinguish a new process from the previous master")
	}
	link := filepath.Join(h.proc, "42/root")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	h.link(other, link)
	swapped := h.supervisor()
	swapped.Started = next.Started
	if !h.loads(swapped) || h.loads(next) {
		t.Fatal("did not distinguish a new root from the previous one")
	}
}

func TestActiveIniDirsIgnoresContainer(t *testing.T) {
	h := newPoolHost(t)
	conf := filepath.Join(h.host, "etc/php/8.3/fpm/php-fpm.conf")
	dir := filepath.Join(filepath.Dir(conf), "conf.d")
	h.put(filepath.Join(dir, "10-opcache.ini"), "")
	h.master(42, t.TempDir(), conf, 10)
	if dirs := ActiveIniDirs([]string{dir}, h.proc); len(dirs) != 0 {
		t.Fatalf("container made a removed host PHP active: %v", dirs)
	}
	h.master(43, h.host, conf, 10)
	if dirs := ActiveIniDirs([]string{dir}, h.proc); len(dirs) != 1 || dirs[0] != dir {
		t.Fatalf("missed the running host PHP: %v", dirs)
	}
}

func TestFPMMasterLoadsShieldFromItsPools(t *testing.T) {
	const (
		conf = "/srv/php/php-fpm.conf"
		main = "[global]\npid = /run/fpm.pid\ninclude = /srv/php/pool.d/*.conf\n"
		good = "php_admin_value[auto_prepend_file] = /opt/csm/php_shield.php\n"
	)
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"one pool", map[string]string{conf: "[www]\n" + good}, true},
		{"heading and setting on one line", map[string]string{conf: "[www] " + good}, true},
		{"single quoted value", map[string]string{conf: "[www]\nphp_value[auto_prepend_file] = '/opt/csm/php_shield.php'; comment\n"}, true},
		{"same pool in another case", map[string]string{conf: "[WWW]\nuser = web\n[www]\n" + good}, true},
		{"space inside pool name", map[string]string{conf: "[www]\n" + good + "[www ]\nuser = web\n"}, false},
		{"space after global", map[string]string{conf: "[www]\n" + good + "[global ]\nuser = web\n"}, false},
		{"bracket inside pool name", map[string]string{conf: "[www]\n" + good + "[[www]\nuser = web\n"}, false},
		{"non ASCII pool names", map[string]string{conf: "[\u00c4]\n" + good + "[\u00e4]\nuser = web\n"}, false},
		{"pool name from the environment", map[string]string{conf: "[www]\n" + good + "[${POOL}]\nuser = web\n"}, false},
		{"separate section after BOM", map[string]string{conf: "[www]\n" + good + "\ufeff[extra]\nuser = web\n"}, false},
		{"BOM before include", map[string]string{conf: "[www]\n" + good + "\ufeffinclude=/srv/extra.conf\n", "/srv/extra.conf": "[extra]\nuser = web\n"}, false},
		{"BOM and CRLF", map[string]string{conf: "\ufeff[www]\r\n" + strings.ReplaceAll(good, "\n", "\r\n")}, true},
		{"NUL ends an FPM line", map[string]string{conf: "[www]\nuser = web\x00\r" + good}, false},
		{"older FPM splits a long line", map[string]string{conf: "[www]\n" + good + strings.Repeat(";", 1024) + "[extra]\nuser = web\n"}, false},
		{"trailing nonbreaking space in path", map[string]string{conf: "[www]\n" + strings.TrimSpace(good) + "\u00a0\n"}, false},
		{"chroot", map[string]string{conf: "[www]\nCHROOT = /srv/jail\n" + good}, false},
		{"open_basedir", map[string]string{conf: "[www]\nphp_admin_value[open_basedir] = /srv\n" + good}, false},
		{"open_basedir includes Shield", map[string]string{conf: "[www]\nphp_admin_value[open_basedir] = /srv:/opt/csm/\n" + good}, true},
		{"open_basedir is an expression", map[string]string{conf: "[www]\nphp_admin_value[open_basedir] = 0|0:/opt/csm/\n" + good}, false},
		{"literal operator in path list", map[string]string{conf: "[www]\nphp_value[open_basedir] = '/srv/a&b:/opt/csm/'\n" + good}, true},
		{"included pools", map[string]string{conf: main, "/srv/php/pool.d/a.conf": "[a]\n" + good, "/srv/php/pool.d/b.conf": "[b]\nphp_value[auto_prepend_file] = \"/opt/csm/php_shield.php\"\n"}, true},
		{"pool inherited by include", map[string]string{conf: "[www]\ninclude = /srv/php/extra.conf\n", "/srv/php/extra.conf": good}, true},
		{"pool inherited from include", map[string]string{conf: "[www]\ninclude = /srv/php/extra.conf\n" + good, "/srv/php/extra.conf": "[extra]\nuser = web\n"}, false},
		{"settings of one pool in two files", map[string]string{conf: main, "/srv/php/pool.d/a.conf": "[a]\nuser = a\n", "/srv/php/pool.d/b.conf": "[a]\n" + good}, true},
		{"one pool without it", map[string]string{conf: main, "/srv/php/pool.d/a.conf": "[a]\n" + good, "/srv/php/pool.d/b.conf": "[b]\nuser = b\n"}, false},
		{"another prepend file", map[string]string{conf: "[www]\nphp_admin_value[auto_prepend_file] = /srv/waf.php\n"}, false},
		{"set twice", map[string]string{conf: "[www]\n" + good + "php_admin_value[auto_prepend_file] = none\n"}, false},
		{"first value wins", map[string]string{conf: "[www]\nphp_admin_value[auto_prepend_file] = /srv/waf.php\n" + good}, false},
		{"admin value beats pool value", map[string]string{conf: "[www]\nphp_admin_value[auto_prepend_file] = /srv/waf.php\nphp_value[auto_prepend_file] = /opt/csm/php_shield.php\n"}, false},
		{"flag before setting", map[string]string{conf: "[www]\nphp_admin_flag[auto_prepend_file] = off\n" + good}, false},
		{"quoted fragment in earlier setting", map[string]string{conf: "[www]\nphp_admin_value[auto_\"prepend\"_file] = /srv/waf.php\n" + good}, false},
		{"single quoted fragment in flag", map[string]string{conf: "[www]\nphp_admin_flag[auto_'prepend'_file] = off\n" + good}, false},
		{"variable in earlier setting name", map[string]string{conf: "[www]\nphp_admin_value[${DIRECTIVE}] = /srv/waf.php\n" + good}, false},
		{"different case is not the setting", map[string]string{conf: "[www]\nphp_value[Auto_Prepend_File] = /opt/csm/php_shield.php\n"}, false},
		{"different case does not override", map[string]string{conf: "[www]\nphp_admin_value[Auto_Prepend_File] = /srv/waf.php\n" + good}, true},
		{"only commented out", map[string]string{conf: "[www]\n;" + good}, false},
		{"outside every pool", map[string]string{conf: "[global]\n" + good}, false},
		{"absolute include inside pool", map[string]string{conf: "[www]\n" + good + "include = /srv/php/pool.d/*.conf\n", "/srv/php/pool.d/a.conf": "[a]\n" + good}, true},
		// The PHP-FPM prefix is independent of the configuration path. A match
		// next to that file does not establish which pool directory FPM used.
		{"relative include with two possible prefixes", map[string]string{conf: "[www]\n" + good + "include = php/pool.d/*.conf\n", "/srv/php/pool.d/a.conf": "[a]\n" + good, "/usr/php/pool.d/b.conf": "[b]\nuser = web\n"}, false},
		{"dotfile skipped by glob", map[string]string{conf: main, "/srv/php/pool.d/.a.conf": "[a]\n" + good, "/srv/php/pool.d/a.conf": "[a]\nuser = web\n"}, false},
		{"negated glob", map[string]string{conf: "[www]\n" + good + "include = \"/srv/php/pool.d/[!x].conf\"\n", "/srv/php/pool.d/b.conf": "[b]\nuser = web\n"}, false},
		{"missing include", map[string]string{conf: "[www]\n" + good + "include = /srv/php/pool.d/other.conf\n"}, false},
		{"relative include that finds nothing", map[string]string{conf: "[www]\n" + good + "include = etc/pool.d/*.conf\n"}, false},
		{"quoted setting name", map[string]string{conf: "[www]\n" + good + "php_admin_value[\"auto_prepend_file\"] = none\n"}, false},
		{"no pool", map[string]string{conf: main}, false},
		{"missing configuration", nil, false},
		{"pool file that is not a file", map[string]string{conf: main, "/srv/php/pool.d/a.conf": "[a]\n" + good, "/srv/php/pool.d/b.conf/x": ""}, false},
		{"include loop", map[string]string{conf: "[www]\n" + good + "include = " + conf + "\n"}, false},
	} {
		for _, container := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, container=%v", tc.name, container), func(t *testing.T) {
				h := newPoolHost(t)
				root := h.host
				if container {
					root = filepath.Join(t.TempDir(), "root")
					h.put(filepath.Join(root, h.script), "<?php // shield")
				}
				for path, body := range tc.files {
					h.put(filepath.Join(root, path), body)
				}
				m := h.start(root, conf)
				if got := h.loads(m); got != tc.want {
					t.Fatalf("loads the Shield = %v, want %v", got, tc.want)
				}
			})
		}
	}
}

func TestFPMPoolChangedIncludeLink(t *testing.T) {
	h := newPoolHost(t)
	const conf = "/srv/php/php-fpm.conf"
	h.put(filepath.Join(h.host, conf), "[www]\ninclude = /srv/php/active.conf\n")
	h.put(filepath.Join(h.host, "srv/php/old.conf"), "user = web\n")
	h.put(filepath.Join(h.host, "srv/php/new.conf"), "php_value[auto_prepend_file] = "+h.script+"\n")
	h.link("selected.conf", filepath.Join(h.host, "srv/php/active.conf"))
	link := filepath.Join(h.host, "srv/php/selected.conf")
	h.link("old.conf", link)
	m := h.start(h.host, conf)
	if h.loads(m) {
		t.Fatal("counted an uncovered pool")
	}
	time.Sleep(20 * time.Millisecond) // Move past the filesystem timestamp tick.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	h.link("new.conf", link)
	if h.loads(m) {
		t.Fatal("counted settings selected by a new link after the master started")
	}
	m.Started = time.Now()
	if !h.loads(m) {
		t.Fatal("did not count the new target after restart")
	}
}

// A deployment can preserve a file's mtime even though PHP-FPM has never
// seen the configuration now on disk.
func TestFPMPoolReplacedWithOlderConfiguration(t *testing.T) {
	h := newPoolHost(t)
	const conf = "/srv/php/php-fpm.conf"
	h.master(42, h.host, conf, 99_000)
	name := filepath.Join(h.host, conf)
	h.put(name, "[www]\nphp_value[auto_prepend_file] = "+h.script+"\n")
	old := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(name, old, old); err != nil {
		t.Fatal(err)
	}
	m := h.supervisor()
	if h.loads(m) {
		t.Fatal("counted a configuration installed after startup with an old modification time")
	}
	m.Started = time.Now()
	if !h.loads(m) {
		t.Fatal("did not count the installed configuration after restart")
	}
}

// Removing a pool file changes the set matched by the glob even when
// everything left on disk predates the master.
func TestFPMPoolIncludeSetChanged(t *testing.T) {
	h := newPoolHost(t)
	const conf = "/srv/php/php-fpm.conf"
	h.put(filepath.Join(h.host, conf), "[global]\ninclude = /srv/php/pool.d/*.conf\n")
	h.put(filepath.Join(h.host, "srv/php/pool.d/www.conf"), "[www]\nphp_value[auto_prepend_file] = "+h.script+"\n")
	other := filepath.Join(h.host, "srv/php/pool.d/other.conf")
	h.put(other, "[other]\nuser = web\n")
	m := h.start(h.host, conf)
	if h.loads(m) {
		t.Fatal("counted an uncovered pool")
	}
	time.Sleep(20 * time.Millisecond) // Move past the filesystem timestamp tick.
	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	if h.loads(m) {
		t.Fatal("counted a pool removed after startup as gone")
	}
	m.Started = time.Now()
	if !h.loads(m) {
		t.Fatal("did not count the remaining pool after restart")
	}
}

// Use the instant of the simulated restart for file comparisons. A fake
// proc clock cannot backdate the kernel's status change times.
func (h *poolHost) start(root, conf string) FPMMaster {
	h.t.Helper()
	h.master(42, root, conf, 100_000)
	m := h.supervisor()
	m.Started = time.Now()
	return m
}

func (h *poolHost) supervisor() FPMMaster {
	h.t.Helper()
	masters, err := FPMMasters(h.proc)
	if err != nil || len(masters) != 1 {
		h.t.Fatalf("masters = %+v, %v", masters, err)
	}
	return masters[0]
}

func (h *poolHost) loads(m FPMMaster) bool {
	return m.LoadsShield(h.proc, []byte("<?php // shield"), h.script)
}

// What a pool file says proves nothing about a PHP-FPM that has not read it,
// or whose own copy of the script is missing or not this Shield.
func TestFPMPoolShieldMustBeTheRunningOne(t *testing.T) {
	const conf = "/srv/php/php-fpm.conf"
	for name, change := range map[string]func(*poolHost, string){
		"changed after the start": func(h *poolHost, root string) {
			// Past the time a container gets to finish its setup.
			late := time.Now().Add(containerSetup + time.Second)
			if err := os.Chtimes(filepath.Join(root, conf), late, late); err != nil {
				t.Fatal(err)
			}
		},
		"other script": func(h *poolHost, root string) { h.put(filepath.Join(root, h.script), "<?php // older") },
		"workers cannot read script": func(h *poolHost, root string) {
			if err := os.Chmod(filepath.Join(root, h.script), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"workers cannot enter directory": func(h *poolHost, root string) {
			if err := os.Chmod(filepath.Join(root, filepath.Dir(h.script)), 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"workers cannot traverse opt": func(_ *poolHost, root string) {
			if err := os.Chmod(filepath.Join(root, "opt"), 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"workers cannot traverse root": func(_ *poolHost, root string) {
			if err := os.Chmod(root, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"no script": func(h *poolHost, root string) {
			if err := os.Remove(filepath.Join(root, h.script)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, root := newPoolHost(t), filepath.Join(t.TempDir(), "root")
			h.put(filepath.Join(root, h.script), "<?php // shield")
			h.put(filepath.Join(root, conf), "[www]\nphp_admin_value[auto_prepend_file] = "+h.script+"\n")
			m := h.start(root, conf)
			if !h.loads(m) {
				t.Fatal("fixture does not load the Shield")
			}
			change(h, root)
			if h.loads(m) {
				t.Fatal("counted as loading the Shield")
			}
		})
	}
}

// A container runtime creates mount points after it starts the process, and an
// entrypoint can write settings before it becomes PHP-FPM.
func TestFPMPoolContainerSetup(t *testing.T) {
	const conf = "/srv/php/php-fpm.conf"
	for _, container := range []bool{false, true} {
		h := newPoolHost(t)
		root := h.host
		if container {
			root = filepath.Join(t.TempDir(), "root")
			h.put(filepath.Join(root, h.script), "<?php // shield")
		}
		h.put(filepath.Join(root, conf), "[global]\ninclude = /srv/php/pool.d/*.conf\n")
		dir := filepath.Join(root, "srv/php/pool.d")
		h.put(filepath.Join(dir, "www.conf"), "[www]\nphp_value[auto_prepend_file] = "+h.script+"\n")
		// Make the include directory the last change, as for a bind mount.
		now := time.Now()
		if err := os.Chtimes(dir, now, now); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		changed := platform.FileChanged(info)
		// Two paths to the same root must still identify a host master.
		alias := filepath.Join(t.TempDir(), "alias")
		h.link(root, alias)
		m := h.start(alias, conf)
		if (m.IniDir == "") != container {
			t.Fatalf("container=%v, unexpected ini directory %q", container, m.IniDir)
		}
		for _, delay := range []time.Duration{-time.Nanosecond, 0, 190 * time.Millisecond, 10*time.Second - time.Nanosecond, 10 * time.Second, time.Minute} {
			m.Started = changed.Add(-delay)
			want := delay < 0 || (container && delay < 10*time.Second)
			if got := h.loads(m); got != want {
				t.Errorf("container=%v, directory change relative to startup %s: got %v, want %v", container, delay, got, want)
			}
		}
		m.Started = time.Time{}
		if h.loads(m) {
			t.Errorf("container=%v, counted a master with an unknown start time", container)
		}
	}
}

// The runtime can populate the include directory before PHP-FPM starts
// serving. An edit after we saw the running master cannot be that setup.
func TestFPMPoolContainerSetupEndsAtDiscovery(t *testing.T) {
	const conf = "/srv/php/php-fpm.conf"
	h := newPoolHost(t)
	root := filepath.Join(t.TempDir(), "root")
	h.put(filepath.Join(root, h.script), "<?php // shield")
	h.put(filepath.Join(root, conf), "[global]\ninclude = /srv/php/pool.d/*.conf\n")
	pool := filepath.Join(root, "srv/php/pool.d/www.conf")
	h.put(pool, "[www]\nuser = web\n")
	h.master(42, root, conf, 99_999)
	m := h.supervisor()
	if h.loads(m) {
		t.Fatal("counted a pool without the Shield")
	}
	h.put(pool, "[www]\nphp_value[auto_prepend_file] = "+h.script+"\n")
	// Set an explicit mtime even if the filesystem clock has not ticked.
	now := time.Now()
	if err := os.Chtimes(pool, now, now); err != nil {
		t.Fatal(err)
	}
	if h.loads(m) {
		t.Fatal("counted a pool edited after the master was observed")
	}
	if err := os.Rename(filepath.Join(h.proc, "42"), filepath.Join(h.proc, "old")); err != nil {
		t.Fatal(err)
	}
	if !h.loads(h.start(root, conf)) {
		t.Fatal("did not count the edited pool after a restart")
	}
}
