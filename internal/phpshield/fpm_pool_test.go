package phpshield

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// poolHost is a proc root whose processes read filesystems of their own.
type poolHost struct {
	t      *testing.T
	proc   string
	host   string // the root init sees
	script string
}

func newPoolHost(t *testing.T) *poolHost {
	h := &poolHost{t: t, proc: t.TempDir(), host: t.TempDir(), script: "/opt/csm/php_shield.php"}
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
	h.master(44, t.TempDir(), "relative.conf", 10)
	masters, err := FPMMasters(h.proc)
	if err != nil {
		t.Fatalf("a container's PHP-FPM made the scan incomplete: %v", err)
	}
	const dir = "/etc/php/8.3/fpm/conf.d"
	got := UncoveredFPM(masters, map[string]time.Time{dir: {}}, []string{"/etc/php/*/fpm/conf.d"})
	if len(got) != 1 || got[0].PID != 42 {
		t.Fatalf("uncovered = %+v, want only the host's PHP-FPM", got)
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
		{"included pools", map[string]string{conf: main, "/srv/php/pool.d/a.conf": "[a]\n" + good, "/srv/php/pool.d/b.conf": "[b]\nphp_value[auto_prepend_file] = \"/opt/csm/php_shield.php\"\n"}, true},
		{"settings of one pool in two files", map[string]string{conf: main, "/srv/php/pool.d/a.conf": "[a]\nuser = a\n", "/srv/php/pool.d/b.conf": "[a]\n" + good}, true},
		{"one pool without it", map[string]string{conf: main, "/srv/php/pool.d/a.conf": "[a]\n" + good, "/srv/php/pool.d/b.conf": "[b]\nuser = b\n"}, false},
		{"another prepend file", map[string]string{conf: "[www]\nphp_admin_value[auto_prepend_file] = /srv/waf.php\n"}, false},
		{"set twice", map[string]string{conf: "[www]\n" + good + "php_admin_value[auto_prepend_file] = none\n"}, false},
		{"only commented out", map[string]string{conf: "[www]\n;" + good}, false},
		{"outside every pool", map[string]string{conf: "[global]\n" + good}, false},
		{"include relative to the prefix", map[string]string{"/srv/php/php-fpm.conf": "[www]\n" + good + "include = php/pool.d/*.conf\n", "/srv/php/pool.d/a.conf": "[a]\n" + good}, true},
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
					root = t.TempDir()
					h.put(filepath.Join(root, h.script), "<?php // shield")
				}
				for path, body := range tc.files {
					h.put(filepath.Join(root, path), body)
				}
				h.settle(root)
				h.master(42, root, conf, 99_000)
				if got := h.loads(); got != tc.want {
					t.Fatalf("loads the Shield = %v, want %v", got, tc.want)
				}
			})
		}
	}
}

// settle dates every file before the masters started.
func (h *poolHost) settle(root string) {
	h.t.Helper()
	old := time.Now().Add(-24 * time.Hour)
	if err := filepath.Walk(root, func(path string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Chtimes(path, old, old)
	}); err != nil {
		h.t.Fatal(err)
	}
}

func (h *poolHost) loads() bool {
	h.t.Helper()
	masters, err := FPMMasters(h.proc)
	if err != nil || len(masters) != 1 {
		h.t.Fatalf("masters = %+v, %v", masters, err)
	}
	return masters[0].LoadsShield(h.proc, []byte("<?php // shield"), h.script)
}

// What a pool file says proves nothing about a PHP-FPM that has not read it,
// or whose own copy of the script is missing or not this Shield.
func TestFPMPoolShieldMustBeTheRunningOne(t *testing.T) {
	const conf = "/srv/php/php-fpm.conf"
	for name, change := range map[string]func(*poolHost, string){
		"changed after the start": func(h *poolHost, root string) {
			now := time.Now()
			if err := os.Chtimes(filepath.Join(root, conf), now, now); err != nil {
				t.Fatal(err)
			}
		},
		"other script": func(h *poolHost, root string) { h.put(filepath.Join(root, h.script), "<?php // older") },
		"no script": func(h *poolHost, root string) {
			if err := os.Remove(filepath.Join(root, h.script)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, root := newPoolHost(t), t.TempDir()
			h.put(filepath.Join(root, h.script), "<?php // shield")
			h.put(filepath.Join(root, conf), "[www]\nphp_admin_value[auto_prepend_file] = "+h.script+"\n")
			h.settle(root)
			h.master(42, root, conf, 99_000)
			if !h.loads() {
				t.Fatal("fixture does not load the Shield")
			}
			change(h, root)
			if h.loads() {
				t.Fatal("counted as loading the Shield")
			}
		})
	}
}
