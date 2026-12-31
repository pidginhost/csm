package phpshield

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func hostFPMRoot(t *testing.T, proc, pid string) {
	t.Helper()
	dir := filepath.Join(proc, pid)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/", filepath.Join(dir, "root")); err != nil {
		t.Fatal(err)
	}
}

func TestFPMMastersStartedBeforeShieldIni(t *testing.T) {
	proc := t.TempDir()
	hostFPMRoot(t, proc, "1")
	base := t.TempDir()
	boot := time.Unix(1_700_000_000, 0)
	process := func(pid int, cmdline, cgroup string, started time.Duration) {
		dir := filepath.Join(proc, fmt.Sprint(pid))
		hostFPMRoot(t, proc, fmt.Sprint(pid))
		if err := os.Symlink("/usr/sbin/php-fpm", filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
		ticks := int64(started / (time.Second / 100))
		stat := fmt.Sprintf("%d (php-fpm) S %s%d 0 0\n", pid, strings.Repeat("0 ", 18), ticks)
		for name, body := range map[string]string{"status": "Uid:\t0\t0\t0\t0\n", "cmdline": cmdline, "cgroup": cgroup, "stat": stat} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	iniDir := func(name string, written time.Duration) string {
		addPHP(t, filepath.Join(base, name), "usr/sbin/php-fpm")
		dir := filepath.Join(base, name, "etc", "php.d")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if written > 0 {
			ini := filepath.Join(dir, IniName)
			if err := os.WriteFile(ini, []byte("auto_prepend_file = x\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(ini, boot.Add(written), boot.Add(written)); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	master := func(dir string) string {
		return "php-fpm: master process (" + filepath.Join(filepath.Dir(dir), "php-fpm.conf") + ")\x00\x00"
	}
	stale := iniDir("ea-php82", 2000*time.Second)
	fresh := iniDir("ea-php83", 3000*time.Second)
	rounding := iniDir("ea-php84", 4001*time.Second)
	noShield := iniDir("ea-php74", 0)
	process(100, master(stale), "0::/system.slice/ea-php82-php-fpm.service\n", 1000*time.Second)
	process(101, "php-fpm: pool alice\x00", "0::/system.slice/ea-php82-php-fpm.service\n", 1500*time.Second)
	process(200, master(fresh), "12:pids:/system.slice/ea-php83-php-fpm.service\n", 5000*time.Second)
	process(300, master(rounding), "0::/system.slice/ea-php84-php-fpm.service\n", 4000*time.Second)
	process(400, master(noShield), "0::/system.slice/ea-php74-php-fpm.service\n", 10*time.Second)
	// cPanel's own PHP-FPM for WHM reads a directory the Shield does not manage.
	outside := filepath.Join(base, "usr", "local", "cpanel", "etc", "php.d")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	process(700, master(outside), "0::/system.slice/cpanel_php_fpm.service\n", 10*time.Second)
	process(500, "/usr/sbin/httpd\x00-k\x00start\x00", "0::/system.slice/httpd.service\n", 10*time.Second)

	process(600, master(stale), "0::/system.slice/ea-php82-php-fpm.service\n", time.Minute)
	if err := os.WriteFile(filepath.Join(proc, "600", "status"), []byte("Uid:\t1001\t1001\t1001\t1001\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "uptime"), []byte(fmt.Sprintf("%.2f 0.00\n", time.Since(boot).Seconds())), 0600); err != nil {
		t.Fatal(err)
	}
	masters, err := FPMMasters(proc)
	if err != nil {
		t.Fatal(err)
	}
	if len(masters) != 5 {
		t.Errorf("masters = %+v, want only five root masters", masters)
	}
	units := map[string]string{}
	for _, m := range masters {
		units[m.IniDir] = m.Unit
	}
	if units[stale] != "ea-php82-php-fpm.service" || units[fresh] != "ea-php83-php-fpm.service" {
		t.Fatalf("units = %v", units)
	}
	var uncovered []string
	globs := []string{filepath.Join(base, "*", "etc", "php.d")}
	written, missing, _ := IniCoverage(globs, "x")
	if !slices.Equal(missing, []string{noShield}) {
		t.Fatalf("missing = %v", missing)
	}
	for _, m := range UncoveredFPM(masters, written, globs) {
		uncovered = append(uncovered, m.IniDir)
	}
	// PHP outside the Shield's directories is not the Shield's to cover.
	if !slices.Equal(uncovered, []string{stale, rounding, noShield}) {
		t.Fatalf("unverified coverage = %v, want the old, near-boundary and unconfigured masters", uncovered)
	}
}

func TestFPMUnitRequiresSystemService(t *testing.T) {
	for _, line := range []string{
		"0::/system.slice/httpd.service",
		"0::/user.slice/user-1001.slice/user@1001.service/app.slice/php-fpm.service",
		"0::/system.slice/--all.service",
		"0::/system.slice/php*-fpm.service",
		"0::/system.slice/php-fpm.service/child.service",
		"0::/system.slice/php-fpm.service:other.service",
	} {
		if got := procUnit([]byte(line + "\n")); got != "" {
			t.Errorf("accepted unit %q from %q", got, line)
		}
	}
}

func TestFPMMastersNeedsProcfs(t *testing.T) {
	if masters, err := FPMMasters(t.TempDir()); err == nil || len(masters) != 0 {
		t.Fatalf("unmounted procfs reported as complete: %v, %v", masters, err)
	}
}

func TestFPMSystemdHierarchyWins(t *testing.T) {
	data := []byte("12:pids:/system.slice/php-fpm.service\n1:name=systemd:/system.slice/ea-php84-php-fpm.service\n")
	if unit := procUnit(data); unit != "ea-php84-php-fpm.service" {
		t.Fatalf("wrong service from a different controller: %q", unit)
	}
}

func TestFPMMasterIniDirByLayout(t *testing.T) {
	for config, want := range map[string]string{
		"/etc/php/8.4/fpm/php-fpm.conf":              "/etc/php/8.4/fpm/conf.d",
		"/etc/php/current/fpm/php-fpm.conf":          "/etc/php/current/fpm/conf.d",
		"/etc/php-fpm.conf":                          "/etc/php.d",
		"/etc/opt/remi/php84/php-fpm.conf":           "/etc/opt/remi/php84/php.d",
		"/opt/plesk/php/8.3/etc/php-fpm.conf":        "/opt/plesk/php/8.3/etc/php.d",
		"/usr/local/php83/etc/php-fpm.conf":          "/usr/local/php83/lib/php.conf.d",
		"/usr/local/php8.3/etc/php-fpm.conf":         "/usr/local/php8.3/lib/php.conf.d",
		"/opt/cpanel/ea-php84/root/etc/php-fpm.conf": "/opt/cpanel/ea-php84/root/etc/php.d",
	} {
		proc := t.TempDir()
		dir := filepath.Join(proc, "42")
		hostFPMRoot(t, proc, "1")
		hostFPMRoot(t, proc, "42")
		if err := os.Symlink("/usr/sbin/php-fpm8.4", filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{
			"status":  "Uid:\t0\t0\t0\t0\n",
			"cmdline": "php-fpm: master process (" + config + ")",
			"cgroup":  "0::/system.slice/php8.4-fpm.service\n",
			"stat":    "42 (php-fpm8.4) S " + strings.Repeat("0 ", 18) + "1 0 0\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		masters, _ := FPMMasters(proc)
		if len(masters) != 1 || masters[0].IniDir != want || masters[0].Unit != "php8.4-fpm.service" {
			t.Errorf("%s: masters = %+v, want %s", config, masters, want)
		}
	}
}
