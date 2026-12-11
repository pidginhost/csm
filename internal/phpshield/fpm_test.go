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

func TestFPMMastersStartedBeforeShieldIni(t *testing.T) {
	proc := t.TempDir()
	base := t.TempDir()
	boot := time.Unix(1_700_000_000, 0)
	if err := os.WriteFile(filepath.Join(proc, "stat"), []byte(fmt.Sprintf("cpu 0\nbtime %d\n", boot.Unix())), 0o600); err != nil {
		t.Fatal(err)
	}
	process := func(pid int, cmdline, cgroup string, started time.Duration) {
		dir := filepath.Join(proc, fmt.Sprint(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		ticks := int64(started / (time.Second / 100))
		stat := fmt.Sprintf("%d (php-fpm) S %s%d 0 0\n", pid, strings.Repeat("0 ", 18), ticks)
		for name, body := range map[string]string{"cmdline": cmdline, "cgroup": cgroup, "stat": stat} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	iniDir := func(name string, written time.Duration) string {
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
	process(101, "php-fpm: pool csmgate\x00", "0::/system.slice/ea-php82-php-fpm.service\n", 1500*time.Second)
	process(200, master(fresh), "12:pids:/system.slice/ea-php83-php-fpm.service\n", 5000*time.Second)
	process(300, master(rounding), "0::/system.slice/ea-php84-php-fpm.service\n", 4000*time.Second)
	process(400, master(noShield), "0::/system.slice/ea-php74-php-fpm.service\n", 10*time.Second)
	process(500, "/usr/sbin/httpd\x00-k\x00start\x00", "0::/system.slice/httpd.service\n", 10*time.Second)

	masters := FPMMasters(proc)
	if len(masters) != 4 {
		t.Fatalf("masters = %+v, want 4", masters)
	}
	units := map[string]string{}
	for _, m := range masters {
		units[m.IniDir] = m.Unit
	}
	if units[stale] != "ea-php82-php-fpm.service" || units[fresh] != "ea-php83-php-fpm.service" {
		t.Fatalf("units = %v", units)
	}
	if got := StaleFPM(masters); !slices.Equal(got, []FPMMaster{masters[slices.IndexFunc(masters, func(m FPMMaster) bool { return m.IniDir == stale })]}) {
		t.Fatalf("stale = %+v, want only %s", got, stale)
	}
}
