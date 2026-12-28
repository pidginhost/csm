package webserver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
)

type apacheShieldFixture struct {
	onCandidate                             func()
	dir, module                             string
	reloads                                 int
	stopped, ignore, failReload, failConfig bool
}

func (f *apacheShieldFixture) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	switch name + " " + strings.Join(args, " ") {
	case "systemctl is-active apache2":
		if f.stopped {
			return []byte("inactive"), apacheProbeExit(3)
		}
		return []byte("active"), nil
	case "apache2ctl configtest":
		return nil, nil
	case "systemctl reload apache2":
		f.reloads++
		if f.failReload {
			f.failReload = false
			return nil, os.ErrPermission
		}
		return nil, nil
	case "apache2ctl -t -D DUMP_MODULES -D DUMP_INCLUDES":
		text := "Included configuration files:\n  (*) /main.conf\n"
		guard := filepath.Join(f.dir, "csm-php-shield.conf")
		if _, err := os.Lstat(guard); err == nil {
			inc, _ := os.ReadFile(filepath.Join(f.dir, "csm-php-shield.inc"))
			if f.onCandidate != nil && strings.Contains(string(inc), "/home2") {
				f.onCandidate()
			}
			if f.failConfig && strings.Contains(string(inc), "/home2") {
				return []byte("do not print these diagnostics"), os.ErrInvalid
			}
			text += "    (5) " + guard + "\n"
			if !f.ignore {
				text += "      (4) " + filepath.Join(f.dir, "csm-php-shield.inc") + "\n"
			}
		}
		return []byte(text + "Loaded Modules:\n " + f.module + " (shared)\n"), nil
	}
	return nil, fmt.Errorf("unexpected command %s", name)
}

func newApacheShieldFixture(t *testing.T) (*apacheShield, *apacheShieldFixture) {
	t.Helper()
	f := &apacheShieldFixture{dir: t.TempDir(), module: "php_module"}
	s := newApacheShield(platform.Info{WebServer: platform.WSApache, OS: platform.OSDebian}, f)
	s.dir = f.dir
	s.socketDir = f.dir
	return s, f
}

func TestApacheShieldModuleReport(t *testing.T) {
	for _, tc := range []struct {
		dump, want string
		reject     bool
	}{
		{"Syntax OK\n", "", true},
		{"Loaded Modules:\n", "", true},
		{"php_module (shared)\nLoaded Modules:\n mpm_module (static)\n", "", false},
		{"Loaded Modules:\n php7_module (static)\n", "php7_module", false},
		{"Loaded Modules:\n php_module (shared)\n php7_module (shared)\n", "", true},
		{"Loaded Modules:\n php8_module (shared)\n", "php8_module", false},
	} {
		got, err := parseApachePHPModule(tc.dump)
		if got != tc.want || (err != nil) != tc.reject {
			t.Errorf("module = %q, err %v, want %q, reject %v", got, err, tc.want, tc.reject)
		}
	}
}

func TestApacheShieldLifecycle(t *testing.T) {
	s, f := newApacheShieldFixture(t)
	dirs := []string{"/home", "/home2"}
	before, err := s.inspect(dirs)
	if err != nil || before.Module != "php_module" || before.Loaded || before.Installed || !before.Running {
		t.Fatalf("before enable = %+v, %v", before, err)
	}
	on, err := s.apply(dirs)
	if err != nil || !on.Loaded || !on.Installed || !on.Reloaded || f.reloads != 1 {
		t.Fatalf("enable = %+v, %v after %d reloads", on, err, f.reloads)
	}
	guard, err := os.ReadFile(filepath.Join(f.dir, "csm-php-shield.conf"))
	if err != nil || !strings.Contains(string(guard), "<IfModule php_module>") || !strings.Contains(string(guard), "csm-php-shield.inc") {
		t.Fatalf("missing Apache module guard, error %v", err)
	}
	data, err := os.ReadFile(filepath.Join(f.dir, "csm-php-shield.inc"))
	if err != nil || strings.Count(string(data), "php_admin_value auto_prepend_file") != 2 {
		t.Fatalf("expected one administrator directive per directory, error %v", err)
	}
	for _, root := range dirs {
		block := "<Directory \"" + root + "\">\n    php_admin_value auto_prepend_file \"" + phpshield.ScriptPath + "\"\n</Directory>"
		if !strings.Contains(string(data), block) {
			t.Errorf("missing lock for %s", root)
		}
	}
	if status, err := s.apply(dirs); err != nil || !status.Loaded || status.Reloaded || f.reloads != 1 {
		t.Errorf("repeat = %+v, %v after %d reloads", status, err, f.reloads)
	}
	if status, err := s.inspect([]string{"/home", "/home2", "/home3"}); err != nil || status.Loaded || !status.Installed {
		t.Errorf("changed roots = %+v, %v", status, err)
	}
	f.ignore = true
	if status, err := s.inspect(dirs); err != nil || status.Loaded {
		t.Errorf("guard with no active include = %+v, %v", status, err)
	}
	f.ignore = false
	off, err := s.apply(nil)
	if err != nil || off.Installed || off.Loaded || f.reloads != 2 {
		t.Fatalf("remove = %+v, %v after %d reloads", off, err, f.reloads)
	}
	if entries, err := os.ReadDir(f.dir); err != nil || len(entries) != 0 {
		t.Errorf("removal left %d files, error %v", len(entries), err)
	}
}

func TestApacheShieldPreservesOtherHandlers(t *testing.T) {
	for _, module := range []string{"proxy_fcgi_module", "lsapi_module", "php_module_extra", "cgi_module"} {
		t.Run(module, func(t *testing.T) {
			s, f := newApacheShieldFixture(t)
			f.module = module
			status, err := s.apply([]string{"/home"})
			if err != nil || status.Module != "" || status.Installed || status.Loaded || f.reloads != 0 {
				t.Fatalf("unrelated handler = %+v, %v after %d reloads", status, err, f.reloads)
			}
			if entries, err := os.ReadDir(f.dir); err != nil || len(entries) != 0 {
				t.Errorf("unrelated handler gained %d files, error %v", len(entries), err)
			}
		})
	}
}

func TestApacheShieldLeavesCustomOrInactiveTreesAlone(t *testing.T) {
	for _, family := range []platform.WebServer{platform.WSApache, platform.WSNginx, platform.WSLiteSpeed} {
		t.Run(string(family), func(t *testing.T) {
			s, f := newApacheShieldFixture(t)
			s.info.WebServer = family
			s.info.ApacheState = platform.ServiceInactive
			s.info.ApacheConfigDir = t.TempDir()
			_, err := s.apply([]string{"/home"})
			if (err != nil) != (family == platform.WSApache) {
				t.Errorf("unexpected result for %s with custom configuration: %v", family, err)
			}
			if entries, err := os.ReadDir(f.dir); err != nil || len(entries) != 0 || f.reloads != 0 {
				t.Errorf("unrelated directory has %d files, error %v, reloads %d", len(entries), err, f.reloads)
			}
		})
	}
}

func TestApacheShieldRetainsEditDuringValidation(t *testing.T) {
	s, f := newApacheShieldFixture(t)
	if _, err := s.apply([]string{"/home"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.dir, "csm-php-shield.inc")
	const edit = "# operator change\n"
	f.onCandidate = func() {
		if err := os.WriteFile(path, []byte(edit), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.apply([]string{"/home2"}); !errors.Is(err, ErrManualEdits) {
		t.Fatalf("unexpected error %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != edit || f.reloads != 1 {
		t.Errorf("lost concurrent edit, error %v, reloads %d", err, f.reloads)
	}
}

func TestApacheShieldRollsBackRejectedChanges(t *testing.T) {
	for _, failure := range []string{"validation", "ignored include", "reload", "removal"} {
		t.Run(failure, func(t *testing.T) {
			s, f := newApacheShieldFixture(t)
			if _, err := s.apply([]string{"/home"}); err != nil {
				t.Fatal(err)
			}
			dirs := []string{"/home", "/home2"}
			wantReloads := 1
			switch failure {
			case "validation":
				f.failConfig = true
			case "ignored include":
				f.ignore = true
			case "reload", "removal":
				f.failReload = true
				wantReloads += 2
				if failure == "removal" {
					dirs = nil
				}
			}
			if _, err := s.apply(dirs); err == nil || strings.Contains(err.Error(), "do not print") {
				t.Errorf("unexpected failure report %v", err)
			}
			f.failConfig, f.ignore = false, false
			if status, err := s.inspect([]string{"/home"}); err != nil || !status.Loaded || f.reloads != wantReloads {
				t.Errorf("after rollback = %+v, %v, reloads %d, want %d", status, err, f.reloads, wantReloads)
			}
		})
	}
}

func TestApacheShieldRefusesForeignFilesAndLinks(t *testing.T) {
	for _, kind := range []string{"foreign", "edited", "link"} {
		t.Run(kind, func(t *testing.T) {
			s, f := newApacheShieldFixture(t)
			path := filepath.Join(f.dir, "csm-php-shield.inc")
			if kind == "edited" {
				if _, err := s.apply([]string{"/home"}); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "link" {
				if err := os.Symlink("elsewhere", path); err != nil {
					t.Fatal(err)
				}
			} else {
				file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
				if err != nil {
					t.Fatal(err)
				}
				_, err = file.WriteString("# operator change\n")
				if err = errors.Join(err, file.Close()); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			reloads := f.reloads
			for _, dirs := range [][]string{{"/home2"}, nil} {
				if _, err := s.apply(dirs); !errors.Is(err, ErrManualEdits) {
					t.Errorf("expected a refusal for %v, got %v", dirs, err)
				}
				after, err := os.Lstat(path)
				if err != nil || !os.SameFile(before, after) || f.reloads != reloads {
					t.Errorf("operator file changed, error %v", err)
				}
			}
		})
	}
}

func TestApacheShieldDoesNotStartStoppedService(t *testing.T) {
	s, f := newApacheShieldFixture(t)
	f.stopped = true
	status, err := s.apply([]string{"/home"})
	if err != nil || !status.Loaded || status.Running || f.reloads != 0 {
		t.Errorf("stopped Apache = %+v, %v after %d reloads", status, err, f.reloads)
	}
}

func TestApacheShieldRejectsUnsafeDirectories(t *testing.T) {
	for _, root := range []string{"/", "/..", "/home/sub", "/home\n", "/home*"} {
		s, f := newApacheShieldFixture(t)
		if _, err := s.apply([]string{root}); err == nil || f.reloads != 0 {
			t.Errorf("accepted root %q, err %v, reloads %d", root, err, f.reloads)
		}
	}
}
