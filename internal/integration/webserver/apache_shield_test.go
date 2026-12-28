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
	main                                    string
	includeReport                           string
	absent, stopOnRemoval                   bool
	onCandidate                             func()
	dir, module                             string
	reloads                                 int
	stopped, ignore, failReload, failConfig bool
}

func (f *apacheShieldFixture) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	switch name + " " + strings.Join(args, " ") {
	case "systemctl is-active apache2", "systemctl is-active httpd":
		if f.absent {
			return nil, apacheProbeExit(4)
		}
		if f.stopped {
			return []byte("inactive"), apacheProbeExit(3)
		}
		return []byte("active"), nil
	case "apache2ctl configtest", "apachectl configtest":
		return nil, nil
	case "systemctl reload apache2", "systemctl kill --kill-who=main --signal=SIGUSR1 httpd":
		f.reloads++
		if f.failReload {
			f.failReload = false
			return nil, os.ErrPermission
		}
		return nil, nil
	case "apache2ctl -t -D DUMP_MODULES -D DUMP_INCLUDES", "apachectl -t -D DUMP_MODULES -D DUMP_INCLUDES":
		text := "Included configuration files:\n  (*) " + f.main + "\n"
		guard := filepath.Join(f.dir, "csm-php-shield.conf")
		if _, err := os.Lstat(guard); err == nil {
			inner := filepath.Join(f.dir, "csm-php-shield.inc")
			inc, _ := os.ReadFile(inner)
			if f.onCandidate != nil && strings.Contains(string(inc), "/home2") {
				f.onCandidate()
			}
			if f.failConfig && strings.Contains(string(inc), "/home2") {
				return []byte("do not print these diagnostics"), os.ErrInvalid
			}
			if f.includeReport != "" {
				text += strings.NewReplacer("GUARD", guard, "INNER", inner).Replace(f.includeReport)
			} else {
				text += "    (5) " + guard + "\n"
				if !f.ignore {
					text += "      (4) " + inner + "\n"
				}
			}
		} else if f.stopOnRemoval {
			f.stopped = true
		}
		return []byte(text + "Loaded Modules:\n " + f.module + " (shared)\n"), nil
	}
	return nil, fmt.Errorf("unexpected command %s", name)
}

// Apache's directory wildcard can report the inner include's line for
// every later file from the same directory. Check both sides of the lock.
func TestApacheShieldWildcardIncludeLabels(t *testing.T) {
	for _, tc := range []struct {
		name, main, report string
		want               bool
	}{
		{
			"Debian siblings after guard",
			strings.Repeat("\n", 221) + "IncludeOptional conf-enabled/*.conf\n\n\nIncludeOptional sites-enabled/*.conf\n",
			"    (222) /fixture/first.conf\n    (222) GUARD\n      (4) INNER\n    (4) /fixture/second.conf\n    (4) /fixture/third.conf\n    (225) /fixture/site.conf\n",
			true,
		},
		{
			"first line loads directory",
			"IncludeOptional conf-enabled/*.conf\nIncludeOptional sites-enabled/*.conf\n",
			"    (1) GUARD\n      (4) INNER\n    (4) /fixture/next.conf\n    (2) /fixture/site.conf\n",
			true,
		},
		{
			"nested include before guard",
			"# root\n\nIncludeOptional conf-enabled/*.conf\n",
			"    (3) /fixture/first.conf\n      (1) /fixture/nested.conf\n    (1) /fixture/second.conf\n    (1) GUARD\n      (4) INNER\n",
			true,
		},
		{
			"repeated label on same line",
			"IncludeOptional conf-enabled/*.conf\n",
			"    (1) /fixture/first.conf\n      (1) /fixture/nested.conf\n    (1) GUARD\n      (4) INNER\n",
			true,
		},
		{
			"unrelated global include at reused line",
			"IncludeOptional other/*.conf\n<VirtualHost *:80>\nIncludeOptional conf-enabled/*.conf\n</VirtualHost>\n",
			"    (1) /fixture/global.conf\n    (3) /fixture/first.conf\n      (1) /fixture/nested.conf\n    (1) GUARD\n      (4) INNER\n",
			false,
		},
		{
			"later matching number could refer to a site",
			"IncludeOptional other/*.conf\n<VirtualHost *:80>\nIncludeOptional conf-enabled/*.conf\n</VirtualHost>\n",
			"    (1) /fixture/global.conf\n      (3) /fixture/nested.conf\n    (3) GUARD\n      (4) INNER\n",
			false,
		},
		{
			"later matching number could refer to global include",
			"<VirtualHost *:80>\nIncludeOptional conf-enabled/*.conf\n</VirtualHost>\nIncludeOptional other/*.conf\n",
			"    (2) /fixture/first.conf\n      (4) /fixture/nested.conf\n    (4) GUARD\n      (4) INNER\n",
			false,
		},
		{
			"unexplained decrease",
			"IncludeOptional conf-enabled/*.conf\nIncludeOptional sites-enabled/*.conf\n",
			"    (2) /fixture/first.conf\n    (1) GUARD\n      (4) INNER\n",
			false,
		},
		{
			"previous include did not match guard",
			"# root\nIncludeOptional other/*.conf\n",
			"    (2) /fixture/first.conf\n      (1) /fixture/nested.conf\n    (1) GUARD\n      (4) INNER\n",
			false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := newApacheShieldFixture(t)
			if err := os.WriteFile(f.main, []byte(tc.main), 0600); err != nil {
				t.Fatal(err)
			}
			f.includeReport = tc.report
			dirs := []string{"/home"}
			st, err := s.apply(dirs)
			if !tc.want {
				if err == nil || st.Loaded || f.reloads != 0 || s.present() {
					t.Fatalf("unverified include accepted %+v, %v, reloads %d", st, err, f.reloads)
				}
				return
			}
			if err != nil || !st.Loaded || f.reloads != 1 {
				t.Fatalf("enable %+v, %v, reloads %d", st, err, f.reloads)
			}
			if st, err = s.inspect(dirs); err != nil || !st.Loaded {
				t.Fatalf("inspection %+v, %v", st, err)
			}
		})
	}
}

func TestApacheSiteChecksRequireOrderedSiblingLines(t *testing.T) {
	const dump = "  (*) /fixture/main.conf\n    (9) /fixture/first.conf\n      (1) /fixture/nested.conf\n    (1) /fixture/next.conf\n"
	if _, err := parseApacheIncludes(dump); err == nil {
		t.Fatal("site coverage accepted ambiguous sibling positions")
	}
}

func newApacheShieldFixture(t *testing.T) (*apacheShield, *apacheShieldFixture) {
	t.Helper()
	root := t.TempDir()
	f := &apacheShieldFixture{dir: filepath.Join(root, "conf-enabled"), module: "php_module"}
	if err := os.Mkdir(f.dir, 0700); err != nil {
		t.Fatal(err)
	}
	s := newApacheShield(platform.Info{WebServer: platform.WSApache, OS: platform.OSDebian}, f)
	s.dir = f.dir
	s.socketDir = f.dir
	f.main = filepath.Join(root, "apache2.conf")
	if err := os.WriteFile(f.main, []byte("# main\n<Directory /home>\nRequire all granted\n</Directory>\nIncludeOptional conf-enabled/*.conf\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s.procDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(s.procDir, "self"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/csm/csm", filepath.Join(s.procDir, "self", "exe")); err != nil {
		t.Fatal(err)
	}
	return s, f
}

func TestApacheShieldRecognizesEasyApacheConfigAlias(t *testing.T) {
	s, f := newApacheShieldFixture(t)
	root := t.TempDir()
	s.info.Panel = platform.PanelCPanel
	s.apache = newApacheHandler(s.info, f)
	s.dir = filepath.Join(root, "conf.d")
	f.dir = s.dir
	conf := filepath.Join(root, "conf")
	for _, dir := range []string{s.dir, conf} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(f.main, []byte("# main\n\n\n\nIncludeOptional conf.d/*.conf\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s.info.ApacheConfigDir = filepath.Join(t.TempDir(), "conf")
	if err := os.Symlink(conf, s.info.ApacheConfigDir); err != nil {
		t.Fatal(err)
	}
	if st, err := s.apply([]string{"/home"}); err != nil || !st.Loaded || f.reloads != 1 {
		t.Fatalf("failed to install with EasyApache alias %+v, %v", st, err)
	}
	if st, err := s.inspect([]string{"/home"}); err != nil || !st.Loaded {
		t.Fatalf("missed canonical include through cPanel alias %+v, %v", st, err)
	}
	s.info.ApacheConfigDir = t.TempDir()
	if st, err := s.inspect([]string{"/home"}); err == nil || st.Loaded {
		t.Fatalf("accepted unrelated configuration tree %+v, %v", st, err)
	}
}

func TestApacheShieldRequiresServerScope(t *testing.T) {
	for _, body := range []string{
		"# main\n\n<VirtualHost *:80>\n ServerName example.test\n IncludeOptional conf-enabled/*.conf\n</VirtualHost>\n",
		"# main\n\n<vIrTuAlHoSt \\\n*:443>\n IncludeOptional conf-enabled/*.conf\n</VirtualHost>\n",
		"# main\n\n\n\n# IncludeOptional conf-enabled/*.conf\n",
		"# include line missing\n",
	} {
		s, f := newApacheShieldFixture(t)
		if _, err := s.apply([]string{"/home"}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.main, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if status, _ := s.inspect([]string{"/home"}); status.Loaded {
			t.Error("counted an unverified include as server-wide")
		}
		if _, err := s.apply([]string{"/home2"}); err == nil || !strings.Contains(err.Error(), "server scope") || f.reloads != 1 {
			t.Errorf("accepted a non-global include, reloads %d, error %v", f.reloads, err)
		}
	}
}

func TestApacheShieldRequiresStoppedWorkersBeforeUnlock(t *testing.T) {
	for _, state := range []string{"inactive", "absent", "stopped during removal", "unknown"} {
		t.Run(state, func(t *testing.T) {
			s, f := newApacheShieldFixture(t)
			f.stopped = state == "inactive" || state == "unknown"
			f.absent = state == "absent"
			dir := filepath.Join(s.procDir, "42")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			exe := filepath.Join(dir, "exe")
			target := "/usr/sbin/apache2"
			if state == "absent" {
				target = "/usr/sbin/httpd (deleted)"
			}
			if state == "unknown" {
				if err := os.WriteFile(exe, nil, 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Symlink(target, exe); err != nil {
				t.Fatal(err)
			}
			if st, err := s.apply([]string{"/home"}); err != nil || !st.Loaded {
				t.Fatalf("install %+v, %v", st, err)
			}
			reloads := f.reloads
			f.stopOnRemoval = state == "stopped during removal"
			action := "Stop Apache manually"
			if state == "unknown" {
				action = "Check access to /proc"
			}
			for range 2 {
				if _, err := s.apply(nil); err == nil || !strings.Contains(err.Error(), "Apache") || !strings.Contains(err.Error(), action) {
					t.Fatalf("unverified removal = %v", err)
				}
				if st, err := s.inspect([]string{"/home"}); err != nil || !st.Loaded || f.reloads != reloads {
					t.Fatalf("lock lost before stop %+v, %v", st, err)
				}
			}
			if err := os.Remove(exe); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("/usr/bin/unrelated", exe); err != nil {
				t.Fatal(err)
			}
			if st, err := s.apply(nil); err != nil || st.Installed || s.present() || f.reloads != reloads {
				t.Fatalf("retry after stop %+v, %v, reloads %d", st, err, f.reloads)
			}
		})
	}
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
	status, err := s.apply(dirs)
	if err != nil || !status.Loaded || status.Reloaded || f.reloads != 1 {
		t.Errorf("repeat = %+v, %v after %d reloads", status, err, f.reloads)
	}
	status, err = s.inspect([]string{"/home", "/home2", "/home3"})
	if err != nil || status.Loaded || !status.Installed {
		t.Errorf("changed roots = %+v, %v", status, err)
	}
	f.ignore = true
	status, err = s.inspect(dirs)
	if err != nil || status.Loaded {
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
			} else if (failure == "reload" || failure == "removal") && !strings.Contains(err.Error(), "reload Apache") {
				t.Errorf("missing Apache reload context: %v", err)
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
