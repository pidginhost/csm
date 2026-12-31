package webserver

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/modsec"
)

const testModSecRules = `# CSM Custom ModSecurity Rules
SecRule REQUEST_URI "/env" "id:9900115,phase:1,deny,status:403"
# BEGIN cPanel only: counts requests per client address
SecRule IP:C "@gt 1" "id:9900007,phase:1,deny,status:429"
# END cPanel only
SecRule REQUEST_URI "/git" "id:9900116,phase:1,deny,status:403"
`

// fakeModSecHost answers like the real servers: it reads the files on disk,
// refuses the include when the module is gone or a rule is broken, and lists
// what it loaded.
type fakeModSecHost struct {
	t             *testing.T
	m             *ModSec
	nginx         bool
	active        bool // sites use ModSecurity
	moduleGone    bool
	broken        bool // the operator's own configuration fails
	unread        bool // the drop-in directory is not included
	stopped       bool
	dumpOnFailure bool   // print the configuration after the error
	engine        string // file with the operator's SecRuleEngine
	reloadErrs    []error
	reloads       int
	serving       string // rules text the running server has
}

func (f *fakeModSecHost) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	argv := strings.Join(append([]string{name}, args...), " ")
	include, _ := os.ReadFile(f.m.Paths.Include)
	rules, _ := os.ReadFile(f.m.Paths.Rules)
	switch {
	case strings.Contains(argv, "is-active"):
		if f.stopped {
			return []byte("inactive\n"), exitStatus(3)
		}
		return []byte("active\n"), nil
	case strings.Contains(argv, "systemctl reload"):
		f.reloads++
		if len(f.reloadErrs) > 0 {
			err := f.reloadErrs[0]
			f.reloadErrs = f.reloadErrs[1:]
			if err != nil {
				return []byte("reload refused"), err
			}
		}
		f.serving = string(rules)
		if len(include) == 0 {
			f.serving = ""
		}
		return nil, nil
	case strings.Contains(argv, "nginx -T"), strings.Contains(argv, "DUMP_MODULES"):
		if f.broken || strings.Contains(string(rules), "BROKEN") && len(include) > 0 || f.nginx && f.moduleGone && len(include) > 0 {
			out := "Syntax error"
			if f.dumpOnFailure {
				out += "\n# configuration file /etc/nginx/nginx.conf:\nproxy_set_header Authorization secret;\n"
			}
			return []byte(out), errors.New("exit status 1")
		}
		var out strings.Builder
		if f.nginx {
			out.WriteString("# configuration file /etc/nginx/nginx.conf:\nhttp {\n#modsecurity on;\n")
			if f.active {
				out.WriteString("server { modsecurity on;\n modsecurity_rules_file " + f.engine + ";\n}\n")
			}
			out.WriteString("}\n")
			if len(include) > 0 && !f.unread {
				out.WriteString("# configuration file " + f.m.Paths.Include + ":\n")
			}
		} else {
			out.WriteString("Loaded Modules:\n core_module (static)\n")
			if f.active {
				out.WriteString(" security2_module (shared)\n")
			}
			out.WriteString("Included configuration files:\n  (*) " + f.engine + "\n")
			if len(include) > 0 && !f.unread {
				out.WriteString("    (3) " + f.m.Paths.Include + "\n")
			}
		}
		return []byte(out.String()), nil
	}
	f.t.Errorf("unexpected command %q", argv)
	return nil, errors.New("unexpected")
}

type exitStatus int

func (e exitStatus) Error() string { return "exit status" }
func (e exitStatus) ExitCode() int { return int(e) }

func newModSecHost(t *testing.T, nginx bool) *fakeModSecHost {
	t.Helper()
	dir := t.TempDir()
	p := modsec.Paths{Include: filepath.Join(dir, "csm-modsecurity.conf"), Overrides: filepath.Join(dir, "csm-modsecurity.overrides")}
	p.Rules = p.Include
	unit := "apache2"
	if nginx {
		p.Rules = filepath.Join(dir, "csm-modsecurity.rules")
		unit = "nginx"
	}
	f := &fakeModSecHost{t: t, nginx: nginx, active: true}
	f.m = &ModSec{Paths: p, Rules: []byte(testModSecRules), nginx: nginx, unit: unit, runner: f,
		dump:     []string{"apache2ctl", "-t", "-D", "DUMP_MODULES", "-D", "DUMP_INCLUDES"},
		lookPath: func(string) (string, error) { return "", errors.New("no systemd-run") }}
	if nginx {
		f.m.dump = []string{"nginx", "-T"}
	}
	f.setEngine("SecRuleEngine On\n")
	return f
}

func (f *fakeModSecHost) setEngine(conf string) {
	f.t.Helper()
	if f.engine == "" {
		f.engine = filepath.Join(f.t.TempDir(), "modsecurity.conf")
	}
	if err := os.WriteFile(f.engine, []byte(conf), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeModSecHost) files() []string {
	entries, err := os.ReadDir(filepath.Dir(f.m.Paths.Include))
	if err != nil {
		f.t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func eachModSecServer(t *testing.T, run func(t *testing.T, f *fakeModSecHost)) {
	for name, nginx := range map[string]bool{"apache": false, "nginx": true} {
		t.Run(name, func(t *testing.T) { run(t, newModSecHost(t, nginx)) })
	}
}

func TestModSecInstall(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		res, err := f.m.Install()
		if err != nil || res.Status != "ok" || f.reloads != 1 {
			t.Fatalf("Install = %+v, %v, reloads %d", res, err, f.reloads)
		}
		if !strings.Contains(f.serving, "id:9900115") || !strings.Contains(f.serving, "id:9900116") {
			t.Fatalf("rules not served:\n%s", f.serving)
		}
		if strings.Contains(f.serving, "9900007") || strings.Contains(f.serving, "IP:") {
			t.Fatalf("per-address counters installed outside cPanel:\n%s", f.serving)
		}
		if !strings.Contains(f.serving, "Include "+f.m.Paths.Overrides+"\n") {
			t.Fatalf("disabled rules are not read:\n%s", f.serving)
		}
		include := readModSecFile(t, f.m.Paths.Include)
		if f.nginx != strings.Contains(include, "modsecurity_rules_file "+f.m.Paths.Rules+";") || f.nginx == strings.Contains(include, "<IfModule security2_module>") {
			t.Fatalf("include:\n%s", include)
		}
		if strings.Contains(strings.ToLower(include+f.serving), "secruleengine") {
			t.Fatal("CSM must not set the engine mode")
		}
		if _, err := os.Stat(f.m.Paths.Overrides); err != nil {
			t.Fatal(err)
		}
		if res, err := f.m.Install(); err != nil || res.Status != "no-op" || f.reloads != 1 {
			t.Fatalf("second Install = %+v, %v, reloads %d", res, err, f.reloads)
		}
	})
}

func readModSecFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestModSecInstallLeavesHostsWithoutModSecurityAlone(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		f.active = false
		res, err := f.m.Install()
		if err != nil || res.Status != "skipped" || f.reloads != 0 || len(f.files()) != 0 {
			t.Fatalf("Install = %+v, %v, reloads %d, files %v", res, err, f.reloads, f.files())
		}
	})
}

func TestModSecInstallRestoresOnFailure(t *testing.T) {
	refused := errors.New("exit status 1")
	for name, breakIt := range map[string]func(f *fakeModSecHost){
		"configuration test": func(f *fakeModSecHost) { f.m.Rules = []byte("BROKEN\n") },
		"not loaded":         func(f *fakeModSecHost) { f.unread = true; f.m.Rules = append(f.m.Rules, "# new\n"...) },
		"reload":             func(f *fakeModSecHost) { f.reloadErrs = []error{refused}; f.m.Rules = append(f.m.Rules, "# new\n"...) },
	} {
		t.Run(name, func(t *testing.T) {
			eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
				breakIt(f)
				if res, err := f.m.Install(); err == nil || res.Status != "fail" {
					t.Fatalf("fresh Install = %+v, %v", res, err)
				}
				for _, file := range f.files() {
					if file != filepath.Base(f.m.Paths.Overrides) {
						t.Errorf("refused install left %s", file)
					}
				}
				if strings.Contains(f.serving, "9900115") {
					t.Error("refused rules are served")
				}
			})
			eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
				if _, err := f.m.Install(); err != nil {
					t.Fatal(err)
				}
				include, rules, serving := readModSecFile(t, f.m.Paths.Include), readModSecFile(t, f.m.Paths.Rules), f.serving
				breakIt(f)
				if name == "not loaded" {
					// Same fault on an update: the previous files stay.
					defer func() { f.unread = false }()
				}
				if res, err := f.m.Install(); err == nil || res.Status != "fail" {
					t.Fatalf("update Install = %+v, %v", res, err)
				}
				if readModSecFile(t, f.m.Paths.Include) != include || readModSecFile(t, f.m.Paths.Rules) != rules || f.serving != serving {
					t.Error("previous rules not restored")
				}
			})
		})
	}
}

// A configuration the operator already broke must not be blamed on CSM, and
// CSM must not add to it.
func TestModSecInstallStopsWhenConfigurationAlreadyFails(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		f.broken = true
		if res, err := f.m.Install(); err == nil || res.Status != "fail" || f.reloads != 0 || len(f.files()) != 0 {
			t.Fatalf("Install = %+v, %v, files %v", res, err, f.files())
		}
		f.broken = false
		if _, err := f.m.Install(); err != nil {
			t.Fatal(err)
		}
		include := readModSecFile(t, f.m.Paths.Include)
		f.broken = true
		if _, err := f.m.Install(); err == nil {
			t.Fatal("a failing configuration was accepted")
		}
		if readModSecFile(t, f.m.Paths.Include) != include {
			t.Error("CSM's include changed although it was not the cause")
		}
	})
}

// Nginx has no conditional include: once the module is uninstalled, CSM's
// directive alone would keep Nginx from starting.
func TestModSecInstallTakesItsIncludeOutWhenModSecurityIsGone(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		if _, err := f.m.Install(); err != nil {
			t.Fatal(err)
		}
		if err := modsec.WriteOverrides(f.m.Paths.Overrides, []int{9900115}); err != nil {
			t.Fatal(err)
		}
		f.active, f.moduleGone = false, true
		res, err := f.m.Install()
		if err != nil || res.Status != "skipped" {
			t.Fatalf("Install = %+v, %v", res, err)
		}
		if got := f.files(); len(got) != 1 || got[0] != "csm-modsecurity.overrides" {
			t.Fatalf("files = %v, want only the operator's disabled rules", got)
		}
		f.active, f.moduleGone = true, false
		if res, err := f.m.Install(); err != nil || res.Status != "ok" {
			t.Fatalf("reinstall = %+v, %v", res, err)
		}
		if ids, _ := modsec.ReadOverrides(f.m.Paths.Overrides); len(ids) != 1 || ids[0] != 9900115 {
			t.Fatalf("disabled rules lost: %v", ids)
		}
	})
}

func TestModSecNeverTouchesForeignFiles(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		if err := os.WriteFile(f.m.Paths.Include, []byte("# mine\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := f.m.Install(); !errors.Is(err, ErrManualEdits) {
			t.Fatalf("Install = %v", err)
		}
		if _, err := f.m.Remove(); !errors.Is(err, ErrManualEdits) {
			t.Fatalf("Remove = %v", err)
		}
		if got := readModSecFile(t, f.m.Paths.Include); got != "# mine\n" {
			t.Fatalf("operator file changed: %q", got)
		}
	})
}

func TestModSecStoppedServerKeepsRulesForNextStart(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		f.stopped = true
		if res, err := f.m.Install(); err != nil || res.Status != "ok" || f.reloads != 0 {
			t.Fatalf("Install = %+v, %v, reloads %d", res, err, f.reloads)
		}
	})
}

func TestModSecRemove(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		if res, err := f.m.Remove(); err != nil || res.Status != "no-op" || f.reloads != 0 {
			t.Fatalf("Remove on a clean host = %+v, %v", res, err)
		}
		if _, err := f.m.Install(); err != nil {
			t.Fatal(err)
		}
		neighbour := filepath.Join(filepath.Dir(f.m.Paths.Include), "site.conf")
		if err := os.WriteFile(neighbour, []byte("# operator\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if res, err := f.m.Remove(); err != nil || res.Status != "ok" || f.serving != "" {
			t.Fatalf("Remove = %+v, %v, serving %q", res, err, f.serving)
		}
		if got := f.files(); len(got) != 1 || got[0] != "site.conf" {
			t.Fatalf("files after Remove = %v", got)
		}
	})
}

func TestModSecStatus(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		want := func(status string) {
			t.Helper()
			if res, err := f.m.Status(); err != nil || res.Status != status {
				t.Fatalf("Status = %+v, %v, want %s", res, err, status)
			}
		}
		want("missing")
		if _, err := f.m.Install(); err != nil {
			t.Fatal(err)
		}
		want("ok")
		f.setEngine("# SecRuleEngine On\nSecRuleEngine DetectionOnly\n")
		want("log-only")
		f.setEngine("SecRequestBodyAccess On\n")
		want("engine-off")
		if f.nginx {
			// Debian's package keeps the engine mode one include further.
			main := filepath.Join(filepath.Dir(f.engine), "main.conf")
			if err := os.WriteFile(main, []byte("secruleengine \"On\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			f.setEngine("Include ma*.conf\n")
			want("ok")
		}
		f.setEngine("SecRuleEngine On\n")
		f.m.Rules = append(f.m.Rules, "# new\n"...)
		want("stale")
		f.active = false
		want("skipped")
		if f.reloads != 1 {
			t.Fatal("Status reloaded the web server")
		}
	})
}

// The admin has to see which line the web server refused, but never the
// configuration nginx -T prints, which can hold secrets.
func TestModSecFailureNamesTheCauseWithoutTheConfiguration(t *testing.T) {
	eachModSecServer(t, func(t *testing.T, f *fakeModSecHost) {
		f.m.Rules = []byte("BROKEN\n")
		_, err := f.m.Install()
		if err == nil || !strings.Contains(err.Error(), "Syntax error") {
			t.Fatalf("cause missing from %v", err)
		}
		f.dumpOnFailure = true
		_, err = f.m.Install()
		if err == nil || !strings.Contains(err.Error(), "Syntax error") || strings.Contains(err.Error(), "secret") {
			t.Fatalf("err = %v, want the cause without the dump", err)
		}
	})
}

type refusedConfig struct {
	output string
	err    error
}

func (r refusedConfig) Run(context.Context, string, ...string) ([]byte, error) {
	return []byte(r.output), r.err
}

func TestModSecRefusalKeepsLocationWithoutDirectiveValues(t *testing.T) {
	failure := errors.New("exit status 1")
	for _, tc := range []struct {
		name, output, want string
		nginx              bool
	}{
		{
			"nginx",
			"nginx: [emerg] invalid parameter \"private-value\" in /etc/nginx/site.conf:17\nnginx: configuration file /etc/nginx/nginx.conf test failed\n",
			"nginx: [emerg] invalid parameter in /etc/nginx/site.conf:17", true,
		},
		{
			// Debian and Ubuntu build nginx with its error log on stderr.
			"nginx log format",
			"2026/12/24 18:36:16 [emerg] 7#7: unknown directive \"private-value\" in /etc/nginx/site.conf:17\nnginx: configuration file /etc/nginx/nginx.conf test failed\n",
			"nginx: [emerg] unknown directive in /etc/nginx/site.conf:17", true,
		},
		{
			"modsecurity log format",
			"2026/12/24 18:36:16 [emerg] 7#7: \"modsecurity_rules_file\" directive Rules error. File: /etc/nginx/csm-modsecurity.rules. Line: 8. Column: 1. private-value in /etc/nginx/site.conf:17\n",
			"Rules error in /etc/nginx/csm-modsecurity.rules:8", true,
		},
		{
			"apache",
			"AH00526: Syntax error on line 21 of /etc/httpd/site.conf:\nInvalid command 'private-value'\n",
			"AH00526: Syntax error on line 21 of /etc/httpd/site.conf", false,
		},
		{
			"modsecurity",
			"nginx: [emerg] \"modsecurity_rules_file\" directive Rules error. File: /etc/nginx/csm-modsecurity.rules. Line: 8. Column: 1. private-value in /etc/nginx/site.conf:17\n",
			"Rules error in /etc/nginx/csm-modsecurity.rules:8", true,
		},
		{
			"long diagnostic",
			"AH00526: Syntax error on line 42 of /etc/httpd/site.conf:\n" + strings.Repeat("private-value", 200),
			"AH00526: Syntax error on line 42 of /etc/httpd/site.conf", false,
		},
		{
			"quoted text",
			"nginx: [emerg] invalid parameter \"Rules error. File: /private-value. Line: 9.\" in /etc/nginx/site.conf:17",
			"nginx: [emerg] invalid parameter in /etc/nginx/site.conf:17", true,
		},
		{"apache line only", "Syntax error on line 73: private-value", "Syntax error on line 73", false},
		{"unrecognized", "private-value\n", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newModSecHost(t, tc.nginx)
			f.m.runner = refusedConfig{tc.output, failure}
			res, err := f.m.Status()
			if !errors.Is(err, failure) || res.Status != "fail" || res.Message != err.Error() {
				t.Fatal("configuration failure was lost")
			}
			if strings.Contains(res.Message, "private-value") {
				t.Error("configuration value exposed in status")
			}
			want := "web server configuration test failed: " + failure.Error()
			if tc.want != "" {
				want += "\n" + tc.want
			}
			if res.Message != want {
				t.Errorf("configuration diagnostic = %q, want %q", res.Message, want)
			}
		})
	}
}

// SELinux can keep the output of a confined web server from CSM while the test
// still succeeds. Nothing printed does not mean ModSecurity is not in use.
func TestModSecStatusNeedsTheWebServersAnswer(t *testing.T) {
	for _, nginx := range []bool{false, true} {
		for _, out := range []string{
			"", "Syntax OK\n", "Loaded Modules:\n", "warning: Loaded Modules: unavailable\n",
			"# configuration file /etc/nginx/nginx.conf:\n",
			"warning: # configuration file /etc/nginx/nginx.conf:\nmodsecurity on;\n",
			"# configuration file /etc/nginx/nginx.conf:\nhttp { modsecurity",
		} {
			f := newModSecHost(t, nginx)
			f.m.runner = modSecDump(out)
			res, err := f.m.Status()
			if err == nil || res.Status != "fail" || !strings.Contains(res.Message, "did not report") {
				t.Errorf("nginx=%v, output %q: %+v, %v", nginx, out, res, err)
			}
		}
	}
}
