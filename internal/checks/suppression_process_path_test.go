package checks

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

func suppressionStore(t *testing.T) *state.Store {
	t.Helper()
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestScanHonorsProgramSuppressionBeforeSignaling(t *testing.T) {
	st := suppressionStore(t)
	const program = "/home/alice/bin/worker"
	if err := st.SaveSuppressions([]state.SuppressionRule{{Check: "suspicious_process", PathPattern: program}, {Check: "fake_kernel_thread"}}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled, cfg.AutoResponse.KillProcesses = true, true
	cfg.AutoResponse.DryRun = new(false)
	withActionSink(t)
	calls := withSimulatedProcessSignal(t)
	withMockOS(t, &procMock{uid: "1001", exe: "/tmp/other", uptime: 1000, startTick: 1})
	check := namedCheck{"suspicious_processes", func(context.Context, *config.Config, *state.Store) []alert.Finding {
		return []alert.Finding{
			{Check: "suspicious_process", Severity: alert.Critical, PID: 41, Program: program},
			{Check: "fake_kernel_thread", Severity: alert.Critical, PID: 42},
			{Check: "suspicious_process", Severity: alert.Critical, PID: 43, Program: "/tmp/other", Details: "cmdline: " + program},
		}
	}}
	rows, _ := runParallel(cfg, st, []namedCheck{check}, "deep", false)
	if len(calls.requested) != 1 || calls.requested[0] != 43 || len(calls.signaled) != 1 {
		t.Fatalf("requested %v, signaled %v, want only pid 43", calls.requested, calls.signaled)
	}
	if len(rows) != 4 || rows[3].Check != "auto_response" {
		t.Fatalf("want all observations and one action, got %+v", rows)
	}
	if actions := AutoKillProcesses(context.Background(), cfg, rows); len(actions) != 0 || len(calls.requested) != 1 {
		t.Fatalf("delivery retried a scan decision: %+v, requests %v", actions, calls.requested)
	}
}

// runningBash is a process table whose shells run the host's own file.
type runningBash struct {
	OS
	program os.FileInfo
}

func (r runningBash) Stat(name string) (os.FileInfo, error) {
	if link, err := r.Readlink(name); name == bashPath || (err == nil && link == bashPath) {
		return r.program, nil
	}
	return r.OS.Stat(name)
}

// A path rule names a program. Arguments are written by the account that
// starts the process and must not select the rule.
func TestPathSuppressionIgnoresProcessArguments(t *testing.T) {
	const trusted = "/home/bob/tools/agent"
	remote := socketFD(9001)
	st := suppressionStore(t)
	rules := []state.SuppressionRule{{Check: "suspicious_process", PathPattern: trusted}}
	for _, tc := range []struct {
		name string
		argv []string
	}{
		{"control", []string{"bash", "-i"}},
		{"operand", []string{"bash", "-s", trusted}},
		{"argv0", []string{"x " + trusted, "-i"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remoteShellCase{exe: bashPath, argv: tc.argv, fds: []string{remote, remote, remote}}.install(t)
			program, err := os.Stat("suppression_process_path_test.go")
			if err != nil {
				t.Fatal(err)
			}
			withMockOS(t, runningBash{osFS, program})
			findings := suspiciousProcessFindings(t)
			if len(findings) != 1 || findings[0].Severity != alert.Critical {
				t.Fatalf("findings = %+v, want one Critical remote shell", findings)
			}
			if st.IsSuppressed(findings[0], rules) {
				t.Fatalf("argv %q selected the rule for %s: %s", tc.argv, trusted, findings[0].Details)
			}
			if !st.IsSuppressed(findings[0], []state.SuppressionRule{{Check: "suspicious_process", PathPattern: bashPath}}) {
				t.Fatalf("the rule for the running program %s no longer applies", bashPath)
			}
		})
	}
}

// Every check that reports a process by its command line matches path rules
// against the program that runs, and against nothing the account wrote.
func TestPathSuppressionMatchesTheRunningProgram(t *testing.T) {
	const trusted = "/home/bob/tools/agent"
	for _, tc := range []struct {
		check, exe, name, cmdline string
		run                       func() []alert.Finding
	}{
		{"fake_kernel_thread", "/home/bob/bin/worker (deleted)", "[kworker/0:1]", "[kworker/0:1] " + trusted,
			func() []alert.Finding { return CheckFakeKernelThreads(context.Background(), nil, nil) }},
		{"fake_kernel_thread", "/home/bob/bin/worker", "[x " + trusted, "worker",
			func() []alert.Finding { return CheckFakeKernelThreads(context.Background(), nil, nil) }},
		{"php_suspicious_execution", "/opt/lsws/lsphp", "lsphp", "lsphp:/home/bob/wp-content/uploads/x.php\x00" + trusted,
			func() []alert.Finding { return CheckPHPProcesses(context.Background(), nil, nil) }},
		{"database_dump", "/usr/bin/mysqldump", "mysqldump", "mysqldump\x00db\x00" + trusted,
			func() []alert.Finding { return CheckDatabaseDumps(context.Background(), nil, nil) }},
		{"exfiltration_paste_site", "/usr/bin/curl", "curl", "curl\x00https://pastebin.com/x\x00" + trusted,
			func() []alert.Finding { return CheckOutboundPasteSites(context.Background(), nil, nil) }},
		{"suspicious_process", "/home/bob/a " + trusted + " /gs-netcat", "gs-netcat", "gs-netcat",
			func() []alert.Finding {
				return CheckSuspiciousProcesses(context.Background(), &config.Config{}, nil)
			}},
		{"suspicious_process", "/usr/bin/python3", "python3", "python3\x00-c\x00/dev/tcp/\x00" + trusted,
			func() []alert.Finding {
				return CheckSuspiciousProcesses(context.Background(), &config.Config{}, nil)
			}},
		{"suspicious_process", "/tmp/tool (deleted)", "tool", "tool\x00" + trusted,
			func() []alert.Finding {
				return CheckSuspiciousProcesses(context.Background(), &config.Config{}, nil)
			}},
	} {
		t.Run(tc.check+" "+tc.exe, func(t *testing.T) {
			program := strings.TrimSuffix(tc.exe, " (deleted)")
			file := filepath.Join(t.TempDir(), "program")
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			withMockOS(t, &mockOS{
				stat: func(name string) (os.FileInfo, error) {
					if name != "/proc/500/exe" && name != tc.exe {
						return nil, os.ErrNotExist
					}
					info, err := os.Stat(file)
					if err == nil && program != tc.exe {
						return unlinked{info}, nil
					}
					return info, err
				},
				open: func(string) (*os.File, error) { return os.Open(file) },
				readDir: func(path string) ([]os.DirEntry, error) {
					if path == "/proc" {
						return []os.DirEntry{dirEntry("500", true)}, nil
					}
					return nil, os.ErrNotExist
				},
				readFile: func(name string) ([]byte, error) {
					switch name {
					case "/proc/500/status":
						return []byte("Name:\t" + tc.name + "\nPPid:\t1\nUid:\t1001\t1001\t1001\t1001\n"), nil
					case "/proc/500/cmdline":
						return []byte(tc.cmdline + "\x00"), nil
					case "/proc/1/mountinfo":
						return os.ReadFile("/proc/self/mountinfo")
					}
					if strings.HasPrefix(name, "/proc/self/fdinfo/") {
						return os.ReadFile(name)
					}
					return nil, os.ErrNotExist
				},
				readlink: func(name string) (string, error) {
					switch name {
					case "/proc/500/exe":
						return tc.exe, nil
					case "/proc/1/ns/user", "/proc/500/ns/user":
						return "user:[4026531837]", nil
					}
					return "", os.ErrNotExist
				},
			})
			findings := tc.run()
			if len(findings) != 1 || findings[0].Check != tc.check {
				t.Fatalf("findings = %+v, want one %s", findings, tc.check)
			}
			st := suppressionStore(t)
			rule := func(path string) []state.SuppressionRule {
				return []state.SuppressionRule{{Check: tc.check, PathPattern: path}}
			}
			if st.IsSuppressed(findings[0], rule(trusted)) {
				t.Errorf("account text selected the rule for %s: %+v", trusted, findings[0])
			}
			if !st.IsSuppressed(findings[0], rule(program)) {
				t.Errorf("the rule for the running program %s does not apply: %+v", program, findings[0])
			}
		})
	}
}

// A finding about a connection or about many processes names no program, so a
// path in a command name or command line selects no rule.
func TestPathSuppressionIgnoresQuotedProcessText(t *testing.T) {
	const trusted = "/opt/agent"
	smtp, ok := EvaluateDirectSMTPEgress(sampleDirectSMTPCfg(), DirectSMTPEgressInput{
		UID: 1001, User: "bob", PID: 500, Comm: "x " + trusted, DstIP: net.ParseIP("203.0.113.5"), DstPort: 25, MTA: sampleMTA(),
	})
	if !ok {
		t.Fatal("no SMTP finding")
	}
	withMockOS(t, &mockOS{
		readDir: procDir("500", "501"),
		readFile: func(name string) ([]byte, error) {
			switch filepath.Base(name) {
			case "cmdline":
				return []byte("lsphp\x00" + trusted + "\x00"), nil
			case "status":
				return []byte("Name:\tlsphp\nUid:\t1001\t1001\t1001\t1001\n"), nil
			}
			return nil, os.ErrNotExist
		},
	})
	cfg := &config.Config{}
	cfg.Performance.PHPProcessCriticalTotalMult = 100
	cfg.Performance.PHPProcessWarnPerUser = 1
	findings := append(CheckPHPProcessLoad(context.Background(), cfg, nil), smtp)
	if len(findings) != 2 {
		t.Fatalf("findings = %+v, want one per check", findings)
	}
	st := suppressionStore(t)
	for _, f := range findings {
		if !strings.Contains(f.Details, trusted) {
			t.Fatalf("%s does not quote the process text: %s", f.Check, f.Details)
		}
		if st.IsSuppressed(f, []state.SuppressionRule{{Check: f.Check, PathPattern: trusted}}) {
			t.Errorf("%s: account text selected the rule for %s: %s", f.Check, trusted, f.Details)
		}
		if !st.IsSuppressed(f, []state.SuppressionRule{{Check: f.Check}}) {
			t.Errorf("%s: check-wide rule no longer applies", f.Check)
		}
	}
}

// unlinked is a file without a name left.
type unlinked struct{ os.FileInfo }

func (f unlinked) Sys() any {
	st := *f.FileInfo.Sys().(*syscall.Stat_t)
	st.Nlink = 0
	return &st
}

// ownedBy is a file of uid, whoever runs the test. The packages of a host or a
// jail install files of root.
type ownedBy struct {
	os.FileInfo
	uid uint32
}

func (f ownedBy) Sys() any {
	st := *f.FileInfo.Sys().(*syscall.Stat_t)
	st.Uid = f.uid
	return &st
}

// processView is what /proc shows of process 500 and of the host.
type processView struct {
	userNS, mountNS string // "" for a process that has exited
	nsErr           error  // instead of ErrNotExist
	running         string // the file that runs
	unlinked        bool   // running is deleted before /proc is read
	mountedIn       string // the process whose mount table has the file's mount
	packaged        bool   // running and the host's file belong to root
	link            string // what /proc/500/exe reads the second time
}

// A process can start another program between stat and open. The bytes
// and mount of that new file say nothing about the old one.
type changedProgram struct {
	OS
	changed, replacement string
}

func (v changedProgram) Open(path string) (*os.File, error) {
	if path == v.changed {
		return os.Open(v.replacement)
	}
	return v.OS.Open(path)
}

func TestProgramComparisonRejectsReplacedFiles(t *testing.T) {
	for _, change := range []string{"running", "named", "deleted"} {
		t.Run(change, func(t *testing.T) {
			dir := suppressionPrograms(t)
			agent, other := filepath.Join(dir, "agent"), filepath.Join(dir, "evil")
			link := agent
			view := processView{userNS: "host", running: other, packaged: true}
			changed, replacement := "/proc/500/exe", agent
			switch change {
			case "named":
				changed, replacement = agent, other
			case "deleted":
				link += " (deleted)"
				view.unlinked, view.mountedIn, view.link = true, "1", link
			}
			view.install(t)
			withMockOS(t, changedProgram{osFS, changed, replacement})
			if got := observeProgram(500).linkedProgram(link); got != "" {
				t.Fatalf("program after file changed = %q, want unknown", got)
			}
		})
	}
}

func TestProgramPathMustSurviveJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker\xff")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	id, _, _ := configuredIdentity(info)
	processView{userNS: "host", running: path}.install(t)
	if observeProgram(500).linkedProgram(path) != "" || ExecProgram(500, path, id.dev, id.ino) != "" {
		t.Fatal("JSON would replace bytes in the program name before replay")
	}
}

// The same PID and path can refer to a different file by the time the
// command line has been examined. Keep the report without a program.
func TestProgramChangesDuringObservation(t *testing.T) {
	dir := suppressionPrograms(t)
	for _, check := range []struct {
		name, cmdline string
		run           CheckFunc
	}{
		{"database_dump", "mysqldump", CheckDatabaseDumps},
		{"fake_kernel_thread", "[worker]", CheckFakeKernelThreads},
		{"suspicious_process", "gsocket", CheckSuspiciousProcesses},
		{"php_suspicious_execution", "lsphp:/home/bob/wp-content/uploads/x.php", CheckPHPProcesses},
		{"exfiltration_paste_site", "curl\x00https://pastebin.com.example.org/x", CheckOutboundPasteSites},
		{DetachedWebProcessCheck, "agent", CheckDetachedWebProcesses},
	} {
		t.Run(check.name, func(t *testing.T) {
			link := "/opt/agent"
			if check.name == "php_suspicious_execution" {
				link = lsphpPath
			}
			table := withWebProcTable(t, map[int]fakeProc{500: {ppid: 1, uid: "1001", exe: link}}, map[int][]string{500: {socketFD(5001)}})
			running := filepath.Join(dir, "old")
			withMockOS(t, &mockOS{
				readDir:  table.ReadDir,
				readlink: table.Readlink,
				readFile: func(path string) ([]byte, error) {
					if path == "/proc/500/cmdline" {
						running = filepath.Join(dir, "agent")
						return []byte(check.cmdline + "\x00"), nil
					}
					return table.ReadFile(path)
				},
				stat: func(path string) (os.FileInfo, error) {
					switch path {
					case "/proc/500/exe":
						return os.Stat(running)
					case link:
						return os.Stat(filepath.Join(dir, "agent"))
					}
					return nil, os.ErrNotExist
				},
			})
			rows := check.run(context.Background(), &config.Config{}, nil)
			if len(rows) != 1 {
				t.Fatalf("got %d findings during an exec, want one", len(rows))
			}
			if row := rows[0]; row.Check != check.name || row.Program != "" {
				t.Errorf("got %s with program %q, want %s without a program", row.Check, row.Program, check.name)
			}
		})
	}
}

func (v processView) install(t *testing.T) {
	t.Helper()
	running, err := os.Open(v.running)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = running.Close() })
	if v.unlinked {
		if err := os.Remove(v.running); err != nil {
			t.Fatal(err)
		}
	}
	owned := func(info os.FileInfo, err error) (os.FileInfo, error) {
		if err != nil {
			return nil, err
		}
		if v.packaged {
			return ownedBy{info, 0}, nil
		}
		return ownedBy{info, 1101}, nil
	}
	withMockOS(t, &mockOS{
		readlink: func(name string) (string, error) {
			ns := ""
			switch name {
			case "/proc/1/ns/user", "/proc/1/ns/mnt":
				return "host", nil
			case "/proc/500/ns/user":
				ns = v.userNS
			case "/proc/500/ns/mnt":
				ns = v.mountNS
			case "/proc/500/exe":
				return v.link, nil
			}
			if v.nsErr != nil {
				return "", v.nsErr
			}
			if ns == "" {
				return "", os.ErrNotExist
			}
			return ns, nil
		},
		stat: func(name string) (os.FileInfo, error) {
			if name == "/proc/500/exe" {
				if v.userNS == "" {
					return nil, os.ErrNotExist
				}
				return owned(running.Stat())
			}
			return owned(os.Stat(name))
		},
		open: func(name string) (*os.File, error) {
			if name == "/proc/500/exe" {
				return os.Open(fmt.Sprintf("/proc/self/fd/%d", running.Fd()))
			}
			return os.Open(name)
		},
		readFile: func(name string) ([]byte, error) {
			switch {
			case strings.HasPrefix(name, "/proc/self/fdinfo/"):
				return os.ReadFile(name)
			case name == "/proc/"+v.mountedIn+"/mountinfo":
				return os.ReadFile("/proc/self/mountinfo")
			case strings.HasSuffix(name, "/mountinfo"):
				return []byte("999999999 1 0:1 / / rw - tmpfs none rw\n"), nil
			}
			return nil, os.ErrNotExist
		},
	})
}

// An account can mount any file over the path a rule names in namespaces of
// its own, and run that file from outside them. The path selects the rule only
// for the file it names on the host. A jail or a container the host set up can
// hold any file as well, and its account can write some of them.
func TestLinkedProgramRequiresTheHostsFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		link string // relative to the test directory
		view processView
		want string
	}{
		{"host file", "agent", processView{userNS: "host", mountNS: "host", running: "agent"}, "agent"},
		{"run from another tree", "agent", processView{userNS: "host", mountNS: "host", running: "evil"}, ""},
		{"run from another tree in a jail", "agent", processView{userNS: "host", mountNS: "jail", running: "evil"}, ""},
		{"mounted over in own namespace", "agent", processView{userNS: "own", mountNS: "own", running: "evil"}, ""},
		{"host file in own namespace", "agent", processView{userNS: "own", mountNS: "own", running: "agent"}, "agent"},
		{"replaced while it runs", "agent (deleted)", processView{userNS: "host", mountNS: "host", running: "old", unlinked: true, mountedIn: "1"}, "agent"},
		{"unlinked in another tree", "agent (deleted)", processView{userNS: "host", mountNS: "host", running: "evil", unlinked: true}, ""},
		{"renamed to look deleted", "agent (deleted)", processView{userNS: "host", mountNS: "host", running: "evil", mountedIn: "1"}, ""},
		{"renamed, then deleted", "agent (deleted)", processView{userNS: "host", mountNS: "host", running: "evil", unlinked: true, mountedIn: "1", link: "agent (deleted) (deleted)"}, ""},
		{"file named like a deleted one", "x (deleted)", processView{userNS: "host", mountNS: "host", running: "x (deleted)"}, "x (deleted)"},
		{"jail copy of a packaged program", "agent", processView{userNS: "host", mountNS: "jail", running: "copy", packaged: true}, "agent"},
		{"other packaged program in a jail", "agent", processView{userNS: "host", mountNS: "jail", running: "evil", packaged: true}, ""},
		{"account's copy", "agent", processView{userNS: "host", mountNS: "host", running: "copy"}, ""},
		{"only in the jail", "gone", processView{userNS: "host", mountNS: "jail", running: "evil", mountedIn: "500"}, ""},
		{"deleted, only in the jail", "gone (deleted)", processView{userNS: "host", mountNS: "jail", running: "evil", unlinked: true, mountedIn: "500"}, ""},
		{"only in another tree", "gone", processView{userNS: "host", mountNS: "jail", running: "evil"}, ""},
		{"only in own namespace", "gone", processView{userNS: "own", mountNS: "own", running: "evil", mountedIn: "500"}, ""},
		{"missing on the host", "gone", processView{userNS: "host", mountNS: "host", running: "evil", mountedIn: "500"}, ""},
		{"exited", "agent", processView{running: "agent"}, ""},
		{"namespace unreadable", "gone", processView{userNS: "host", mountNS: "jail", nsErr: os.ErrPermission, running: "evil", mountedIn: "500"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := suppressionPrograms(t)
			view := tc.view
			view.running = filepath.Join(dir, view.running)
			if view.link == "" {
				view.link = tc.link
			}
			view.link = filepath.Join(dir, view.link)
			view.install(t)
			want := tc.want
			if want != "" {
				want = filepath.Join(dir, want)
			}
			if got := observeProgram(500).linkedProgram(filepath.Join(dir, tc.link)); got != want {
				t.Fatalf("linkedProgram(%q) = %q, want %q", tc.link, got, want)
			}
		})
	}
}

// An exec event carries the name the process passed to execve. It selects the
// rule only when the kernel ran the host's file at that path, also after the
// process has exited or started another program.
func TestExecProgramRequiresTheHostsFile(t *testing.T) {
	alive := func(running string) processView {
		return processView{userNS: "host", mountNS: "host", running: running}
	}
	jailed := processView{userNS: "host", mountNS: "jail", running: "copy", packaged: true}
	for _, tc := range []struct {
		name, path, started string // started is the file the kernel ran
		view                processView
		want                bool
	}{
		{"host file", "agent", "agent", alive("agent"), true},
		{"exited", "agent", "agent", processView{running: "agent"}, true},
		{"started another program", "agent", "agent", alive("evil"), true},
		{"another file, exited", "agent", "evil", processView{running: "evil"}, false},
		{"another file in the host's namespaces", "agent", "evil", alive("evil"), false},
		{"another file, then the host's", "agent", "evil", alive("agent"), false},
		{"mounted over in own namespace", "agent", "evil", processView{userNS: "own", mountNS: "own", running: "evil"}, false},
		{"another file in a jail", "agent", "evil", processView{userNS: "host", mountNS: "jail", running: "evil"}, false},
		{"only in the jail", "gone", "evil", processView{userNS: "host", mountNS: "jail", running: "evil"}, false},
		{"jail copy of a packaged program", "agent", "copy", jailed, true},
		{"jail copy, exited", "agent", "copy", processView{running: "copy", packaged: true}, false},
		{"another program, then a jail copy", "agent", "evil", jailed, false},
		{"unknown file", "agent", "", alive("agent"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := suppressionPrograms(t)
			var dev, ino uint64
			if tc.started != "" {
				info, err := os.Stat(filepath.Join(dir, tc.started))
				if err != nil {
					t.Fatal(err)
				}
				id, _, _ := configuredIdentity(info)
				dev, ino = id.dev, id.ino
			}
			view := tc.view
			view.running = filepath.Join(dir, view.running)
			view.install(t)
			path, want := filepath.Join(dir, tc.path), ""
			if tc.want {
				want = path
			}
			if got := ExecProgram(500, path, dev, ino); got != want {
				t.Fatalf("ExecProgram(%q) = %q, want %q", tc.path, got, want)
			}
		})
	}
	// An account can give a file on its own file system any inode number, then
	// start the host's program. Btrfs shows stat another device, so it looks the same.
	dir := suppressionPrograms(t)
	agent := filepath.Join(dir, "agent")
	info, err := os.Stat(agent)
	if err != nil {
		t.Fatal(err)
	}
	id, _, _ := configuredIdentity(info)
	for name, view := range map[string]processView{"running": alive(agent), "exited": {running: agent}} {
		view.install(t)
		if got := ExecProgram(500, agent, id.dev+1, id.ino); got != "" {
			t.Errorf("%s: same inode number on another device = %q, want none", name, got)
		}
	}
	if got := ExecProgram(500, dir+"/x/../agent", id.dev, id.ino); got != "" {
		t.Errorf("unclean path = %q, want none", got)
	}
	t.Chdir(dir)
	if got := ExecProgram(500, "agent", id.dev, id.ino); got != "" {
		t.Errorf("relative path = %q, want none", got)
	}
}

// suppressionPrograms makes the program a rule names, a copy of it, its older
// version and an account's own program of the same size.
func suppressionPrograms(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{"agent": "good", "copy": "good", "old": "past", "evil": "evil", "x (deleted)": "mark"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
