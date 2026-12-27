package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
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
			withMockOS(t, &mockOS{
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
			if program := strings.TrimSuffix(tc.exe, " (deleted)"); !st.IsSuppressed(findings[0], rule(program)) {
				t.Errorf("the rule for the running program %s does not apply: %+v", program, findings[0])
			}
		})
	}
}

// A process in a user namespace of its own can mount any program over the path
// a rule names. One in a jail the host set up cannot.
func TestSuppressionProgramRequiresTheHostsFile(t *testing.T) {
	dir := t.TempDir()
	trusted, other, marked := filepath.Join(dir, "agent"), filepath.Join(dir, "other"), filepath.Join(dir, "x (deleted)")
	for _, p := range []string{trusted, other, marked} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, path, userNS, running, want string
		nsErr                             error
	}{
		{"host", trusted, "user:[1]", other, trusted, nil},
		{"host deleted", trusted + " (deleted)", "user:[1]", other, trusted, nil},
		{"file named like a deleted one", marked, "user:[1]", other, marked, nil},
		{"mounted over", trusted, "user:[2]", other, "", nil},
		{"own namespace, host file", trusted, "user:[2]", trusted, trusted, nil},
		{"exited", trusted, "", "", trusted, os.ErrNotExist},
		{"unreadable", trusted, "", other, "", os.ErrPermission},
		{"relative", "agent", "user:[1]", trusted, "", nil},
		{"not clean", dir + "/x/../agent", "user:[1]", trusted, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withMockOS(t, &mockOS{
				readlink: func(name string) (string, error) {
					if name == "/proc/1/ns/user" {
						return "user:[1]", nil
					}
					return tc.userNS, tc.nsErr
				},
				lstat: os.Lstat,
				stat: func(name string) (os.FileInfo, error) {
					if name == "/proc/500/exe" {
						return os.Stat(tc.running)
					}
					return os.Stat(name)
				},
			})
			if got := linkedProgram(500, tc.path); got != tc.want {
				t.Fatalf("linkedProgram(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}
