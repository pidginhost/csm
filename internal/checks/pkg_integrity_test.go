package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// toolReply is what a package tool prints and how it exits.
type toolReply struct {
	out string
	err error
}

var errExit1 = errors.New("exit status 1")

// packageToolRunner answers package tool commands. reply gets the command as
// one string.
func packageToolRunner(debsums bool, reply func(command string) ([]byte, error)) *mockCmd {
	return &mockCmd{
		runContext: func(_ context.Context, name string, args ...string) ([]byte, error) {
			return reply(strings.Join(append([]string{name}, args...), " "))
		},
		lookPath: func(string) (string, error) {
			if debsums {
				return "/usr/bin/debsums", nil
			}
			return "", os.ErrNotExist
		},
	}
}

// withPackageTools installs canned replies keyed by command prefix. A command
// nobody expected fails like a missing tool.
func withPackageTools(t *testing.T, debsums bool, replies map[string]toolReply) {
	t.Helper()
	withMockCmd(t, packageToolRunner(debsums, func(command string) ([]byte, error) {
		for prefix, r := range replies {
			if strings.HasPrefix(command, prefix) {
				return []byte(r.out), r.err
			}
		}
		return nil, fmt.Errorf("unexpected command: %s", command)
	}))
}

// withPackageVerifier reports every requested package as installed and hands
// the verification command to verify.
func withPackageVerifier(t *testing.T, debsums bool, verify func(string, ...string) ([]byte, error)) {
	t.Helper()
	withMockCmd(t, packageToolRunner(debsums, func(command string) ([]byte, error) {
		argv := strings.Fields(command)
		var out strings.Builder
		switch {
		case strings.HasPrefix(command, "rpm -q "):
			for _, name := range argv[slices.Index(argv[1:], "rpm")+1:] {
				fmt.Fprintf(&out, "csm %s 100644 /nonexistent/%s\n", name, name)
			}
		case strings.HasPrefix(command, "dpkg-query -W "):
			for _, name := range argv[slices.Index(argv, "dpkg"):] {
				fmt.Fprintf(&out, "csm %s installed\n /nonexistent/%s\n", name, name)
			}
		case strings.HasPrefix(command, "dpkg-query --control-path "):
			return []byte("/etc/passwd\n"), nil
		default:
			return verify(argv[0], argv[1:]...)
		}
		return []byte(out.String()), nil
	}))
}

// checksumList stands in for the checksum list dpkg keeps for a package.
func checksumList(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sudo.md5sums")
	if err := os.WriteFile(path, []byte("d41d8cd98f00b204e9800998ecf8427e  usr/bin/sudo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func packagedProgram(t *testing.T, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(path, []byte("\x7fELF"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

type integrityRun func(context.Context, []string) []alert.Finding

// integrityIncomplete runs one family's check and reports whether it marked
// itself incomplete.
func integrityIncomplete(run integrityRun, names ...string) ([]alert.Finding, bool) {
	ctx, coverage := withIncompleteCheckCollector(context.Background())
	got := run(ctx, names)
	return got, coverage.contains("rpm_integrity")
}

func TestPackageIntegrityFailureIsIncomplete(t *testing.T) {
	const rpmList = "csm rpm 100755 /nonexistent/rpm\ncsm sudo 100644 /nonexistent/sudo\n"
	const dpkgList = "csm dpkg installed\n /nonexistent/dpkg\ncsm sudo installed\n /nonexistent/sudo\n"
	sums := checksumList(t)
	empty := filepath.Join(t.TempDir(), "empty.md5sums")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	noTool := toolReply{err: exec.ErrNotFound}
	killed := exec.Command("sh", "-c", "kill -9 $$").Run()

	for _, tc := range []struct {
		name    string
		run     integrityRun
		debsums bool
		replies map[string]toolReply
	}{
		{"rpm missing", rpmTools.checkPackages, false, map[string]toolReply{"rpm": noTool}},
		{"rpm database unreadable", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm": {"error: cannot open Packages database in /var/lib/rpm\npackage rpm is not installed\npackage sudo is not installed\n", errExit1}}},
		{"rpm database empty", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm": {"package rpm is not installed\npackage sudo is not installed\n", errExit1}}},
		{"rpm package record damaged", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm": {"error: rpmdbNextIterator: skipping h#5 blob size(4): BAD\ncsm rpm 100755 /nonexistent/rpm\npackage sudo is not installed\n", errExit1}}},
		{"rpm query is killed", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {rpmList, killed}, "rpm -V": {}}},
		{"dpkg query is killed", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {dpkgList, killed}, "dpkg-query --": {sums, nil}, "dpkg --verify": {}}},
		{"rpm verify times out", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {rpmList, nil}, "rpm -V": {"", context.DeadlineExceeded}}},
		{"rpm verify fails silently", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {rpmList, nil}, "rpm -V": {"", errExit1}}},
		{"rpm verify prints an error", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {rpmList, nil}, "rpm -V": {"error: open of /x failed: I/O error\n....L....    /etc/x\n", errExit1}}},
		{"rpm verify is killed", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {rpmList, nil}, "rpm -V": {"....L....    /etc/x\n", killed}}},
		{"rpm cannot read a file", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {rpmList, nil}, "rpm -V": {"..?......    /usr/bin/sudo\n", errExit1}}},
		{"dpkg-query missing", debianTools.checkPackages, false, map[string]toolReply{"dpkg-query": noTool}},
		{"dpkg database unreadable", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query": {"", errors.New("exit status 2")}}},
		{"dpkg package half installed", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {"csm dpkg installed\n /nonexistent/dpkg\ncsm sudo half-installed\n /nonexistent/sudo\n", nil},
			"dpkg-query --": {sums, nil}, "dpkg --verify": {}}},
		{"dpkg file list missing", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {"csm dpkg installed\n /nonexistent/dpkg\ncsm sudo installed\n\n", nil},
			"dpkg-query --": {sums, nil}, "dpkg --verify": {}}},
		{"dpkg checksum list missing", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {dpkgList, nil}, "dpkg-query --": {}, "dpkg --verify": {}}},
		{"dpkg checksum list empty", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {dpkgList, nil}, "dpkg-query --": {empty, nil}, "dpkg --verify": {}}},
		{"dpkg verify fails", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {dpkgList, nil}, "dpkg-query --": {sums, nil}, "dpkg --verify": {"", errExit1}}},
		{"debsums fails", debianTools.checkPackages, true, map[string]toolReply{
			"dpkg-query -W": {dpkgList, nil}, "dpkg-query --": {sums, nil}, "debsums": {"", errExit1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withPackageTools(t, tc.debsums, tc.replies)
			got, incomplete := integrityIncomplete(tc.run, "sudo")
			if !incomplete {
				t.Error("a verification that did not finish was taken as clean")
			}
			if len(got) != 0 {
				t.Errorf("a tool failure produced findings: %+v", got)
			}
		})
	}
}

func TestPackageIntegrityCleanHostIsComplete(t *testing.T) {
	sums := checksumList(t)
	setuid := packagedProgram(t, 0o755|os.ModeSetuid)
	plain := packagedProgram(t, 0o755)
	dpkgList := "csm dpkg installed\n " + plain + "\ncsm passwd config-files\n\ncsm sudo installed\n " + plain + "\ncsm login not-installed\n\n"
	for _, tc := range []struct {
		name    string
		run     integrityRun
		debsums bool
		replies map[string]toolReply
	}{
		{"rpm", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {"csm rpm 100755 " + plain + "\ncsm sudo 104755 " + setuid + "\ncsm sudo 40755 /etc\npackage passwd is not installed\npackage login is not installed\n", errExit1},
			// A clean host still reports its own configuration, state files
			// and documentation it chose not to install.
			"rpm -V sudo": {"warning: Found bdb_ro Packages database while attempting sqlite backend: using bdb_ro backend.\n.M.......  c /etc/machine-id\n......G..  g /run/utmp\n....L....    /etc/mtab\nmissing   d /usr/share/doc/x\nmissing     /usr/share/licenses/x\n", errExit1}}},
		{"dpkg", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {dpkgList, errExit1}, "dpkg-query --control-path sudo": {sums, nil},
			"dpkg --verify sudo": {"missing     /usr/share/doc/sudo/NEWS.gz\n??5?????? c /etc/sudoers\n", nil}}},
		{"debsums", debianTools.checkPackages, true, map[string]toolReply{
			"dpkg-query -W": {dpkgList, errExit1}, "dpkg-query --control-path sudo": {sums, nil},
			"debsums -c sudo": {"debsums: missing file /usr/share/doc/sudo/NEWS.gz (from sudo package)\n", errors.New("exit status 2")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withPackageTools(t, tc.debsums, tc.replies)
			got, incomplete := integrityIncomplete(tc.run, "passwd", "sudo", "login")
			if len(got) != 0 || incomplete {
				t.Fatalf("clean host: incomplete=%v findings=%+v", incomplete, got)
			}
		})
	}
}

func TestPackageIntegrityReportsAddedPrivilegeBits(t *testing.T) {
	sums := checksumList(t)
	for _, bit := range []os.FileMode{os.ModeSetuid, os.ModeSetgid} {
		path := packagedProgram(t, 0o755|bit)
		for _, tc := range []struct {
			check   string
			run     integrityRun
			replies map[string]toolReply
		}{
			{"rpm_integrity", rpmTools.checkPackages, map[string]toolReply{
				"rpm -q": {"csm rpm 100755 /nonexistent/rpm\ncsm bash 100755 " + path + "\n", nil},
				"rpm -V": {".M.......    " + path + "\n", errExit1}}},
			{"dpkg_integrity", debianTools.checkPackages, map[string]toolReply{
				"dpkg-query -W": {"csm dpkg installed\n /nonexistent/dpkg\ncsm bash installed\n " + path + "\n", nil},
				"dpkg-query --": {sums, nil}, "dpkg --verify": {}}},
		} {
			t.Run(tc.check+" "+bit.String(), func(t *testing.T) {
				withPackageTools(t, false, tc.replies)
				got, incomplete := integrityIncomplete(tc.run, "bash")
				if len(got) != 1 || incomplete {
					t.Fatalf("incomplete=%v findings=%+v, want one finding", incomplete, got)
				}
				if got[0].Check != tc.check || got[0].Severity != alert.Critical || !strings.Contains(got[0].Message, path) {
					t.Errorf("finding %+v", got[0])
				}
				if res := VerifyFinding(tc.check, got[0].Message, ""); !res.Checked || res.Resolved {
					t.Errorf("re-check with the bit still set: %+v", res)
				}
				if err := os.Chmod(path, 0o755); err != nil {
					t.Fatal(err)
				}
				if res := VerifyFinding(tc.check, got[0].Message, ""); !res.Checked || !res.Resolved {
					t.Errorf("re-check after the bit was removed: %+v", res)
				}
				if err := os.Chmod(path, 0o755|bit); err != nil {
					t.Fatal(err)
				}
				withPackageTools(t, false, nil)
				if res := VerifyFinding(tc.check, got[0].Message, ""); res.Checked || res.Resolved {
					t.Errorf("re-check without a package tool: %+v", res)
				}
			})
		}
	}
}

// dpkg records no modes, so the bits Debian and Ubuntu ship are listed in the
// code. A second bit on such a file is still an addition.
func TestDebianShippedPrivilegeBits(t *testing.T) {
	for path, want := range map[string]os.FileMode{
		"/usr/bin/sudo":             os.ModeSetuid,
		"/bin/su":                   os.ModeSetuid,
		"/usr/bin/su":               os.ModeSetuid,
		"/usr/bin/crontab":          os.ModeSetgid,
		"/usr/bin/ssh-agent":        os.ModeSetgid,
		"/sbin/unix_chkpwd":         os.ModeSetgid,
		"/usr/lib/cargo/bin/sudo":   os.ModeSetuid,
		"/usr/bin/bash":             0,
		"/usr/local/bin/sudo":       0,
		"/usr/lib/openssh/sudo":     0,
		"/usr/sbin/unix_chkpwd.old": 0,
	} {
		if got := debianShippedPrivilegeBits(path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
}

func TestFailedPackageCheckKeepsEarlierFinding(t *testing.T) {
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	path := packagedProgram(t, 0o755)
	checks := []namedCheck{{"rpm_integrity", func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
		return rpmTools.checkPackages(ctx, []string{"sudo"})
	}}}
	scan := func(verify toolReply) []alert.Finding {
		withPackageTools(t, false, map[string]toolReply{
			"rpm -q": {"csm rpm 100755 " + path + "\ncsm sudo 100755 " + path + "\n", nil}, "rpm -V": verify})
		got, purge := runParallelWithContext(context.Background(), &config.Config{}, st, checks, "deep", true)
		StoreLatestScanFindings(st, purge, got)
		return st.LatestFindings()
	}
	tampered := func(f alert.Finding) bool { return f.Check == "rpm_integrity" && strings.Contains(f.Message, path) }
	if !slices.ContainsFunc(scan(toolReply{"S.5....T.    " + path + "\n", errExit1}), tampered) {
		t.Fatal("tampered program not reported")
	}
	if !slices.ContainsFunc(scan(toolReply{"", errExit1}), tampered) {
		t.Fatal("a failed verification cleared the tampered program")
	}
	if slices.ContainsFunc(scan(toolReply{}), tampered) {
		t.Fatal("a clean verification kept the finding")
	}
}

func TestPackageReverifyNeedsChecksumList(t *testing.T) {
	withPackageTools(t, false, map[string]toolReply{"dpkg-query --": {}, "dpkg --verify": {}})
	res := VerifyFinding("dpkg_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if res.Checked || res.Resolved {
		t.Fatalf("a package without checksums was taken as verified: %+v", res)
	}
}

func TestPackageReverifyKeepsRemovedFile(t *testing.T) {
	withPackageTools(t, false, map[string]toolReply{"rpm -V": {"missing     /usr/bin/passwd\n", errExit1}})
	res := VerifyFinding("rpm_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if res.Resolved {
		t.Fatalf("removing the file resolved the finding: %+v", res)
	}
}

func TestPackageListsCoverSecurityPackages(t *testing.T) {
	for family, want := range map[string][]string{
		"rpm":    {"openssh-server", "pam", "sudo", "systemd", "glibc", "cronie", "bash", "openssl", "openssl-libs"},
		"debian": {"openssh-server", "libpam-modules", "libpam0g", "sudo", "systemd", "libc6", "cron", "bash", "openssl", "libssl3", "libssl3t64"},
	} {
		have := rpmCriticalPackages
		if family == "debian" {
			have = debianCriticalPackages
		}
		for _, name := range want {
			if !slices.Contains(have, name) {
				t.Errorf("%s list lacks %s", family, name)
			}
		}
	}
}
