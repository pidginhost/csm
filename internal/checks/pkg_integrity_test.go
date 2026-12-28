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
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

// toolReply is what a package tool prints and how it exits.
type toolReply struct {
	out string
	err error
}

func packageExit(t *testing.T, status int) error {
	t.Helper()
	err := exec.Command("sh", "-c", "exit "+fmt.Sprint(status)).Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != status {
		t.Fatalf("expected exit %d, got %v", status, err)
	}
	return exit
}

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
	sums := checksumList(t)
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
			return []byte(sums + "\n"), nil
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
	if err := os.WriteFile(path, []byte("d41d8cd98f00b204e9800998ecf8427e  usr/bin/sudo\nd41d8cd98f00b204e9800998ecf8427e  usr/bin/passwd\n"), 0o600); err != nil {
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
			"rpm": {"error: cannot open Packages database in /var/lib/rpm\npackage rpm is not installed\npackage sudo is not installed\n", packageExit(t, 1)}}},
		{"rpm database empty", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm": {"package rpm is not installed\npackage sudo is not installed\n", packageExit(t, 1)}}},
		{"rpm package record damaged", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm": {"error: rpmdbNextIterator: skipping h#5 blob size(4): BAD\ncsm rpm 100755 /nonexistent/rpm\npackage sudo is not installed\n", packageExit(t, 1)}}},
		{"rpm query missing a reply", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {"csm rpm 100755 /nonexistent/rpm\n", packageExit(t, 1)}}},
		{"rpm query warning", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {rpmList + "warning: skipped damaged record\n", nil}, "rpm -V": {}}},
		{"rpm query invalid path", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {rpmList + "csm sudo 100755 relative\n", nil}, "rpm -V": {}}},
		{"dpkg query unexplained exit", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {dpkgList, packageExit(t, 1)}, "dpkg-query --": {sums, nil}, "dpkg --verify": {}}},
		{"dpkg query fatal after output", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {dpkgList, packageExit(t, 2)}, "dpkg-query --": {sums, nil}, "dpkg --verify": {}}},
		{"dpkg query missing a reply", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {"csm dpkg installed\n /nonexistent/dpkg\n", nil}}},
		{"dpkg query malformed entry", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {dpkgList + " broken\n", nil}, "dpkg-query --": {sums, nil}, "dpkg --verify": {}}},
		{"dpkg itself absent", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {"csm dpkg not-installed\ncsm sudo not-installed\n", nil}}},
		{"dpkg checksum list is a directory", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {dpkgList, nil}, "dpkg-query --": {t.TempDir(), nil}, "dpkg --verify": {}}},
		{"rpm query is killed", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {rpmList, killed}, "rpm -V": {}}},
		{"dpkg query is killed", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {dpkgList, killed}, "dpkg-query --": {sums, nil}, "dpkg --verify": {}}},
		{"rpm verify times out", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {rpmList, nil}, "rpm -V": {"", context.DeadlineExceeded}}},
		{"rpm verify fails silently", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {rpmList, nil}, "rpm -V": {"", packageExit(t, 1)}}},
		{"rpm verify prints an error", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {rpmList, nil}, "rpm -V": {"error: open of /x failed: I/O error\n....L....    /etc/x\n", packageExit(t, 1)}}},
		{"rpm verify is killed", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {rpmList, nil}, "rpm -V": {"....L....    /etc/x\n", killed}}},
		{"rpm cannot read a file", rpmTools.checkPackages, false, map[string]toolReply{
			"rpm -q": {rpmList, nil}, "rpm -V": {"..?......    /usr/bin/sudo\n", packageExit(t, 1)}}},
		{"dpkg-query missing", debianTools.checkPackages, false, map[string]toolReply{"dpkg-query": noTool}},
		{"dpkg database unreadable", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query": {"", packageExit(t, 2)}}},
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
			"dpkg-query -W": {dpkgList, nil}, "dpkg-query --": {sums, nil}, "dpkg --verify": {"", packageExit(t, 1)}}},
		{"debsums fails", debianTools.checkPackages, true, map[string]toolReply{
			"dpkg-query -W": {dpkgList, nil}, "dpkg-query --": {sums, nil}, "debsums": {"", packageExit(t, 1)}}},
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
			"rpm -q": {"csm rpm 100755 " + plain + "\ncsm sudo 104755 " + setuid + "\ncsm sudo 40755 /etc\npackage passwd is not installed\npackage login is not installed\n", packageExit(t, 1)},
			// A clean host still reports its own configuration, state files
			// and documentation it chose not to install.
			"rpm -V sudo": {"warning: Found bdb_ro Packages database while attempting sqlite backend: using bdb_ro backend.\n.M.......  c /etc/machine-id\n......G..  g /run/utmp\n....L....    /etc/mtab\nmissing   d /usr/share/doc/x\nmissing     /usr/share/licenses/x\n", packageExit(t, 1)}}},
		{"dpkg", debianTools.checkPackages, false, map[string]toolReply{
			"dpkg-query -W": {dpkgList, packageExit(t, 1)}, "dpkg-query --control-path sudo": {sums, nil},
			// dpkg on Debian 11 and Ubuntu 20.04 reports an absent file as changed.
			"dpkg --verify sudo": {"??5??????   /nonexistent/doc/sudo/README\nmissing     /usr/share/doc/sudo/NEWS.gz\n??5?????? c /etc/sudoers\n", nil}}},
		{"debsums", debianTools.checkPackages, true, map[string]toolReply{
			"dpkg-query -W": {dpkgList, packageExit(t, 1)}, "dpkg-query --control-path sudo": {sums, nil},
			"debsums -c sudo": {"debsums: missing file /usr/share/doc/sudo/NEWS.gz (from sudo package)\n", packageExit(t, 2)}}},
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
	// The package inventory and the re-check must use the same known
	// release, independent of the OS running the test.
	original := debianTools
	debianTools = debianToolsFor(debianHost)
	t.Cleanup(func() { debianTools = original })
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
				"rpm -V": {".M.......    " + path + "\n", packageExit(t, 1)}}},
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

func TestPackageIntegrityUnknownDebianModes(t *testing.T) {
	privileged := packagedProgram(t, 0o755|os.ModeSetgid)
	modified := packagedProgram(t, 0o755)
	withPackageTools(t, false, map[string]toolReply{
		"dpkg-query -W": {"csm dpkg installed\n /usr/bin/dpkg\ncsm bsdutils installed\n " + privileged + "\n " + modified + "\n", nil},
		"dpkg-query --": {checksumList(t), nil},
		"dpkg --verify": {"??5??????   " + modified + "\n", nil},
	})
	for _, info := range []platform.Info{
		{OS: "derivative", OSVersion: "13"},
		{OS: platform.OSDebian, OSVersion: "99"},
		{OS: platform.OSUbuntu},
	} {
		t.Run(string(info.OS), func(t *testing.T) {
			tools := debianToolsFor(info)
			ctx, coverage := withCoveragePathCollector(t.Context())
			got := tools.checkPackages(ctx, []string{"bsdutils"})
			if len(got) != 1 || got[0].Message != modifiedPackageFile+modified+" (package: bsdutils)" || got[0].Severity != alert.Critical {
				t.Fatalf("want only the checksum mismatch, got %+v", got)
			}
			done := coverage.completedScopes("rpm_integrity")
			if got[0].CoverageScope != dpkgChecksumScope || !done[dpkgChecksumScope] || !done[dpkgModePrefix+modified] || done[dpkgModePrefix+privileged] {
				t.Errorf("want completed checksums and only the verified mode, got %v", done)
			}
			if result := tools.recheck(privilegedPackageFile + privileged + " (package: bsdutils)"); result.Checked || result.Resolved {
				t.Errorf("unverified mode treated as known: %+v", result)
			}
		})
	}
}

func TestPackageIntegrityRepairedChecksumWithUnknownMode(t *testing.T) {
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	path := packagedProgram(t, 0o755|os.ModeSetgid)
	sums := filepath.Join(t.TempDir(), "bsdutils.md5sums")
	if err := os.WriteFile(sums, []byte(strings.Repeat("0", 32)+"  "+strings.TrimPrefix(path, "/")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	replies := map[string]toolReply{
		"dpkg-query -W": {"csm dpkg installed\n /usr/bin/dpkg\ncsm bsdutils installed\n " + path + "\n", nil},
		"dpkg-query --": {sums, nil},
		"dpkg --verify": {"??5??????   " + path + "\n", nil},
	}
	withPackageTools(t, false, replies)
	scan := func(info platform.Info) []alert.Finding {
		checks := []namedCheck{{"rpm_integrity", func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			return debianToolsFor(info).checkPackages(ctx, []string{"bsdutils"})
		}}}
		ctx, gaps := WithCoverageGaps(t.Context())
		got, purge := runParallelWithContext(ctx, &config.Config{}, st, checks, "deep", true)
		StoreLatestScanFindingsWithCoverage(st, purge, got, gaps.Snapshot())
		return st.LatestFindings()
	}
	if got := scan(debianHost); len(got) != 2 {
		t.Fatalf("want mode and checksum findings, got %+v", got)
	}
	unknown := platform.Info{OS: "derivative"}
	// A different file can keep a bit the derivative ships even after
	// the operator has repaired both changes on the reported file.
	other := packagedProgram(t, 0o755|os.ModeSetuid)
	replies["dpkg-query -W"] = toolReply{out: replies["dpkg-query -W"].out + " " + other + "\n"}
	replies["dpkg --verify"] = toolReply{err: packageExit(t, 1)}
	if got := scan(unknown); len(got) != 2 {
		t.Fatalf("failed verification discarded earlier findings: %+v", got)
	}
	replies["dpkg --verify"] = toolReply{}
	message := privilegedPackageFile + path + " (package: bsdutils)"
	if got := scan(unknown); len(got) != 1 || got[0].Message != message {
		t.Errorf("want only the unverified privilege finding after restoring contents, got %+v", got)
	}
	if result := debianToolsFor(unknown).recheck(modifiedPackageFile + path + " (package: bsdutils)"); !result.Checked || !result.Resolved {
		t.Errorf("checksum re-check after restoring contents: %+v", result)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if result := debianToolsFor(unknown).recheck(message); !result.Checked || !result.Resolved {
		t.Errorf("re-check after removing the bit: %+v", result)
	}
	if got := scan(unknown); len(got) != 0 {
		t.Errorf("findings after removing the bit: %+v", got)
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
		"/usr/bin/wall":             os.ModeSetgid,
		"/usr/lib/cargo/bin/sudo":   os.ModeSetuid,
		"/usr/bin/bash":             0,
		"/usr/local/bin/sudo":       0,
		"/usr/lib/openssh/sudo":     0,
		"/usr/sbin/unix_chkpwd.old": 0,
	} {
		if got := debianShippedPrivilegeBits("debian:12", path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
}

func TestWallShippedModeByRelease(t *testing.T) {
	withPackageTools(t, false, map[string]toolReply{
		"dpkg-query -W ": {out: "csm dpkg installed\n /usr/bin/dpkg\ncsm bsdutils installed\n /usr/bin/wall\n /bin/wall\n"},
	})
	for _, tc := range []struct {
		os      platform.OSFamily
		version string
		want    os.FileMode
	}{
		{platform.OSDebian, "11", os.ModeSetgid},
		{platform.OSDebian, "12", os.ModeSetgid},
		{platform.OSDebian, "13", 0},
		{platform.OSUbuntu, "20.04", os.ModeSetgid},
		{platform.OSUbuntu, "23.10", os.ModeSetgid},
		{platform.OSUbuntu, "24.04", 0},
		{platform.OSUbuntu, "26.10", 0},
	} {
		tools, err := privilegeBitsTools(platform.Info{OS: tc.os, OSVersion: tc.version})
		if err != nil {
			t.Fatal(err)
		}
		pkgs, complete := tools.installed(t.Context(), []string{"bsdutils"})
		if !complete || len(pkgs) != 1 {
			t.Fatalf("inventory = %+v, complete = %v", pkgs, complete)
		}
		for _, path := range []string{"/usr/bin/wall", "/bin/wall"} {
			if mode, ok := pkgs[0].bits[path]; !ok || mode != tc.want {
				t.Errorf("%s %s %s: got %v, listed %t, want %v", tc.os, tc.version, path, mode, ok, tc.want)
			}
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
	if !slices.ContainsFunc(scan(toolReply{"S.5....T.    " + path + "\n", packageExit(t, 1)}), tampered) {
		t.Fatal("tampered program not reported")
	}
	if !slices.ContainsFunc(scan(toolReply{"", packageExit(t, 1)}), tampered) {
		t.Fatal("a failed verification cleared the tampered program")
	}
	if slices.ContainsFunc(scan(toolReply{}), tampered) {
		t.Fatal("a clean verification kept the finding")
	}
}

func TestPackageReverifyNeedsChecksumList(t *testing.T) {
	withPackageTools(t, false, map[string]toolReply{
		"dpkg-query -W": {"csm dpkg installed\n /usr/bin/dpkg\ncsm passwd installed\n /usr/bin/passwd\n", nil},
		"dpkg-query --": {}, "dpkg --verify": {},
	})
	res := VerifyFinding("dpkg_integrity", "Modified system binary or library: /usr/bin/passwd (package: passwd)", "")
	if res.Checked || res.Resolved {
		t.Fatalf("a package without checksums was taken as verified: %+v", res)
	}
}

func TestPackageReverifyKeepsRemovedFile(t *testing.T) {
	withPasswdVerifier(t, "rpm -V passwd", "missing     /usr/bin/passwd\n", packageExit(t, 1))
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

func TestPackageVerifierRejectsPartialResults(t *testing.T) {
	sums := checksumList(t)
	for _, tc := range []struct {
		name, tool, output string
		err                error
	}{
		{"rpm warning", "rpm", "warning: skipping damaged package\n", nil},
		{"rpm failed read", "rpm", "....?....    /usr/bin/other\n", nil},
		{"rpm unknown kind", "rpm", ".M.......  x /usr/bin/other\n", packageExit(t, 1)},
		{"rpm partial pipe", "rpm", ".M.......    /usr/bin/other\n", os.ErrInvalid},
		{"rpm absolute diagnostic", "rpm", "/usr/bin/rpm: command failed\n", packageExit(t, 1)},
		{"dpkg fatal exit", "dpkg", "??5?????? c /etc/other\n", packageExit(t, 2)},
		{"dpkg changed type", "dpkg", "?M???????   /usr/bin/sudo\n", nil},
		{"dpkg unknown digest", "dpkg", "?????????   /usr/bin/sudo\n", nil},
		{"debsums partial exit", "debsums", "/usr/bin/other\n", packageExit(t, 3)},
		{"debsums malformed", "debsums", "debsums: missing file /other (from \n", packageExit(t, 2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools := debianTools
			if tc.tool == "rpm" {
				tools = rpmTools
			}
			withPackageTools(t, tc.tool == "debsums", map[string]toolReply{
				"rpm -q":        {"csm rpm 100755 /usr/bin/rpm\ncsm sudo 104755 /usr/bin/sudo\n", nil},
				"dpkg-query -W": {"csm dpkg installed\n /usr/bin/dpkg\ncsm sudo installed\n /usr/bin/sudo\n", nil},
				"dpkg-query --": {sums, nil}, tc.tool + " ": {tc.output, tc.err},
			})
			if _, complete := tools.verify(context.Background(), "sudo", ""); complete {
				t.Error("partial verification counted as complete")
			}
			res := tools.recheck(modifiedPackageFile + "/usr/bin/sudo (package: sudo)")
			if res.Resolved {
				t.Errorf("partial verification resolved finding: %+v", res)
			}
		})
	}
}

func TestPackageRecheckRequiresFileCoverage(t *testing.T) {
	path := packagedProgram(t, 0o755|os.ModeSetuid)
	withPackageTools(t, false, map[string]toolReply{
		"rpm -q":        {"csm rpm 100755 /nonexistent/rpm\ncsm sudo 100755 /nonexistent/other\n", nil},
		"dpkg-query -W": {"csm dpkg installed\n /nonexistent/dpkg\ncsm sudo installed\n /nonexistent/other\n", nil},
		"dpkg-query --": {checksumList(t), nil}, "dpkg --verify": {}, "rpm -V": {},
	})
	for _, tools := range []packageTools{rpmTools, debianTools} {
		res := tools.recheck(privilegedPackageFile + path + " (package: sudo)")
		if res.Checked || res.Resolved {
			t.Errorf("%s recheck without listed file: %+v", tools.check, res)
		}
	}
	for _, tools := range []packageTools{rpmTools, debianTools} {
		res := tools.recheck(modifiedPackageFile + "/usr/bin/sudo (package: sudo)")
		if res.Checked || res.Resolved {
			t.Errorf("%s recheck without listed program: %+v", tools.check, res)
		}
	}
	withPackageTools(t, false, map[string]toolReply{
		"dpkg-query -W": {"csm dpkg installed\n /nonexistent/dpkg\ncsm sudo installed\n " + path + "\n", nil},
		"dpkg-query --": {checksumList(t), nil}, "dpkg --verify": {},
	})
	res := debianTools.recheck(modifiedPackageFile + path + " (package: sudo)")
	if res.Checked || res.Resolved {
		t.Errorf("no checksum for changed file: %+v", res)
	}
}

func TestPackageIntegrityCannotClassifyChange(t *testing.T) {
	for _, statOK := range []bool{false, true} {
		t.Run(fmt.Sprint(statOK), func(t *testing.T) {
			withMockOS(t, &mockOS{stat: func(string) (os.FileInfo, error) {
				if statOK {
					return fakeFileInfo{}, nil
				}
				return nil, os.ErrPermission
			}, readFile: func(string) ([]byte, error) { return nil, os.ErrPermission }})
			withPackageVerifier(t, false, func(string, ...string) ([]byte, error) { return []byte("S.5......    /usr/bin/sudo\n"), nil })
			if _, incomplete := integrityIncomplete(rpmTools.checkPackages, "sudo"); !incomplete {
				t.Fatal("could not inspect changed file but scan counted as complete")
			}
		})
	}
}

func TestDpkgQueryMissingAndMultiarch(t *testing.T) {
	_, err := exec.Command("sh", "-c", "echo 'dpkg-query: no packages found matching sudo-rs' >&2; exit 1").Output()
	withPackageTools(t, false, map[string]toolReply{
		"dpkg-query -W":                         {"csm dpkg installed\n /usr/bin/dpkg\ncsm libc6:amd64 installed\n /nonexistent/libc.so\n", err},
		"dpkg-query --control-path libc6:amd64": {checksumList(t), nil},
		"dpkg --verify libc6:amd64":             {},
	})
	if got, incomplete := integrityIncomplete(debianTools.checkPackages, "libc6", "sudo-rs"); incomplete || len(got) != 0 {
		t.Fatalf("healthy multiarch host: incomplete=%v findings=%+v", incomplete, got)
	}
}

func TestPackageScanKeepsConfirmedChangesOnReadFailure(t *testing.T) {
	path := packagedProgram(t, 0o755)
	withPackageTools(t, false, map[string]toolReply{
		"rpm -q": {"csm rpm 100755 /nonexistent/rpm\ncsm sudo 100755 " + path + "\n", nil},
		"rpm -V": {"S.?......    " + path + "\n", packageExit(t, 1)},
	})
	got, incomplete := integrityIncomplete(rpmTools.checkPackages, "sudo")
	if !incomplete || len(got) != 1 || got[0].Message != modifiedPackageFile+path+" (package: sudo)" {
		t.Fatalf("size mismatch with failed digest: incomplete=%v findings=%+v", incomplete, got)
	}
}

// rpm prints only the link flag when a link replaces a packaged program.
func TestProgramReplacedByLinkIsReported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sudo")
	if err := os.Symlink(packagedProgram(t, 0o755), path); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(t.TempDir(), "mtab")
	if err := os.WriteFile(config, []byte("proc /proc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	withPackageTools(t, false, map[string]toolReply{
		"rpm -q": {"csm rpm 100755 /nonexistent/rpm\ncsm sudo 104755 " + path + "\n", nil},
		"rpm -V": {"....L....    " + path + "\n....L....    " + config + "\n", packageExit(t, 1)},
	})
	got, incomplete := integrityIncomplete(rpmTools.checkPackages, "sudo")
	if len(got) != 1 || incomplete || !strings.Contains(got[0].Message, path) {
		t.Fatalf("incomplete=%v findings=%+v, want the replaced program only", incomplete, got)
	}
	if res := VerifyFinding("rpm_integrity", got[0].Message, ""); !res.Checked || res.Resolved {
		t.Errorf("re-check of a replaced program: %+v", res)
	}
}
