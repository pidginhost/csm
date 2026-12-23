package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/config"
)

// The package manager deletes the files itself, so the hook command may only
// revert the mail integrations, with the daemon stopped and locked out.
func TestPackageRemovalRevertsMailOnly(t *testing.T) {
	var events []string
	inst := uninstallRecorder(&events, func() error { t.Fatal("removed the web server integration"); return nil })
	inst.operations.runCommand = func(name string, args ...string) error {
		events = append(events, strings.Join(append([]string{name}, args...), " "))
		return nil
	}
	inst.operations.acquireStateLock = func(path string) (func(), error) {
		events = append(events, "lock "+path)
		return func() { events = append(events, "unlock") }, nil
	}
	inst.operations.revertMailIntegrations = func() error {
		events = append(events, "revert mail")
		return nil
	}
	if err := inst.RevertMailForPackage(); err != nil {
		t.Fatal(err)
	}
	want := []string{"systemctl stop csm.service", "lock " + inst.StatePath, "revert mail", "unlock"}
	if !slices.Equal(events, want) {
		t.Fatalf("events = %v, want %v", events, want)
	}
}

func TestPackageRemovalStopsWhenMailCannotBeReverted(t *testing.T) {
	blocked := errors.New("mail lock busy")
	for name, tc := range map[string]struct {
		set  func(*installerOperations)
		want string
	}{
		"revert fails": {func(o *installerOperations) { o.revertMailIntegrations = func() error { return blocked } }, "systemctl start csm"},
		"daemon live":  {func(o *installerOperations) { o.daemonLive = func() bool { return true } }, "still running"},
		"state locked": {func(o *installerOperations) {
			o.acquireStateLock = func(string) (func(), error) { return nil, blocked }
		}, "state lock"},
		"not root": {func(o *installerOperations) { o.getuid = func() int { return 1000 } }, "root"},
	} {
		t.Run(name, func(t *testing.T) {
			var events []string
			inst := uninstallWithExecutable(t, &events)
			if name != "revert fails" {
				inst.operations.revertMailIntegrations = func() error { t.Fatal("reverted mail"); return nil }
			}
			tc.set(inst.operations)
			err := inst.RevertMailForPackage()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if name == "revert fails" && !errors.Is(err, blocked) {
				t.Fatalf("err = %v lost the reason", err)
			}
		})
	}
}

// A config the daemon cannot load must not trap the package on the host.
func TestPackageRemovalStatePath(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg    *config.Config
		err    error
		want   string
		warned bool
	}{
		"configured": {cfg: &config.Config{StatePath: "/srv/csm/state"}, want: "/srv/csm/state"},
		"missing":    {err: os.ErrNotExist, want: defaultStatePath},
		"invalid":    {err: errors.New("bad yaml"), want: defaultStatePath, warned: true},
	} {
		t.Run(name, func(t *testing.T) {
			var warnings strings.Builder
			got := packageStatePath(func() (*config.Config, error) { return tc.cfg, tc.err }, &warnings)
			if got != tc.want || strings.Contains(warnings.String(), "bad yaml") != tc.warned {
				t.Fatalf("state path %q, warnings %q", got, warnings.String())
			}
		})
	}
}

// packageScript runs a whole package script with every host path moved below
// root and every host command replaced by a recorder.
func packageScript(t *testing.T, root, script string, args ...string) (string, []string, error) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "build", "packaging", "scripts", script))
	if err != nil {
		t.Fatal(err)
	}
	moved := strings.NewReplacer("/opt/", root+"/opt/", "/etc/", root+"/etc/", "/var/", root+"/var/", "/usr/", root+"/usr/").Replace(string(body))
	log := filepath.Join(root, "calls")
	if removeErr := os.Remove(log); removeErr != nil && !os.IsNotExist(removeErr) {
		t.Fatal(removeErr)
	}
	stubs := "chattr() { echo \"chattr $*\" >> " + log + "; }\n" +
		"systemctl() { echo \"systemctl $*\" >> " + log + "; }\n" +
		"augenrules() { echo \"augenrules $*\" >> " + log + "; }\n"
	cmd := exec.Command("bash", append([]string{"-c", stubs + moved, script}, args...)...) // #nosec G204 -- checked-in script moved onto a temporary tree.
	out, runErr := cmd.CombinedOutput()
	calls, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(out), strings.FieldsFunc(string(calls), func(r rune) bool { return r == '\n' }), runErr
}

// packageRoot holds a csm that records its arguments and fails a mail revert
// while the "broken" file exists.
func packageRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"opt/csm", "etc/csm", "var/lib/csm/antispam", "usr/lib/csm"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	binary := "#!/bin/bash\necho \"csm $*\" >> " + root + "/calls\n" +
		"if [[ \"$1\" = uninstall && -e " + root + "/broken ]]; then echo 'mail lock busy' >&2; exit 1; fi\n"
	if err := os.WriteFile(filepath.Join(root, "opt/csm/csm"), []byte(binary), 0o700); err != nil { // #nosec G306 -- the script must execute it.
		t.Fatal(err)
	}
	return root
}

// Only a full removal may touch the host. rpm passes the number of versions
// left; dpkg also calls the hook while the package stays installed.
func TestPreremoveRevertsMailOnlyOnFullRemoval(t *testing.T) {
	full := []string{
		"csm uninstall --package-mode",
		"systemctl stop csm.service",
		"csm disable --php-shield-overrides",
		"systemctl disable csm.service",
	}
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"0"}, full},
		{[]string{"remove"}, full},
		{[]string{"remove", "in-favour", "other", "1.0"}, full},
		{[]string{"1"}, nil},
		{[]string{"2"}, nil},
		{[]string{"upgrade", "9.9.9"}, nil},
		{[]string{"failed-upgrade", "1.0", "9.9.9"}, nil},
		{[]string{"deconfigure", "in-favour", "other", "1.0"}, nil},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			out, calls, err := packageScript(t, packageRoot(t), "preremove.sh", tc.args...)
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			calls = slices.DeleteFunc(calls, func(c string) bool { return strings.HasPrefix(c, "chattr ") })
			if !slices.Equal(calls, tc.want) {
				t.Fatalf("calls = %q, want %q", calls, tc.want)
			}
		})
	}
}

func TestPreremoveStopsOnFailedMailRevertAndCanRetry(t *testing.T) {
	root := packageRoot(t)
	broken := filepath.Join(root, "broken")
	if err := os.WriteFile(broken, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"0", "remove"} {
		out, calls, err := packageScript(t, root, "preremove.sh", action)
		if err == nil || !strings.Contains(out, "mail lock busy") || !strings.Contains(out, "not removed") {
			t.Fatalf("%s: err = %v, output %q", action, err, out)
		}
		if !slices.Equal(calls, []string{"csm uninstall --package-mode"}) {
			t.Fatalf("%s: changed the host after a failed revert: %q", action, calls)
		}
	}
	if err := os.Remove(broken); err != nil {
		t.Fatal(err)
	}
	if out, _, err := packageScript(t, root, "preremove.sh", "remove"); err != nil {
		t.Fatalf("retry failed: %v: %s", err, out)
	}
}

// csm uninstall deletes the binary once mail is reverted, so its absence alone
// may not keep the package installed. Leftovers show that nothing reverted it.
func TestPreremoveWithoutBinary(t *testing.T) {
	for name, tc := range map[string]struct {
		path, content string
		blocked       bool
	}{
		"already uninstalled":  {},
		"operator exim config": {"/etc/exim.conf.local", "@CONFIG@\n# rspamd\n", false},
		"antispam record":      {antispam.RecordPath, "{}", true},
		"antispam hooks":       {"/etc/exim.conf.local", antispam.MarkerBegin + "\n", true},
		"forward guard":        {"/etc/exim.conf.local", "# CSM-FORWARD-GUARD ROUTER BEGIN (managed by csm; do not edit)\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			root := packageRoot(t)
			if err := os.Remove(filepath.Join(root, "opt/csm/csm")); err != nil {
				t.Fatal(err)
			}
			if tc.path != "" {
				if err := os.WriteFile(root+tc.path, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			out, _, err := packageScript(t, root, "preremove.sh", "remove")
			if (err != nil) != tc.blocked || strings.Contains(out, "Reinstall") != tc.blocked {
				t.Fatalf("err = %v, output %q, want blocked %t", err, out, tc.blocked)
			}
		})
	}
}

// dpkg removes a version it never configured without the pre-removal hook.
func TestPostremoveReportsMailLeftBehind(t *testing.T) {
	for name, tc := range map[string]struct {
		path, content string
		warns         bool
	}{
		"clean":           {"/etc/exim.conf.local", "@CONFIG@\n", false},
		"antispam record": {antispam.RecordPath, "{}", true},
		"antispam hooks":  {"/etc/exim.conf.local", antispam.MarkerBegin + "\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			root := packageRoot(t)
			if err := os.WriteFile(root+tc.path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			out, _, err := packageScript(t, root, "postremove.sh", "remove")
			if err != nil || strings.Contains(out, "mail integrations are still applied") != tc.warns {
				t.Fatalf("err = %v, output %q, want warning %t", err, out, tc.warns)
			}
		})
	}
}

// dpkg runs postinst again after an aborted removal or upgrade. The host is
// already set up, so a second first-time install would be wrong.
func TestPostinstallKeepsHostAfterAbortedDpkgAction(t *testing.T) {
	for _, args := range [][]string{
		{"abort-remove"},
		{"abort-remove", "in-favour", "other", "1.0"},
		{"abort-upgrade", "9.9.9"},
		{"abort-deconfigure", "in-favour", "other", "1.0"},
	} {
		t.Run(args[0], func(t *testing.T) {
			out, calls, err := packageScript(t, packageRoot(t), "postinstall.sh", args...)
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if !slices.Equal(calls, []string{"csm config apply-immutability"}) {
				t.Fatalf("calls = %q", calls)
			}
		})
	}
}

// The new package's hook also runs when dpkg backs out of an upgrade, with the
// old version still installed.
func TestPostremoveCleansOnlyAfterRemoval(t *testing.T) {
	for action, cleans := range map[string]bool{
		"0": true, "remove": true, "purge": true,
		"1": false, "2": false, "upgrade": false, "failed-upgrade": false, "abort-install": false, "abort-upgrade": false,
	} {
		t.Run(action, func(t *testing.T) {
			root := packageRoot(t)
			marker := filepath.Join(root, "var/lib/csm/.pkg-installed")
			if err := os.WriteFile(marker, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			out, _, err := packageScript(t, root, "postremove.sh", action)
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if _, statErr := os.Stat(marker); os.IsNotExist(statErr) != cleans || strings.Contains(out, "CSM removed") != cleans {
				t.Fatalf("cleaned = %t, want %t: %s", os.IsNotExist(statErr), cleans, out)
			}
		})
	}
}
