package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/integration/webserver"
)

// Mail and Apache settings must be reverted before the package manager
// removes the binary, with the daemon stopped and locked out.
func TestPackageRemovalRevertsMailAndApacheShield(t *testing.T) {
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
	inst.operations.apacheShield = func(dirs []string) (webserver.ApacheShieldStatus, error) {
		if len(dirs) != 0 {
			t.Fatal("installed an Apache lock on removal")
		}
		events = append(events, "revert Apache lock")
		return webserver.ApacheShieldStatus{}, nil
	}
	if err := inst.RevertForPackage(); err != nil {
		t.Fatal(err)
	}
	want := []string{"systemctl stop csm.service", "lock " + inst.StatePath, "revert mail", "revert Apache lock", "unlock"}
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
		"revert fails": {func(o *installerOperations) { o.revertMailIntegrations = func() error { return blocked } }, "reverting mail integrations"},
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
			err := inst.RevertForPackage()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if name == "revert fails" && !errors.Is(err, blocked) {
				t.Fatalf("err = %v lost the reason", err)
			}
			// The package script restarts the daemon and reports its state.
			if strings.Contains(err.Error(), "CSM is stopped") || strings.Contains(err.Error(), "systemctl start") {
				t.Fatalf("err = %v describes a service the package script still changes", err)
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
	// Match only the start of an absolute path, including cPanel paths
	// that have a second /etc/ component beneath /usr/local.
	paths := regexp.MustCompile(`(^|[[:space:]="'])(/(opt|etc|var|usr)/)`)
	moved := paths.ReplaceAllString(string(body), "${1}"+root+"${2}")
	log := filepath.Join(root, "calls")
	if removeErr := os.Remove(log); removeErr != nil && !os.IsNotExist(removeErr) {
		t.Fatal(removeErr)
	}
	stubs := "hostname() { echo test.example; }\n" +
		"chattr() { echo \"chattr $*\" >> " + log + "; }\n" +
		`systemctl() {
    case $1 in
        is-active)
            if [ -f ` + root + `/query ]; then
                read -r reply < ` + root + `/query || return 1
                if [ "$2" != --quiet ]; then echo "$reply"; fi
                return 3
            fi
            if [ -f ` + root + `/active ]; then
                if [ "$2" != --quiet ]; then echo active; fi
                return 0
            fi
            if [ "$2" != --quiet ]; then echo inactive; fi
            return 3
            ;;
        is-enabled) test -f ` + root + `/enabled; return;;
    esac
    echo "systemctl $*" >> ` + log + `
    case $1 in start) test ! -e ` + root + `/nostart && touch ` + root + `/active;; esac
}
` +
		"augenrules() { echo \"augenrules $*\" >> " + log + "; }\n"
	cmd := exec.Command("sh", append([]string{"-c", stubs + moved, script}, args...)...) // #nosec G204 -- checked-in script moved onto a temporary tree.
	out, runErr := cmd.CombinedOutput()
	calls, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "[[: not found") || strings.Contains(string(out), "unexpected operator") {
		t.Errorf("shell error: %s", out)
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
	binary := "#!/bin/sh\necho \"csm $*\" >> " + root + "/calls\n" +
		"if [ \"$1\" = uninstall ] && [ ! -e " + root + "/nostop ]; then rm -f " + root + "/active; fi\n" +
		"if [ \"$1\" = uninstall ] && [ -e " + root + "/broken ]; then echo 'mail lock busy' >&2; exit 1; fi\n"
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
		"chattr -i /opt/csm/csm",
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
		{[]string{"purge"}, nil},
		{[]string{"abort-remove"}, nil},
		{[]string{"abort-deconfigure"}, nil},
		{[]string{"abort-upgrade"}, nil},
		{[]string{"abort-install"}, nil},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			root := packageRoot(t)
			out, calls, err := packageScript(t, root, "preremove.sh", tc.args...)
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			for i, call := range calls {
				calls[i] = strings.ReplaceAll(call, root, "")
			}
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
	if out, calls, err := packageScript(t, root, "preremove.sh", "remove"); err != nil ||
		!slices.Contains(calls, "csm uninstall --package-mode") || !slices.Contains(calls, "systemctl disable csm.service") {
		t.Fatalf("retry failed: %v: %s, calls %q", err, out, calls)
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
		"1": false, "2": false, "disappear": false, "deconfigure": false,
		"upgrade": false, "failed-upgrade": false, "abort-install": false,
		"abort-upgrade": false, "abort-remove": false, "abort-deconfigure": false,
	} {
		t.Run(action, func(t *testing.T) {
			root := packageRoot(t)
			marker := filepath.Join(root, "var/lib/csm/.pkg-installed")
			if err := os.WriteFile(marker, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			out, calls, err := packageScript(t, root, "postremove.sh", action)
			if err != nil || (!cleans && len(calls) != 0) {
				t.Fatalf("%v: %s, calls %q", err, out, calls)
			}
			if _, statErr := os.Stat(marker); os.IsNotExist(statErr) != cleans || strings.Contains(out, "CSM removed") != cleans {
				t.Fatalf("cleaned = %t, want %t: %s", os.IsNotExist(statErr), cleans, out)
			}
		})
	}
}

// The Debian package does not own the logrotate config CSM writes, so dpkg
// cannot purge it.
func TestPostremovePurgesLogrotateConfig(t *testing.T) {
	for action, removed := range map[string]bool{"remove": false, "purge": true, "upgrade": false} {
		root := packageRoot(t)
		path := filepath.Join(root, "etc/logrotate.d/csm")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, _, err := packageScript(t, root, "postremove.sh", action); err != nil {
			t.Fatalf("%s: %v %s", action, err, out)
		}
		if _, err := os.Stat(path); os.IsNotExist(err) != removed {
			t.Errorf("%s: stat = %v, want removed %v", action, err, removed)
		}
	}
}

func TestPreremoveRecoversRunningServiceOnFailure(t *testing.T) {
	for _, action := range []string{"0", "remove"} {
		root := packageRoot(t)
		for _, name := range []string{"active", "broken"} {
			if err := os.WriteFile(filepath.Join(root, name), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		out, calls, err := packageScript(t, root, "preremove.sh", action)
		if err == nil || !strings.Contains(out, "mail lock busy") || !slices.Equal(calls, []string{"csm uninstall --package-mode", "systemctl start csm.service"}) {
			t.Errorf("%s: %v %q %q", action, err, calls, out)
		}
	}
}

// The operator reads one message, so it must match the service as the script
// leaves it, whatever happened on the way.
func TestPreremoveRefusalReportsServiceState(t *testing.T) {
	for name, tc := range map[string]struct {
		files   []string
		running bool
	}{
		"restarted":           {[]string{"broken", "active"}, true},
		"restart fails":       {[]string{"broken", "active", "nostart"}, false},
		"could not stop":      {[]string{"broken", "active", "nostop"}, true},
		"was not running":     {[]string{"broken"}, false},
		"no usable binary":    {[]string{"active", "var/lib/csm/antispam/installed.json"}, true},
		"no binary, inactive": {[]string{"var/lib/csm/antispam/installed.json"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			root := packageRoot(t)
			for _, file := range tc.files {
				if err := os.WriteFile(filepath.Join(root, file), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if !slices.Contains(tc.files, "broken") {
				if err := os.Remove(filepath.Join(root, "opt/csm/csm")); err != nil {
					t.Fatal(err)
				}
			}
			out, _, err := packageScript(t, root, "preremove.sh", "remove")
			if err == nil || !strings.Contains(out, "package was not removed") {
				t.Fatalf("err = %v, output %q", err, out)
			}
			if strings.Contains(out, "CSM is running") != tc.running || strings.Contains(out, "CSM is not running") == tc.running {
				t.Fatalf("output %q, want running %t", out, tc.running)
			}
		})
	}
}

func TestPreremoveRefusalAfterNonzeroServiceQuery(t *testing.T) {
	root := packageRoot(t)
	if err := os.WriteFile(root+antispam.RecordPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "opt/csm/csm")); err != nil {
		t.Fatal(err)
	}
	for reply, want := range map[string]string{
		"":               "systemctl could not determine the state of csm.service.",
		"failed\n":       "CSM is not running.",
		"activating\n":   "CSM is not running yet; systemd is still trying to start it.",
		"deactivating\n": "CSM is still stopping.",
	} {
		if err := os.WriteFile(root+"/query", []byte(reply), 0o600); err != nil {
			t.Fatal(err)
		}
		out, calls, err := packageScript(t, root, "preremove.sh", "0")
		if err == nil || len(calls) != 0 || !strings.Contains(out, "Reinstall") ||
			!strings.Contains(out, "package was not removed. "+want) {
			t.Fatalf("reply %q: err = %v, calls %q, output %q", reply, err, calls, out)
		}
	}
}

func TestPreremoveCannotSaveServiceState(t *testing.T) {
	root := packageRoot(t)
	if err := os.WriteFile(root+"/active", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(root+"/var/lib/csm", root+"/moved"); err != nil {
		t.Fatal(err)
	}
	out, calls, err := packageScript(t, root, "preremove.sh", "remove", "in-favour", "other", "1.0")
	if err == nil || len(calls) != 0 || !strings.Contains(out, "package was not removed. CSM is running") ||
		!strings.Contains(out, "save") {
		t.Fatalf("err = %v, calls %q, output %q", err, calls, out)
	}
}

func TestRemovalWithoutUsableExecutableChecksMailOwnership(t *testing.T) {
	for _, tc := range []struct {
		path, body string
		managed    bool
	}{
		{antispam.RoundcubeIncludePath, "<?php\n", false},
		{antispam.RoundcubeIncludePath, antispam.ManagedHeader + "\n", false},
		{antispam.ActionsPath, antispam.LuaManagedHeader + "\n", false},
		{antispam.ActionsPath, "# operator\n" + antispam.ManagedHeader + "\n", false},
		{antispam.ActionsPath, antispam.ManagedHeader + "\n", true},
		{antispam.LearningWorkerPath, antispam.ManagedHeader + "\n", true},
		{antispam.PostfixScopeLuaPath, antispam.LuaManagedHeader + "\n", true},
		{antispam.RoundcubeIncludePath, "<?php\n" + antispam.ManagedHeader + "\n", true},
		{antispam.HookScanPath, antispam.MarkerBegin + "\n", true},
		{antispam.LocalEximConfPath, antispam.MarkerEnd + "\n", true},
		{antispam.GeneratedEximConfPath, "csm_forward_guard:\n", true},
	} {
		t.Run(tc.path, func(t *testing.T) {
			root := packageRoot(t)
			if err := os.MkdirAll(filepath.Dir(root+tc.path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(root+tc.path, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			binary := filepath.Join(root, "opt/csm/csm")
			// An executable with a missing interpreter still passes test -x.
			if err := os.WriteFile(binary, []byte("#!"+root+"/missing\n"), 0700); err != nil {
				t.Fatal(err)
			}
			out, _, err := packageScript(t, root, "preremove.sh", "remove")
			if (err != nil) != tc.managed || strings.Contains(out, "Reinstall") != tc.managed {
				t.Errorf("unusable binary: %v %q", err, out)
			}
			if err = os.Remove(binary); err != nil {
				t.Fatal(err)
			}
			out, _, err = packageScript(t, root, "preremove.sh", "0")
			if (err != nil) != tc.managed {
				t.Errorf("missing binary: %v %q", err, out)
			}
			out, _, err = packageScript(t, root, "postremove.sh", "remove")
			if err != nil || strings.Contains(out, "mail integrations are still applied") != tc.managed {
				t.Errorf("postremove: %v %q", err, out)
			}
		})
	}
}

func TestPackageUpgradeUnderSh(t *testing.T) {
	for _, tc := range []struct {
		pre, post []string
		upgrade   bool
	}{
		{[]string{"upgrade", "4.22.0", "4.23.0"}, []string{"configure", "4.22.0"}, true},
		{[]string{"2"}, []string{"2"}, true},
		{[]string{"1"}, []string{"1"}, false},
		{[]string{"install"}, []string{"configure", ""}, false},
	} {
		t.Run(tc.post[0], func(t *testing.T) {
			root := packageRoot(t)
			if err := os.WriteFile(root+"/etc/csm/csm.yaml", []byte("hostname: test.example\n"), 0600); err != nil {
				t.Fatal(err)
			}
			out, calls, err := packageScript(t, root, "preinstall.sh", tc.pre...)
			if err != nil || !slices.Equal(calls, []string{"chattr -i -a " + root + "/opt/csm/csm", "chattr -i -a " + root + "/opt/csm"}) {
				t.Errorf("preinstall: %v %q %q", err, calls, out)
			}
			if err = os.WriteFile(root+"/active", nil, 0600); err != nil {
				t.Fatal(err)
			}
			out, calls, err = packageScript(t, root, "postinstall.sh", tc.post...)
			if err != nil || slices.Contains(calls, "csm rehash") != tc.upgrade ||
				slices.Contains(calls, "systemctl restart csm.service") != tc.upgrade ||
				slices.Contains(calls, "csm install --package-mode") == tc.upgrade ||
				slices.Contains(calls, "systemctl stop csm.service") ||
				slices.Contains(calls, "csm uninstall --package-mode") {
				t.Errorf("postinstall: %v %q %q", err, calls, out)
			}
		})
	}
}

// dpkg names the last configured version even after a removal, which deleted
// the integrations and disabled the service.
func TestPostinstallAfterRemovalInstallsAgain(t *testing.T) {
	root := packageRoot(t)
	config := []byte("hostname: test.example\n")
	if err := os.WriteFile(root+"/etc/csm/csm.yaml", config, 0600); err != nil {
		t.Fatal(err)
	}
	if out, _, err := packageScript(t, root, "postinstall.sh", "configure", ""); err != nil {
		t.Fatalf("first install: %v %q", err, out)
	}
	if out, _, err := packageScript(t, root, "postremove.sh", "remove"); err != nil {
		t.Fatalf("removal: %v %q", err, out)
	}
	out, calls, err := packageScript(t, root, "postinstall.sh", "configure", "4.22.0")
	install, rehash := slices.Index(calls, "csm install --package-mode"), slices.Index(calls, "csm rehash")
	if err != nil || install < 0 || rehash < install || !slices.Contains(calls, "augenrules --load") || !strings.Contains(out, "systemctl enable --now csm.service") {
		t.Errorf("reinstall: %v %q %q", err, calls, out)
	}
	if got, readErr := os.ReadFile(root + "/etc/csm/csm.yaml"); readErr != nil || !slices.Equal(got, config) {
		t.Errorf("reinstall changed the config: %q, %v", got, readErr)
	}
	// The next one is an ordinary upgrade of a stopped daemon.
	out, calls, err = packageScript(t, root, "postinstall.sh", "configure", "4.23.0")
	if err != nil || slices.Contains(calls, "csm install --package-mode") || !slices.Contains(calls, "csm rehash") || !strings.Contains(out, "CSM upgraded") {
		t.Errorf("upgrade: %v %q %q", err, calls, out)
	}
}

func TestFailedUpgradeRearmsProtection(t *testing.T) {
	root := packageRoot(t)
	if err := os.WriteFile(root+"/etc/csm/csm.yaml", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+"/opt/csm/csm", []byte("#!/bin/sh\necho \"csm $*\" >> "+root+"/calls\n[ \"$1\" != rehash ]\n"), 0700); err != nil {
		t.Fatal(err)
	}
	out, calls, err := packageScript(t, root, "postinstall.sh", "configure", "4.22.0")
	if err == nil || !slices.Contains(calls, "csm rehash") || calls[len(calls)-1] != "csm config apply-immutability" || slices.Contains(calls, "systemctl restart csm.service") {
		t.Fatalf("postinstall: %v %q %q", err, calls, out)
	}
}

func TestPackageImmutabilityWithoutServiceEnvironment(t *testing.T) {
	const child = "CSM_TEST_IMMUTABILITY_DIR"
	if root := os.Getenv(child); root != "" {
		os.Args = []string{"csm", "config", "apply-immutability", "--config", root + "/config.yaml", "--config-dir", root + "/conf.d"}
		configApplyImmutability()
		return
	}
	root := t.TempDir()
	t.Setenv("CSM_TEST_UNSET_CALLBACK", "")
	if err := os.Mkdir(root+"/conf.d", 0700); err != nil {
		t.Fatal(err)
	}
	body := "integrity:\n  immutable: true\nauto_response:\n  verdict_callback:\n    enabled: true\n    url: https://panel.example.test/verdict\n    hmac_secret_env: CSM_TEST_UNSET_CALLBACK\n"
	if err := os.WriteFile(root+"/config.yaml", []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+"/chattr", []byte("#!/bin/sh\necho \"$*\" > "+root+"/calls\n"), 0700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), child+"="+root, "PATH="+root)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("apply-immutability: %v %s", err, out)
	}
	if calls, err := os.ReadFile(root + "/calls"); err != nil || string(calls) != "+i "+binaryPath+"\n" {
		t.Fatalf("chattr: %v %q", err, calls)
	}
}

func TestPackageScriptsIgnoreUnrelatedActions(t *testing.T) {
	for _, script := range []string{"postinstall.sh", "preinstall.sh"} {
		for _, action := range []string{"triggered", "0", "remove", "purge", "deconfigure", "failed-upgrade"} {
			out, calls, err := packageScript(t, packageRoot(t), script, action)
			if err != nil || len(calls) != 0 {
				t.Errorf("%s %s: %v %q %q", script, action, err, calls, out)
			}
		}
	}
}

// A replacement package can fail after CSM's prerm succeeded. dpkg then
// keeps CSM and calls its postinst with abort-remove in-favour.
func TestPackageAbortedReplacementRestoresService(t *testing.T) {
	for _, state := range [][]string{{}, {"enabled"}, {"active"}, {"enabled", "active"}} {
		root := packageRoot(t)
		want := []string{"csm config apply-immutability"}
		for _, name := range state {
			if err := os.WriteFile(root+"/"+name, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if name == "enabled" {
				want = append(want, "systemctl enable csm.service")
			} else {
				want = append(want, "systemctl start csm.service")
			}
		}
		if out, _, err := packageScript(t, root, "preremove.sh", "remove", "in-favour", "other", "1.0"); err != nil {
			t.Fatalf("prerm: %v %q", err, out)
		}
		out, calls, err := packageScript(t, root, "postinstall.sh", "abort-remove", "in-favour", "other", "1.0")
		if err != nil || !slices.Equal(calls, want) {
			t.Errorf("%v: %v %q %q", state, err, calls, out)
		}
		_, calls, err = packageScript(t, root, "postinstall.sh", "abort-remove", "in-favour", "other", "1.0")
		if err != nil || !slices.Equal(calls, []string{"csm config apply-immutability"}) {
			t.Errorf("replayed stale service state: %v %q", err, calls)
		}
	}
}
