package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const pamTestPrimaryHeader = "# here are the per-package modules (the \"Primary\" block)\n"

// common-auth as pam-auth-update writes it, before and after the profile.
const (
	pamTestUbuntuStack = pamTestPrimaryHeader +
		"auth\t[success=1 default=ignore]\tpam_unix.so nullok\n" +
		"# here's the fallback if no module succeeds\n" +
		"auth\trequisite\t\t\tpam_deny.so\n" +
		"auth\trequired\t\t\tpam_permit.so\n"
	pamTestUbuntuProfiled = pamTestPrimaryHeader +
		"auth\t[success=2 default=ignore]\tpam_unix.so nullok\n" +
		"auth\toptional\tpam_csm.so authfail\n" +
		"# here's the fallback if no module succeeds\n" +
		"auth\trequisite\t\t\tpam_deny.so\n" +
		"auth\trequired\t\t\tpam_permit.so\n"
	// The hook an older install wrote, after pam-auth-update reset the jump.
	pamTestUbuntuReset = pamTestPrimaryHeader +
		"auth\t[success=1 default=ignore]\tpam_unix.so nullok\n" +
		pamTestFailureHook + "\n" +
		"# here's the fallback if no module succeeds\n" +
		"auth\trequisite\t\t\tpam_deny.so\n" +
		"auth\trequired\t\t\tpam_permit.so\n"
)

// fakePAMAuthUpdate points the profile code at a temp dir. The fake tool
// writes result to the stack when it enables the profile and the plain
// stack when it removes it, and records what it saw.
func fakePAMAuthUpdate(t *testing.T, path, result string) *[]string {
	t.Helper()
	dir := t.TempDir()
	oldProfile, oldTool, oldRun := pamProfilePath, pamAuthUpdatePath, runPAMAuthUpdate
	t.Cleanup(func() { pamProfilePath, pamAuthUpdatePath, runPAMAuthUpdate = oldProfile, oldTool, oldRun })
	pamProfilePath = filepath.Join(dir, "csm")
	pamAuthUpdatePath = filepath.Join(dir, "pam-auth-update")
	writePAMFile(t, pamAuthUpdatePath, "")
	var calls []string
	runPAMAuthUpdate = func(args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		if _, err := os.Stat(pamProfilePath); err != nil {
			t.Errorf("pam-auth-update ran without the profile: %v", err)
		}
		if strings.Contains(readPAMTestFile(t, path), pamTestFailureHook) {
			t.Error("pam-auth-update ran over the old hook; both would stay")
		}
		if slices.Contains(args, "--remove") {
			writePAMFile(t, path, pamTestUbuntuStack)
			return nil
		}
		if result == "" {
			return errors.New("exit status 1")
		}
		writePAMFile(t, path, result)
		return nil
	}
	return &calls
}

func TestPamInstallUsesProfileOnDebian(t *testing.T) {
	for name, before := range map[string]string{
		"new host":           pamTestUbuntuStack,
		"older hook, intact": strings.Replace(pamTestUbuntuReset, "success=1", "success=2", 1),
		"older hook, broken": pamTestUbuntuReset,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "common-auth")
			writePAMFile(t, path, before)
			calls := fakePAMAuthUpdate(t, path, pamTestUbuntuProfiled)

			if changed, err := pamEnsureFailureHook(path, true); err != nil || !changed {
				t.Fatalf("dry run: changed=%v err=%v", changed, err)
			}
			if readPAMTestFile(t, path) != before || len(*calls) != 0 {
				t.Fatal("dry run changed the host")
			}
			changed, err := pamEnsureFailureHook(path, false)
			if err != nil || !changed {
				t.Fatalf("changed=%v err=%v", changed, err)
			}
			if got := readPAMTestFile(t, path); got != pamTestUbuntuProfiled {
				t.Fatalf("stack:\n%s", got)
			}
			if backups, _ := filepath.Glob(path + ".csm-backup-*"); len(backups) != 1 || readPAMTestFile(t, backups[0]) != before {
				t.Fatalf("backups = %v", backups)
			}
			if changed, err := pamEnsureFailureHook(path, false); err != nil || changed || len(*calls) != 1 {
				t.Fatalf("second install: changed=%v err=%v calls=%v", changed, err, *calls)
			}
			if got := pamFailureHookState(path); got != "reported" {
				t.Fatalf("state = %q", got)
			}
		})
	}
}

func TestPamInstallRestoresStackWhenProfileFails(t *testing.T) {
	for name, result := range map[string]string{
		"tool fails":       "",
		"hook not added":   pamTestUbuntuStack,
		"jump not widened": strings.Replace(pamTestUbuntuProfiled, "success=2", "success=1", 1),
		"hook elsewhere":   "auth\toptional\tpam_csm.so authfail\n" + pamTestUbuntuStack,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "common-auth")
			writePAMFile(t, path, pamTestUbuntuStack)
			fakePAMAuthUpdate(t, path, result)
			if changed, err := pamEnsureFailureHook(path, false); err == nil || changed {
				t.Fatalf("changed=%v err=%v; want an error", changed, err)
			}
			if got := readPAMTestFile(t, path); got != pamTestUbuntuStack {
				t.Fatalf("stack not restored:\n%s", got)
			}
			if _, err := os.Stat(pamProfilePath); !os.IsNotExist(err) {
				t.Fatalf("profile left behind: %v", err)
			}
		})
	}
}

func TestPamInstallLeavesOperatorHookOnDebian(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	calls := fakePAMAuthUpdate(t, path, pamTestUbuntuProfiled)
	writePAMFile(t, path, pamTestUbuntuProfiled)
	if changed, err := pamEnsureFailureHook(path, false); err != nil || changed || len(*calls) != 0 {
		t.Fatalf("changed=%v err=%v calls=%v", changed, err, *calls)
	}
	writePAMFile(t, path, strings.Replace(pamTestUbuntuProfiled, "success=2", "success=1", 1))
	if _, err := pamEnsureFailureHook(path, false); !errors.Is(err, errPAMHookRefusesLogins) {
		t.Fatalf("err = %v, want %v", err, errPAMHookRefusesLogins)
	}
}

func TestPamUninstallRemovesProfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	writePAMFile(t, path, pamTestUbuntuStack)
	calls := fakePAMAuthUpdate(t, path, pamTestUbuntuProfiled)
	if removed, err := pamRemoveProfile(path); err != nil || removed || len(*calls) != 0 {
		t.Fatalf("without a profile: removed=%v err=%v calls=%v", removed, err, *calls)
	}
	if _, err := pamEnsureFailureHook(path, false); err != nil {
		t.Fatal(err)
	}
	if removed, err := pamRemoveProfile(path); err != nil || !removed {
		t.Fatalf("removed=%v err=%v", removed, err)
	}
	if got := readPAMTestFile(t, path); got != pamTestUbuntuStack {
		t.Fatalf("stack:\n%s", got)
	}
	if _, err := os.Stat(pamProfilePath); !os.IsNotExist(err) {
		t.Fatalf("profile left behind: %v", err)
	}
}

// A jump that lands on pam_deny.so right after the hook refuses correct
// passwords. Without pam-auth-update the direct edit repairs it.
func TestPamInstallRepairsResetJump(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	broken := strings.NewReplacer(pamTestPrimaryHeader, "", "# here's the fallback if no module succeeds\n", "").Replace(pamTestUbuntuReset)
	writePAMFile(t, path, broken)
	if got := pamFailureHookState(path); !strings.HasPrefix(got, "BROKEN") {
		t.Fatalf("state = %q", got)
	}
	if changed, err := pamEnsureFailureHook(path, false); err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if got, want := readPAMTestFile(t, path), strings.Replace(broken, "success=1", "success=2", 1); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// Narrowing a jump that was already reset would leave success=ignore, which
// refuses every password.
func TestPamRemoveLinesKeepsResetJump(t *testing.T) {
	got, removed, err := pamRemoveManagedLines([]byte(pamTestUbuntuReset))
	if err != nil || removed != 1 || string(got) != pamTestUbuntuStack {
		t.Fatalf("removed=%d err=%v\n%s", removed, err, got)
	}
}

func TestPamHookDoctorChecks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	fakePAMAuthUpdate(t, path, pamTestUbuntuProfiled)
	intact := strings.Replace(pamTestUbuntuReset, "success=1", "success=2", 1)
	for _, tc := range []struct{ name, stack, status, message string }{
		{"no hook", pamTestUbuntuStack, "", ""},
		{"profile", pamTestUbuntuProfiled, "ok", ""},
		{"reset jump", pamTestUbuntuReset, "warn", "refused"},
		{"older hook", intact, "warn", "system update"},
		{"direct edit without pam-auth-update", strings.Replace(intact, pamTestPrimaryHeader, "", 1), "ok", ""},
	} {
		writePAMFile(t, path, tc.stack)
		checks := pamHookDoctorChecks([]string{path, filepath.Join(t.TempDir(), "absent")})
		if tc.status == "" {
			if len(checks) != 0 {
				t.Errorf("%s: checks = %+v", tc.name, checks)
			}
			continue
		}
		if len(checks) != 1 || checks[0].Status != tc.status || !strings.Contains(checks[0].Message, tc.message) {
			t.Errorf("%s: checks = %+v", tc.name, checks)
		}
	}
}
